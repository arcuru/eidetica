use super::*;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
};

use tokio::sync::{Notify, watch};
use tonic::{Code, transport::Endpoint};

use crate::{
    Database, NewAccount,
    account::{AccountSession, types::SyncSettings},
    auth::{AuthKey, SigningAlgorithm},
    backend::{BackendImpl, database::InMemory},
    entry::Entry,
    sync::{
        Sync,
        handler::{SyncHandler, SyncHandlerImpl},
        protocol::{RequestContext, SyncRequest, SyncResponse},
        transports::SyncTransport,
    },
};

use super::super::{ReadClient, ReadServer};

const WAIT: Duration = Duration::from_secs(10);

struct Socket {
    sdk: ReadClient,
    raw: Client,
    producer: [u8; 16],
    stop: watch::Sender<()>,
    task: tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
    _dir: tempfile::TempDir,
}

impl Socket {
    async fn start(instance: &Instance, enabled: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("service.sock");
        let server = ReadServer::bind(instance.clone(), &path).await.unwrap();
        let server = if enabled {
            server.with_ticket_join()
        } else {
            server.with_create_ticket()
        };
        let (stop, rx) = watch::channel(());
        let task = tokio::spawn(server.run(rx));
        let channel = Endpoint::from_shared(format!("unix:{}", path.display()))
            .unwrap()
            .connect()
            .await
            .unwrap();
        let caps = reads_client::ReadsClient::new(channel.clone())
            .get_capabilities(CapabilityRequest {})
            .await
            .unwrap()
            .into_inner();
        assert_eq!(caps.join_ticket, enabled);
        assert_eq!(caps.create_ticket, !enabled);
        assert!(!caps.list_local_accounts && !caps.decide_access_requests);
        Self {
            sdk: ReadClient::connect(&path).await.unwrap(),
            raw: client(channel),
            producer: caps.producer.try_into().unwrap(),
            stop,
            task,
            _dir: dir,
        }
    }

    async fn begin(
        &self,
        claim: JoinTicketClaim,
    ) -> (mpsc::Sender<JoinTicketInput>, Streaming<JoinTicketFrame>) {
        begin_join(&self.raw, claim).await
    }

    async fn stop(self) {
        drop((self.sdk, self.raw, self.stop));
        timeout(WAIT, self.task).await.unwrap().unwrap().unwrap();
    }
}

async fn begin_join(
    raw: &Client,
    claim: JoinTicketClaim,
) -> (mpsc::Sender<JoinTicketInput>, Streaming<JoinTicketFrame>) {
    let (send, recv) = mpsc::channel(1);
    send.try_send(input(Input::Claim(claim))).unwrap();
    let mut request = Request::new(ReceiverStream::new(recv));
    request.set_timeout(WAIT);
    let body = raw.clone().join(request).await.unwrap().into_inner();
    (send, body)
}

fn input(frame: Input) -> JoinTicketInput {
    JoinTicketInput { frame: Some(frame) }
}

async fn challenge(body: &mut Streaming<JoinTicketFrame>) -> Challenge {
    let Frame::Challenge(challenge) = next(body).await else {
        panic!("expected challenge");
    };
    challenge
}

async fn next(body: &mut Streaming<JoinTicketFrame>) -> Frame {
    body.message().await.unwrap().unwrap().frame.unwrap()
}

async fn prepare(
    socket: &Socket,
    claim: &JoinTicketClaim,
    key: &PrivateKey,
) -> (
    mpsc::Sender<JoinTicketInput>,
    Streaming<JoinTicketFrame>,
    Challenge,
) {
    prepare_on(&socket.raw, claim, key).await
}

async fn prepare_on(
    raw: &Client,
    claim: &JoinTicketClaim,
    key: &PrivateKey,
) -> (
    mpsc::Sender<JoinTicketInput>,
    Streaming<JoinTicketFrame>,
    Challenge,
) {
    let (send, mut body) = begin_join(raw, claim.clone()).await;
    let challenge = challenge(&mut body).await;
    send.send(input(Input::Signature(
        key.sign(&claim_transcript(&challenge, claim)),
    )))
    .await
    .unwrap();
    let Frame::Route(route) = next(&mut body).await else {
        panic!("expected selected route");
    };
    assert!(route.tips.unwrap().tips.is_empty());
    assert!(claim.addresses.contains(&route.address.unwrap()));
    (send, body, challenge)
}

fn options(direct_membership: bool) -> JoinTicketOptions<'static> {
    JoinTicketOptions {
        name: "synthetic requesting key",
        permission: Permission::Read,
        direct_membership,
        metadata: None,
    }
}

#[derive(Default)]
struct Traffic {
    events: Mutex<Vec<&'static str>>,
    alternate: AtomicBool,
    block_tree: AtomicBool,
    large_pending: AtomicBool,
    tree_started: Notify,
    resume_tree: Notify,
}

impl Traffic {
    fn assert(&self, events: &[&str]) {
        assert_eq!(std::mem::take(&mut *self.events.lock().unwrap()), events);
    }
}

struct Loopback {
    peer: SyncHandlerImpl,
    alternate: SyncHandlerImpl,
    _alternate_instance: Instance,
    traffic: Arc<Traffic>,
}

#[async_trait::async_trait]
impl SyncTransport for Loopback {
    fn transport_type(&self) -> &'static str {
        "synthetic"
    }
    fn can_handle_address(&self, address: &Address) -> bool {
        address.transport_type == self.transport_type()
    }
    async fn send_request(
        &self,
        _: &Address,
        request: &SyncRequest,
    ) -> crate::Result<SyncResponse> {
        let event = match request {
            SyncRequest::Handshake(_) => "handshake",
            SyncRequest::SyncTree(_) => "tree",
            SyncRequest::SendEntries(_) => "push",
        };
        self.traffic.events.lock().unwrap().push(event);
        if event == "tree" && self.traffic.block_tree.load(Ordering::Relaxed) {
            self.traffic.tree_started.notify_one();
            self.traffic.resume_tree.notified().await;
        }
        if event == "tree" && self.traffic.large_pending.load(Ordering::Relaxed) {
            return Ok(SyncResponse::BootstrapPending {
                request_id: "synthetic".into(),
                message: "p".repeat(8192),
            });
        }
        let peer = if self.traffic.alternate.load(Ordering::Relaxed) {
            &self.alternate
        } else {
            &self.peer
        };
        Ok(peer
            .handle_request(
                request,
                &RequestContext {
                    remote_address: None,
                    peer_pubkey: None,
                },
            )
            .await)
    }
    async fn start_server(&self, _: Arc<dyn SyncHandler>) -> crate::Result<()> {
        unreachable!()
    }
    async fn stop_server(&self) -> crate::Result<()> {
        unreachable!()
    }
    fn is_server_running(&self) -> bool {
        false
    }
    fn get_server_address(&self) -> crate::Result<String> {
        unreachable!()
    }
}

struct Pair {
    source: Instance,
    owner: AccountSession,
    owner_key: PublicKey,
    daemon: Instance,
    sync: Arc<Sync>,
    traffic: Arc<Traffic>,
    ticket: DatabaseTicket,
}

impl Pair {
    async fn new(public: bool) -> Self {
        let (source, mut owner) = Instance::create_backend(
            Box::new(InMemory::new()),
            NewAccount::passwordless("synthetic owner"),
        )
        .await
        .unwrap();
        source.enable_sync().await.unwrap();
        let owner_key = owner.get_default_key().unwrap();
        let db = owner.create_database(Doc::new(), &owner_key).await.unwrap();
        let tx = db.new_transaction().await.unwrap();
        let settings = tx.get_settings().unwrap();
        settings
            .set_auth_key(
                &source.id(),
                AuthKey::active(Some("device"), Permission::Admin(0)),
            )
            .await
            .unwrap();
        if public {
            settings
                .set_global_auth_key(AuthKey::active(None, Permission::Read))
                .await
                .unwrap();
        }
        tx.commit().await.unwrap();
        owner
            .track_database(db.root_id().clone(), &owner_key, SyncSettings::enabled())
            .await
            .unwrap();
        let alternate = create_instance(Box::new(InMemory::new())).await;
        alternate.enable_sync().await.unwrap();
        let daemon = local_instance().await;
        daemon.enable_sync().await.unwrap();
        let sync = daemon.sync().unwrap();
        let traffic = Arc::new(Traffic::default());
        let transport = Loopback {
            peer: SyncHandlerImpl::new(
                source.clone(),
                source.sync().unwrap().sync_tree_root_id().clone(),
            ),
            alternate: SyncHandlerImpl::new(
                alternate.clone(),
                alternate.sync().unwrap().sync_tree_root_id().clone(),
            ),
            _alternate_instance: alternate,
            traffic: traffic.clone(),
        };
        let hint = Address::new(transport.transport_type(), "peer");
        sync.add_transport(transport.transport_type(), Box::new(transport))
            .await
            .unwrap();
        let ticket = DatabaseTicket::with_addresses(db.root_id().clone(), vec![hint]);
        Self {
            source,
            owner,
            owner_key,
            daemon,
            sync,
            traffic,
            ticket,
        }
    }

    fn target(&self) -> &ID {
        self.ticket.database_id()
    }

    async fn assert_no_relationship(&self) {
        assert!(
            self.sync
                .get_tree_peers(self.target())
                .await
                .unwrap()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn ticket_join_default_off_and_enabled_without_sync() {
    let instance = local_instance().await;
    let (target, key) = (ID::from_dagcbor_bytes(b"not held"), PrivateKey::generate());
    let ticket = DatabaseTicket::with_addresses(target, vec![Address::new("synthetic", "peer")]);
    let socket = Socket::start(&instance, false).await;
    assert!(matches!(
        socket.sdk.join_ticket(&ticket, &key, options(false)).await,
        Err(JoinTicketError::Unsupported)
    ));
    let raw = socket
        .raw
        .clone()
        .join(tokio_stream::iter([input(Input::Claim(
            make_claim(socket.producer, &ticket, &key, options(false)).unwrap(),
        ))]))
        .await;
    assert_eq!(raw.unwrap_err().code(), Code::Unimplemented);
    socket.stop().await;

    let socket = Socket::start(&instance, true).await;
    assert!(matches!(
        socket.sdk.join_ticket(&ticket, &key, options(false)).await,
        Err(JoinTicketError::SyncUnavailable)
    ));
    socket.stop().await;
}

#[tokio::test]
async fn ticket_join_proves_full_claim_before_dial() {
    let pair = Pair::new(false).await;
    let socket = Socket::start(&pair.daemon, true).await;
    let key = PrivateKey::generate();
    let claim = make_claim(socket.producer, &pair.ticket, &key, options(false)).unwrap();

    let mut stale = claim.clone();
    stale.producer[0] ^= 1;
    let mut empty = claim.clone();
    empty.addresses.clear();
    let mut large = claim.clone();
    large.metadata_json = Some(vec![b' '; MAX_METADATA + 1]);
    for (bad, code) in [
        (stale, Code::InvalidArgument),
        (empty, Code::InvalidArgument),
        (large, Code::ResourceExhausted),
    ] {
        let (send, mut body) = socket.begin(bad).await;
        assert_eq!(body.message().await.unwrap_err().code(), code);
        drop(send);
    }
    let (send, mut body) = socket.begin(claim.clone()).await;
    let old = challenge(&mut body).await;
    drop(send);
    assert_eq!(
        body.message().await.unwrap_err().code(),
        Code::PermissionDenied
    );

    let mut other_target = claim.clone();
    other_target.target = ID::from_dagcbor_bytes(b"other root").to_string();
    let mut other_route = claim.clone();
    other_route.addresses[0].address = "other hint".into();
    let mut other_intent = claim.clone();
    other_intent.direct_membership = true;
    let mut other_permission = claim.clone();
    other_permission.permission = Some(WirePermission::WritePriority(15));
    let mut other_name = claim.clone();
    other_name.name = "other name".into();
    let mut with_metadata = claim.clone();
    with_metadata.metadata_json = Some(serde_json::to_vec(&Doc::new()).unwrap());
    for changed in [
        other_target,
        other_route,
        other_intent,
        other_permission,
        other_name,
        with_metadata,
    ] {
        let (send, mut body) = socket.begin(claim.clone()).await;
        let ch = challenge(&mut body).await;
        send.send(input(Input::Signature(
            key.sign(&claim_transcript(&ch, &changed)),
        )))
        .await
        .unwrap();
        assert_eq!(
            body.message().await.unwrap_err().code(),
            Code::PermissionDenied
        );
    }
    for signing_key in [&key, &PrivateKey::generate()] {
        let (send, mut body) = socket.begin(claim.clone()).await;
        let ch = challenge(&mut body).await;
        let ch = if signing_key.public_key() == key.public_key() {
            &old
        } else {
            &ch
        };
        send.send(input(Input::Signature(
            signing_key.sign(&claim_transcript(ch, &claim)),
        )))
        .await
        .unwrap();
        assert_eq!(
            body.message().await.unwrap_err().code(),
            Code::PermissionDenied
        );
    }
    pair.traffic.assert(&[]);
    assert!(
        pair.sync
            .get_peer_info(&pair.source.id())
            .await
            .unwrap()
            .is_none()
    );

    let genesis = pair.source.get(pair.target()).await.unwrap();
    pair.daemon
        .put_remote_entries(pair.target(), vec![genesis])
        .await
        .unwrap();
    assert!(matches!(
        socket
            .sdk
            .join_ticket(&pair.ticket, &key, options(false))
            .await,
        Err(JoinTicketError::Denied)
    ));
    pair.traffic.assert(&[]);
    socket.stop().await;
}

async fn result(body: &mut Streaming<JoinTicketFrame>) -> ResultKind {
    let Frame::Terminal(terminal) = next(body).await else {
        panic!("expected terminal result");
    };
    assert!(body.message().await.unwrap().is_none());
    terminal.outcome.unwrap()
}

fn native_proof(
    key: &PrivateKey,
    peer: &PublicKey,
    target: &ID,
    tips: &Cut,
    membership: Option<Permission>,
) -> SyncRequestAuth {
    SyncRequestAuth::try_sign_access(
        key,
        peer,
        target,
        tips,
        SystemClock.now_millis(),
        membership,
    )
    .unwrap()
}

#[tokio::test]
async fn ticket_join_checks_final_proof_eof_peer_and_root_arrival() {
    let pair = Pair::new(false).await;
    let socket = Socket::start(&pair.daemon, true).await;
    let key = PrivateKey::generate();
    let peer = pair.source.id();
    let claim = make_claim(socket.producer, &pair.ticket, &key, options(true)).unwrap();
    let correct = native_proof(
        &key,
        &peer,
        pair.target(),
        &Cut::EMPTY,
        Some(Permission::Read),
    );

    let (send, mut body, old) = prepare(&socket, &claim, &key).await;
    pair.traffic.assert(&["handshake"]);
    assert!(pair.sync.get_peer_info(&peer).await.unwrap().is_some());
    assert!(
        pair.sync
            .get_peer_addresses(&peer, None)
            .await
            .unwrap()
            .is_empty()
    );
    drop(send);
    assert_eq!(
        result(&mut body).await,
        ResultKind::Failure(JoinTicketFailure::InvalidInput.into())
    );
    pair.traffic.assert(&[]);

    let different = ID::from_dagcbor_bytes(b"wrong target or tip");
    let empty = &Cut::EMPTY;
    let read = Some(Permission::Read);
    let alternate_key = PrivateKey::generate();
    let bad_proofs = [
        native_proof(&alternate_key, &peer, pair.target(), empty, read),
        native_proof(
            &key,
            &alternate_key.public_key(),
            pair.target(),
            empty,
            read,
        ),
        native_proof(&key, &peer, &different, empty, read),
        native_proof(&key, &peer, pair.target(), &Cut::new(vec![different]), read),
        native_proof(&key, &peer, pair.target(), empty, None),
        native_proof(
            &key,
            &peer,
            pair.target(),
            empty,
            Some(Permission::Write(5)),
        ),
    ];
    for auth in bad_proofs {
        let (send, mut body, ch) = prepare(&socket, &claim, &key).await;
        send.send(input(Input::Proof(sign_final(&key, &ch, &auth).unwrap())))
            .await
            .unwrap();
        drop(send);
        assert_eq!(
            result(&mut body).await,
            ResultKind::Failure(JoinTicketFailure::Denied.into())
        );
        pair.traffic.assert(&["handshake"]);
    }

    for extra in [false, true] {
        let (send, mut body, ch) = prepare(&socket, &claim, &key).await;
        let proof = sign_final(&key, if extra { &ch } else { &old }, &correct).unwrap();
        send.send(input(Input::Proof(proof.clone()))).await.unwrap();
        if extra {
            send.send(input(Input::Proof(proof))).await.unwrap();
        }
        drop(send);
        let expected = if extra {
            JoinTicketFailure::InvalidInput
        } else {
            JoinTicketFailure::Denied
        };
        assert_eq!(
            result(&mut body).await,
            ResultKind::Failure(expected.into())
        );
        pair.traffic.assert(&["handshake"]);
    }

    let (send, mut body, ch) = prepare(&socket, &claim, &key).await;
    pair.traffic.alternate.store(true, Ordering::Relaxed);
    send.send(input(Input::Proof(
        sign_final(&key, &ch, &correct).unwrap(),
    )))
    .await
    .unwrap();
    drop(send);
    assert_eq!(
        result(&mut body).await,
        ResultKind::Failure(JoinTicketFailure::Unavailable.into())
    );
    pair.traffic.assert(&["handshake", "handshake"]);
    pair.traffic.alternate.store(false, Ordering::Relaxed);
    assert!(
        pair.sync
            .get_peer_addresses(&peer, None)
            .await
            .unwrap()
            .is_empty()
    );

    let (send, mut body, ch) = prepare(&socket, &claim, &key).await;
    let genesis = pair.source.get(pair.target()).await.unwrap();
    pair.daemon
        .put_remote_entries(pair.target(), vec![genesis])
        .await
        .unwrap();
    send.send(input(Input::Proof(
        sign_final(&key, &ch, &correct).unwrap(),
    )))
    .await
    .unwrap();
    drop(send);
    assert_eq!(
        result(&mut body).await,
        ResultKind::Failure(JoinTicketFailure::Denied.into())
    );
    pair.traffic.assert(&["handshake"]);
    assert!(
        pair.sync
            .get_peer_addresses(&peer, None)
            .await
            .unwrap()
            .is_empty()
    );
    pair.assert_no_relationship().await;
    socket.stop().await;
}

#[tokio::test]
async fn ticket_join_native_pending_approval_and_rejection() {
    let pair = Pair::new(false).await;
    let socket = Socket::start(&pair.daemon, true).await;
    let key = PrivateKey::generate_with_algorithm(SigningAlgorithm::MlDsa44).unwrap();
    let mut metadata = Doc::new();
    metadata.set("synthetic", "join info");
    let join = || {
        socket.sdk.join_ticket(
            &pair.ticket,
            &key,
            JoinTicketOptions {
                metadata: Some(&metadata),
                ..options(false)
            },
        )
    };
    let Err(JoinTicketError::BootstrapPending {
        request_id,
        message,
    }) = join().await
    else {
        panic!("expected typed Pending");
    };
    assert!(!message.is_empty());
    pair.assert_no_relationship().await;
    let owner_sync = pair.source.sync().unwrap();
    let (_, pending) = owner_sync
        .get_bootstrap_request(&request_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(pending.requesting_pubkey, key.public_key());
    assert_eq!(
        pending
            .metadata
            .unwrap()
            .get_as::<String>("synthetic")
            .as_deref(),
        Some("join info")
    );

    let rejected_key = PrivateKey::generate();
    let rejected_join = || {
        socket
            .sdk
            .join_ticket(&pair.ticket, &rejected_key, options(true))
    };
    let Err(JoinTicketError::BootstrapPending {
        request_id: rejected,
        ..
    }) = rejected_join().await
    else {
        panic!("expected typed Pending");
    };
    pair.owner
        .reject_access_request(pair.target(), &rejected, &pair.owner_key)
        .await
        .unwrap();
    assert!(
        matches!(rejected_join().await, Err(JoinTicketError::BootstrapRejected { request_id, message }) if request_id == rejected && !message.is_empty())
    );
    pair.assert_no_relationship().await;

    let admin =
        crate::database::DatabaseKey::from(pair.owner.get_signing_key(&pair.owner_key).unwrap());
    owner_sync
        .approve_bootstrap_request_with_key(&request_id, &admin)
        .await
        .unwrap();
    join().await.unwrap();
    assert!(pair.daemon.has_entry(pair.target()).await);
    assert_eq!(
        pair.sync.get_tree_peers(pair.target()).await.unwrap().len(),
        1
    );
    join().await.unwrap(); // Held root with current Read still uses native peer auth.
    socket.stop().await;
}

#[tokio::test]
async fn ticket_join_direct_membership_is_not_a_wildcard_grant() {
    let pair = Pair::new(true).await;
    let socket = Socket::start(&pair.daemon, true).await;
    let ordinary = PrivateKey::generate();
    let member = PrivateKey::generate();
    let join = || socket.sdk.join_ticket(&pair.ticket, &member, options(true));
    let Err(JoinTicketError::BootstrapPending { request_id, .. }) = join().await else {
        panic!("wildcard cannot complete absent-root membership");
    };
    pair.assert_no_relationship().await;
    socket
        .sdk
        .join_ticket(&pair.ticket, &ordinary, options(false))
        .await
        .unwrap();
    assert!(pair.daemon.has_entry(pair.target()).await);
    assert!(
        matches!(join().await, Err(JoinTicketError::BootstrapPending { request_id: id, .. }) if id == request_id)
    );
    // Wildcard history requires a signed Settings grant before finalizing
    // the pending direct membership request.
    let source_db = Database::open(&pair.source, pair.target())
        .await
        .unwrap()
        .with_key(pair.owner.get_signing_key(&pair.owner_key).unwrap());
    let tx = source_db.new_transaction().await.unwrap();
    tx.get_settings()
        .unwrap()
        .set_auth_key(
            &member.public_key(),
            AuthKey::active(None, Permission::Read),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();
    pair.owner
        .complete_access_request(pair.target(), &request_id, &pair.owner_key)
        .await
        .unwrap();
    join().await.unwrap();
    let db = Database::open(&pair.daemon, pair.target()).await.unwrap();
    assert!(
        db.live_auth_settings()
            .await
            .unwrap()
            .get_key_by_pubkey(&member.public_key())
            .is_ok()
    );
    socket.stop().await;
}

#[tokio::test]
async fn ticket_join_drains_past_connection_age() {
    const AGE: Duration = Duration::from_secs(2);

    let pair = Pair::new(false).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("service.sock");
    let server = ReadServer::bind(pair.daemon.clone(), &path)
        .await
        .unwrap()
        .with_ticket_join()
        .with_instance_metadata();
    let (stop, rx) = watch::channel(());
    let server = tokio::spawn(server.run_with_connection_age(rx, AGE, PROOF_TIMEOUT));
    let sdk = ReadClient::connect(&path).await.unwrap();
    assert!(sdk.get_instance_metadata().await.unwrap().is_some());

    pair.traffic.block_tree.store(true, Ordering::Relaxed);
    let key = PrivateKey::generate();
    let join = sdk.join_ticket(&pair.ticket, &key, options(false));
    tokio::pin!(join);
    tokio::select! {
        result = &mut join => panic!("join finished before native dispatch: {result:?}"),
        started = timeout(WAIT, pair.traffic.tree_started.notified()) => started.unwrap(),
    }

    // Native work cannot finish until released. Wait past even the old forced
    // close, and verify the pinned connection no longer accepts new calls.
    tokio::time::sleep(AGE + PROOF_TIMEOUT).await;
    timeout(WAIT, async {
        while sdk.get_instance_metadata().await.is_ok() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("aged connection still accepts new calls");
    pair.traffic.resume_tree.notify_one();
    let result = timeout(WAIT, &mut join).await.unwrap();
    assert!(
        matches!(result, Err(JoinTicketError::BootstrapPending { ref request_id, .. }) if !request_id.is_empty()),
        "expected typed Pending after drain, got {result:?}"
    );
    pair.traffic.assert(&["handshake", "handshake", "tree"]);
    drop(stop);
    timeout(WAIT, server).await.unwrap().unwrap().unwrap();
}

#[tokio::test]
async fn ticket_join_age_reclaims_stalled_unix_streams() {
    assert_stalled_unix_cleanup(true, false).await;
}

#[tokio::test]
async fn ticket_join_shutdown_reclaims_stalled_unix_streams() {
    assert_stalled_unix_cleanup(true, true).await;
}

#[tokio::test]
async fn ticket_join_disabled_listener_still_force_closes_at_age() {
    assert_stalled_unix_cleanup(false, false).await;
}

async fn assert_stalled_unix_cleanup(enabled: bool, shutdown: bool) {
    const AGE: Duration = Duration::from_millis(750);
    const GRACE: Duration = Duration::from_millis(250);
    // The transport must close before the handler's three-second proof timer.
    const CLOSE_WAIT: Duration = Duration::from_millis(2500);

    let instance = local_instance().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("service.sock");
    let server = ReadServer::bind(instance, &path).await.unwrap();
    let server = if enabled {
        server.with_ticket_join()
    } else {
        server
    };
    let (stop, rx) = watch::channel(());
    let age = if shutdown { WAIT * 2 } else { AGE };
    let mut server = tokio::spawn(server.run_with_connection_age(rx, age, GRACE));
    let endpoint = Endpoint::from_shared(format!("unix:{}", path.display())).unwrap();
    let caps = reads_client::ReadsClient::new(endpoint.connect().await.unwrap())
        .get_capabilities(CapabilityRequest {})
        .await
        .unwrap()
        .into_inner();
    assert_eq!(caps.join_ticket, enabled);
    // No DATA can leave this connection, but Tonic still receives headers.
    let channel = endpoint
        .clone()
        .initial_stream_window_size(0)
        .connect()
        .await
        .unwrap();
    let mut reads = reads_client::ReadsClient::new(channel.clone());
    let (_read_send, read_recv) = mpsc::channel(1);
    let mut read_body = reads
        .read(ReceiverStream::new(read_recv))
        .await
        .unwrap()
        .into_inner();
    let key = PrivateKey::generate();
    let ticket = DatabaseTicket::with_addresses(
        ID::from_dagcbor_bytes(b"synthetic stalled stream"),
        vec![Address::new("synthetic", "peer")],
    );
    let producer = caps.producer.try_into().unwrap();
    let claim = make_claim(producer, &ticket, &key, options(false)).unwrap();
    let mut stalled = Vec::new();
    if enabled {
        for _ in 0..ACTIVE_CALLS {
            let (send, recv) = mpsc::channel(1);
            send.try_send(input(Input::Claim(claim.clone()))).unwrap();
            let body = client(channel.clone())
                .join(ReceiverStream::new(recv))
                .await
                .unwrap()
                .into_inner();
            stalled.push((send, body));
        }
    }

    if shutdown {
        stop.send(()).unwrap();
        timeout(CLOSE_WAIT, &mut server)
            .await
            .expect("listener shutdown waited for a stalled client")
            .unwrap()
            .unwrap();
    }
    let error = timeout(CLOSE_WAIT, read_body.message())
        .await
        .expect("aged connection did not close")
        .unwrap_err();
    assert_ne!(
        error.code(),
        Code::DeadlineExceeded,
        "handler timeout is not transport cleanup"
    );
    for (_, body) in &mut stalled {
        let error = timeout(CLOSE_WAIT, body.message())
            .await
            .expect("stalled join did not close")
            .unwrap_err();
        assert_ne!(
            error.code(),
            Code::DeadlineExceeded,
            "proof timeout is not transport cleanup"
        );
    }

    if !shutdown {
        if enabled {
            // Keep all original client handles alive; only server-side cleanup
            // can free a permit for a healthy client on a fresh connection.
            let recovered = endpoint.connect().await.unwrap();
            let (send, recv) = mpsc::channel(1);
            send.try_send(input(Input::Claim(claim))).unwrap();
            let mut body = client(recovered)
                .join(ReceiverStream::new(recv))
                .await
                .unwrap()
                .into_inner();
            timeout(WAIT, challenge(&mut body)).await.unwrap();
        }
        stop.send(()).unwrap();
        timeout(WAIT, server).await.unwrap().unwrap().unwrap();
    }
}

#[tokio::test]
async fn ticket_join_aged_delivery_closes_without_body_polling() {
    const AGE: Duration = Duration::from_secs(2);
    const GRACE: Duration = Duration::from_millis(250);

    let pair = Pair::new(false).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("service.sock");
    let server = ReadServer::bind(pair.daemon.clone(), &path)
        .await
        .unwrap()
        .with_ticket_join();
    let (stop, rx) = watch::channel(());
    let server = tokio::spawn(server.run_with_connection_age(rx, AGE, GRACE));
    let endpoint = Endpoint::from_shared(format!("unix:{}", path.display())).unwrap();
    let channel = endpoint
        .initial_stream_window_size(512)
        .connect()
        .await
        .unwrap();
    let caps = reads_client::ReadsClient::new(channel.clone())
        .get_capabilities(CapabilityRequest {})
        .await
        .unwrap()
        .into_inner();
    pair.traffic.block_tree.store(true, Ordering::Relaxed);
    pair.traffic.large_pending.store(true, Ordering::Relaxed);
    let key = PrivateKey::generate();
    let claim = make_claim(
        caps.producer.try_into().unwrap(),
        &pair.ticket,
        &key,
        options(false),
    )
    .unwrap();
    let (send, mut body, ch) = prepare_on(&client(channel.clone()), &claim, &key).await;
    let auth = native_proof(&key, &pair.source.id(), pair.target(), &Cut::EMPTY, None);
    send.send(input(Input::Proof(sign_final(&key, &ch, &auth).unwrap())))
        .await
        .unwrap();
    drop(send);
    timeout(WAIT, pair.traffic.tree_started.notified())
        .await
        .unwrap();
    // Cross the age cutoff with native work still running. After release the
    // 8 KiB reply cannot fit in the window until we read the response body.
    tokio::time::sleep(AGE + GRACE).await;
    pair.traffic.resume_tree.notify_one();
    tokio::time::sleep(GRACE * 4).await;
    assert!(timeout(WAIT, body.message()).await.unwrap().is_err());
    pair.traffic.assert(&["handshake", "handshake", "tree"]);
    drop(stop);
    timeout(WAIT, server).await.unwrap().unwrap().unwrap();
}

#[tokio::test]
async fn ticket_join_client_disconnect_after_dispatch_keeps_operation() {
    let pair = Pair::new(true).await;
    let socket = Socket::start(&pair.daemon, true).await;
    pair.traffic.block_tree.store(true, Ordering::Relaxed);
    let key = PrivateKey::generate();
    let claim = make_claim(socket.producer, &pair.ticket, &key, options(false)).unwrap();
    let (send, body, ch) = prepare(&socket, &claim, &key).await;
    let auth = native_proof(&key, &pair.source.id(), pair.target(), &Cut::EMPTY, None);
    send.send(input(Input::Proof(sign_final(&key, &ch, &auth).unwrap())))
        .await
        .unwrap();
    drop(send);
    timeout(WAIT, pair.traffic.tree_started.notified())
        .await
        .unwrap();
    drop(body);
    socket.stop().await;
    pair.traffic.resume_tree.notify_one();
    timeout(WAIT, async {
        while pair
            .sync
            .get_tree_peers(pair.target())
            .await
            .unwrap()
            .is_empty()
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert!(pair.daemon.has_entry(pair.target()).await);
    pair.traffic.assert(&["handshake", "handshake", "tree"]);
}

struct LostReply {
    peer: PublicKey,
    submissions: Arc<std::sync::atomic::AtomicUsize>,
}

#[tonic::async_trait]
impl ticket_joins_server::TicketJoins for LostReply {
    type JoinStream = Frames;

    async fn join(
        &self,
        request: Request<Streaming<JoinTicketInput>>,
    ) -> Result<Response<Frames>, Status> {
        let mut input = request.into_inner();
        let peer = self.peer.clone();
        let submissions = self.submissions.clone();
        let frames = async_stream::try_stream! {
            let Some(Input::Claim(claim)) = input.message().await?.unwrap().frame else { panic!("expected claim"); };
            let ch = Challenge { producer: claim.producer.clone(), nonce: generate_challenge() };
            yield frame(Frame::Challenge(ch.clone()));
            let signature = input.message().await?.unwrap().frame;
            assert!(matches!(signature, Some(Input::Signature(_))));
            yield frame(Frame::Route(JoinTicketRoute { address: claim.addresses.first().cloned(), peer: peer.to_prefixed_string(), tips: Some(snapshot(&Cut::EMPTY)) }));
            let Some(Input::Proof(proof)) = input.message().await?.unwrap().frame else { panic!("expected final proof"); };
            let end = input.message().await?;
            assert!(end.is_none());
            let plan = Plan::parse(&claim, claim.producer.as_slice().try_into().unwrap())?;
            verify_final(&ch, &proof, &plan.key, &peer, plan.ticket.database_id(), plan.permission, claim.direct_membership)?;
            submissions.fetch_add(1, Ordering::Relaxed);
            // A terminal frame on its own isn't a receipt: the stream also needs clean trailers.
            yield terminal(ResultKind::Complete(JoinTicketComplete {}))?;
            Err(Status::cancelled("lost reply"))?;
        };
        Ok(Response::new(Box::pin(frames)))
    }
}

#[tokio::test]
async fn ticket_join_sdk_marks_unclean_terminal_uncertain_without_retry() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lost.sock");
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let incoming =
        async_stream::stream! { loop { yield listener.accept().await.map(|(socket, _)| socket); } };
    let (stop, rx) = tokio::sync::oneshot::channel();
    let submissions = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let service = LostReply {
        peer: PrivateKey::generate().public_key(),
        submissions: submissions.clone(),
    };
    let server = tokio::spawn(
        tonic::transport::Server::builder()
            .add_service(ticket_joins_server::TicketJoinsServer::new(service))
            .serve_with_incoming_shutdown(incoming, async {
                let _ = rx.await;
            }),
    );
    let channel = Endpoint::from_shared(format!("unix:{}", path.display()))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let key = PrivateKey::generate();
    let ticket = DatabaseTicket::with_addresses(
        ID::from_dagcbor_bytes(b"synthetic lost reply"),
        vec![Address::new("synthetic", "peer")],
    );
    let result = timeout(
        WAIT,
        join(client(channel), [1; 16], &ticket, &key, options(false)),
    )
    .await
    .unwrap();
    assert!(
        matches!(result, Err(JoinTicketError::Uncertain)),
        "{result:?}"
    );
    assert_eq!(submissions.load(Ordering::Relaxed), 1);
    stop.send(()).unwrap();
    timeout(WAIT, server).await.unwrap().unwrap().unwrap();
}

#[cfg(any(feature = "sqlite", feature = "postgres"))]
async fn sql_backend() -> Option<crate::backend::database::SqlxBackend> {
    use crate::backend::database::SqlxBackend;

    match std::env::var("TEST_BACKEND").as_deref() {
        #[cfg(feature = "sqlite")]
        Ok("sqlite") => Some(SqlxBackend::sqlite_in_memory().await.unwrap()),
        #[cfg(feature = "postgres")]
        Ok("postgres") => Some(
            SqlxBackend::connect_postgres_isolated(&std::env::var("TEST_POSTGRES_URL").unwrap())
                .await
                .unwrap(),
        ),
        _ => None,
    }
}

async fn create_instance(backend: Box<dyn BackendImpl>) -> Instance {
    Instance::create_backend(backend, NewAccount::passwordless("synthetic"))
        .await
        .unwrap()
        .0
}

async fn local_instance() -> Instance {
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    if let Some(backend) = sql_backend().await {
        return create_instance(Box::new(backend)).await;
    }
    create_instance(Box::new(InMemory::new())).await
}

async fn assert_denied(instance: &Instance, target: &ID, key: &PublicKey) {
    let result = admit_ticket_join(instance, target, key).await;
    assert!(matches!(result, Err(ReadError::Denied)), "{result:?}");
}

#[tokio::test]
async fn ticket_join_admission_rechecks_current_read_after_root_arrival() {
    let source = create_instance(Box::new(InMemory::new())).await;
    let instance = local_instance().await;
    let owner = PrivateKey::generate();
    let reader = PrivateKey::generate().public_key();
    let outsider = PrivateKey::generate().public_key();
    let db = Database::create(&source, owner.clone(), Doc::new())
        .await
        .unwrap();
    let target = db.root_id();

    admit_ticket_join(&instance, target, &reader).await.unwrap();
    let genesis = source.get(target).await.unwrap();
    instance
        .put_remote_entries(target, vec![genesis])
        .await
        .unwrap();

    // An admission made before the arrival cannot authorize a later dispatch.
    assert_denied(&instance, target, &reader).await;
    admit_ticket_join(&instance, target, &owner.public_key())
        .await
        .unwrap();

    let db = Database::open(&instance, target)
        .await
        .unwrap()
        .with_key(owner);
    let tx = db.new_transaction().await.unwrap();
    tx.get_settings()
        .unwrap()
        .set_auth_key(&reader, AuthKey::active(None, Permission::Read))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    admit_ticket_join(&instance, target, &reader).await.unwrap();
    assert_denied(&instance, target, &outsider).await;

    let tx = db.new_transaction().await.unwrap();
    tx.get_settings()
        .unwrap()
        .revoke_auth_key(&reader)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_denied(&instance, target, &reader).await;

    let tx = db.new_transaction().await.unwrap();
    tx.get_settings()
        .unwrap()
        .set_global_auth_key(AuthKey::active(None, Permission::Read))
        .await
        .unwrap();
    tx.commit().await.unwrap();
    admit_ticket_join(&instance, target, &outsider)
        .await
        .unwrap();
}

#[tokio::test]
async fn ticket_join_admission_denies_orphan_tips_and_child_ids() {
    let instance = local_instance().await;
    let backend = instance.require_local_engine().unwrap();
    let target = ID::from_dagcbor_bytes(b"synthetic missing genesis");
    let child = Entry::builder(target.clone())
        .add_parent(target.clone())
        .build()
        .unwrap();
    let child_id = child.id();
    backend.put(child).await.unwrap();
    let key = PrivateKey::generate().public_key();

    assert_eq!(
        backend.snapshot(&target).await.unwrap().tips(),
        std::slice::from_ref(&child_id)
    );
    assert!(backend.verified_snapshot(&target).await.unwrap().is_empty());
    assert_denied(&instance, &target, &key).await;
    assert!(!backend.get(&child_id).await.unwrap().is_root());
    assert_denied(&instance, &child_id, &key).await;
}

#[cfg(any(feature = "sqlite", feature = "postgres"))]
#[tokio::test]
async fn ticket_join_admission_denies_inconsistent_or_unreadable_sql_storage() {
    let Some(backend) = sql_backend().await else {
        return;
    };
    let pool = backend.pool().clone();
    let instance = create_instance(Box::new(backend)).await;
    let owner = PrivateKey::generate();
    let key = owner.public_key();
    let db = Database::create(&instance, owner, Doc::new())
        .await
        .unwrap();
    let target = db.root_id();
    admit_ticket_join(&instance, target, &key).await.unwrap();

    // A real genesis is not absent even with no raw tips.
    let deleted = sqlx::query("DELETE FROM tips WHERE tree_id = $1 AND store_name = ''")
        .bind(target.to_string())
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(deleted.rows_affected(), 1);
    assert_denied(&instance, target, &key).await;

    // Root decode failure with an otherwise empty frontier is not absence.
    let updated = sqlx::query("UPDATE entries SET entry_cbor = $1 WHERE id = $2")
        .bind(vec![0xff_u8])
        .bind(target.to_string())
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(updated.rows_affected(), 1);
    assert_denied(&instance, target, &key).await;

    let missing = ID::from_dagcbor_bytes(b"synthetic missing root with SQL faults");
    admit_ticket_join(&instance, &missing, &key).await.unwrap();
    sqlx::query("INSERT INTO tips (entry_id, tree_id, store_name) VALUES ($1, $2, '')")
        .bind("invalid entry ID")
        .bind(missing.to_string())
        .execute(&pool)
        .await
        .unwrap();
    assert_denied(&instance, &missing, &key).await;

    sqlx::query("DROP TABLE tips").execute(&pool).await.unwrap();
    assert_denied(&instance, &missing, &key).await;
}
