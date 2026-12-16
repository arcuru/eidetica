use tokio::sync::watch;
use tonic::{Code, transport::Endpoint};

use crate::{
    Database, NewAccount,
    account::AccountError,
    auth::{AuthKey, SigningAlgorithm},
    backend::database::InMemory,
    crdt::Doc,
    sync::transports::http::HttpTransport,
};

use super::super::{ReadClient, ReadServer};
use super::*;

struct Socket {
    sdk: ReadClient,
    raw: ticket_locators_client::TicketLocatorsClient<Channel>,
    producer: Vec<u8>,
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
            server.with_create_ticket()
        } else {
            server
                .with_list_pending_access_requests()
                .with_access_request_decisions()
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
        assert_eq!(caps.create_ticket, enabled);
        assert_eq!(caps.list_pending_access_requests, !enabled);
        assert_eq!(caps.decide_access_requests, !enabled);
        assert!(!caps.instance_metadata && !caps.list_local_accounts);
        Self {
            sdk: ReadClient::connect(&path).await.unwrap(),
            raw: client(channel),
            producer: caps.producer,
            stop,
            task,
            _dir: dir,
        }
    }

    fn claim(&self, target: &ID, key: &PrivateKey) -> CreateTicketRequest {
        CreateTicketRequest {
            revision: REVISION,
            producer: self.producer.clone(),
            public_key: key.public_key().to_prefixed_string(),
            target: target.to_string(),
        }
    }

    async fn challenge(
        &self,
        claim: CreateTicketRequest,
    ) -> (
        mpsc::Sender<CreateTicketInput>,
        Streaming<CreateTicketFrame>,
        Challenge,
    ) {
        let (send, recv) = mpsc::channel(1);
        send.try_send(input(Input::Request(claim))).unwrap();
        let mut request = Request::new(ReceiverStream::new(recv));
        request.set_timeout(CALL_TIMEOUT);
        let mut body = self
            .raw
            .clone()
            .create_ticket(request)
            .await
            .unwrap()
            .into_inner();
        let Some(Frame::Challenge(challenge)) = body.message().await.unwrap().unwrap().frame else {
            panic!("expected ticket challenge");
        };
        assert_eq!(challenge.producer, self.producer);
        (send, body, challenge)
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

fn input(frame: Input) -> CreateTicketInput {
    CreateTicketInput { frame: Some(frame) }
}

#[tokio::test]
async fn ticket_locator_requires_current_read_but_no_login_or_sharing() {
    let (instance, mut owner) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("synthetic"),
    )
    .await
    .unwrap();
    let db = owner
        .create_database(Doc::new(), &owner.get_default_key().unwrap())
        .await
        .unwrap();
    let target = db.root_id();
    let reader = PrivateKey::generate_with_algorithm(SigningAlgorithm::MlDsa44).unwrap();
    let outsider = PrivateKey::generate();
    let missing = ID::from_dagcbor_bytes(b"synthetic absent root");
    crate::testing::add_auth_keys(
        &db,
        &[(
            &reader.public_key(),
            AuthKey::active(None, Permission::Read),
        )],
    )
    .await
    .unwrap();
    let socket = Socket::start(&instance, true).await;
    assert!(matches!(
        socket.sdk.create_ticket(target, &reader).await,
        Err(ReadError::SyncUnavailable)
    ));
    assert!(matches!(
        socket.sdk.create_ticket(&missing, &reader).await,
        Err(ReadError::Denied)
    ));

    instance.enable_sync().await.unwrap();
    let sync = instance.sync().unwrap();
    sync.register_transport("test-http", HttpTransport::builder().bind("127.0.0.1:0"))
        .await
        .unwrap();
    sync.accept_connections().await.unwrap();
    let before = db.sync_settings().await.unwrap();
    assert!(!before.sync_enabled);
    let peers = sync.list_peers().await.unwrap();
    assert!(peers.is_empty());
    let expected = sync.create_ticket(target).await.unwrap();
    assert_eq!(expected.addresses().len(), 1);
    assert_eq!(
        socket.sdk.create_ticket(target, &reader).await.unwrap(),
        expected
    );
    assert_eq!(db.sync_settings().await.unwrap(), before);
    assert!(sync.list_peers().await.unwrap().is_empty());
    assert!(
        matches!(db.ticket().await, Err(crate::Error::Account(e)) if matches!(*e, AccountError::DatabaseNotShared { .. }))
    );
    for (root, key) in [(target, &outsider), (&missing, &reader)] {
        assert!(matches!(
            socket.sdk.create_ticket(root, key).await,
            Err(ReadError::Denied)
        ));
    }
    let tx = db.new_transaction().await.unwrap();
    tx.get_settings()
        .unwrap()
        .revoke_auth_key(&reader.public_key())
        .await
        .unwrap();
    let non_root = tx.commit().await.unwrap();
    assert!(matches!(
        socket.sdk.create_ticket(target, &reader).await,
        Err(ReadError::Denied)
    ));
    // A real retained entry is not an independently known database root.
    assert!(matches!(
        socket.sdk.create_ticket(&non_root, &reader).await,
        Err(ReadError::Denied)
    ));
    socket.stop().await;
    sync.stop_server().await.unwrap();
}

#[tokio::test]
async fn ticket_locator_is_independently_disabled_on_server_and_sdk() {
    let (instance, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("synthetic"),
    )
    .await
    .unwrap();
    let socket = Socket::start(&instance, false).await;
    let target = ID::from_dagcbor_bytes(b"synthetic root");
    let key = PrivateKey::generate();
    assert!(matches!(
        socket.sdk.create_ticket(&target, &key).await,
        Err(ReadError::Unsupported)
    ));
    let req = tonic::Request::new(tokio_stream::iter([input(Input::Request(
        socket.claim(&target, &key),
    ))]));
    assert_eq!(
        socket
            .raw
            .clone()
            .create_ticket(req)
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented
    );
    socket.stop().await;
}

#[tokio::test]
async fn ticket_locator_proof_is_bound_to_root_operation_listener_and_call() {
    let (instance, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("synthetic"),
    )
    .await
    .unwrap();
    let key = PrivateKey::generate();
    // Both roots authorize the signer; a later Read denial cannot hide a proof failure.
    let db = Database::create(&instance, key.clone(), Doc::new())
        .await
        .unwrap();
    let mut settings = Doc::new();
    settings.set("name", "another synthetic root");
    let other = Database::create(&instance, key.clone(), settings)
        .await
        .unwrap();
    assert_ne!(db.root_id(), other.root_id());
    let first = Socket::start(&instance, true).await;
    let second = Socket::start(&instance, true).await;
    let claim = first.claim(db.root_id(), &key);
    let (send, mut body, old) = first.challenge(claim.clone()).await;
    send.send(input(Input::Signature(key.sign(&transcript(&old, &claim)))))
        .await
        .unwrap();
    drop(send);
    // Correct proof gets past authorization and reaches the missing Sync check.
    assert_eq!(
        body.message().await.unwrap_err().code(),
        Code::FailedPrecondition
    );
    for (case, socket) in [
        ("root", &first),
        ("operation", &first),
        ("listener", &second),
        ("call", &first),
    ] {
        let actual = socket.claim(db.root_id(), &key);
        let (send, mut body, mut challenge) = socket.challenge(actual.clone()).await;
        assert_ne!(challenge.nonce, old.nonce);
        let bytes = match case {
            "root" => transcript(&challenge, &socket.claim(other.root_id(), &key)),
            "operation" => {
                let mut bytes = transcript(&challenge, &actual);
                bytes[0] ^= 1;
                bytes
            }
            "listener" => {
                challenge.producer.clone_from(&old.producer);
                transcript(&challenge, &actual)
            }
            _ => transcript(&old, &claim),
        };
        send.send(input(Input::Signature(key.sign(&bytes))))
            .await
            .unwrap();
        drop(send);
        assert_eq!(
            body.message().await.unwrap_err().code(),
            Code::PermissionDenied,
            "{case}"
        );
    }
    first.stop().await;
    second.stop().await;
}

#[test]
fn ticket_locator_rejects_oversized_or_wrong_target_result() {
    let target = ID::from_dagcbor_bytes(b"synthetic root");
    let text = target.to_string();
    for hints in [
        vec![Address::http("localhost"); MAX_ADDRESSES + 1],
        vec![Address::http("x".repeat(OUTPUT_BYTES))],
    ] {
        let ticket = DatabaseTicket::with_addresses(target.clone(), hints);
        assert_eq!(
            encode(text.clone(), &ticket).unwrap_err().code(),
            Code::ResourceExhausted
        );
    }
    let wrong = TicketLocator {
        target: ID::from_dagcbor_bytes(b"another synthetic root").to_string(),
        addresses: vec![],
    };
    assert!(matches!(
        decode(wrong, &target, &text),
        Err(ReadError::InvalidData(_))
    ));
}
