use std::{path::Path, time::Duration};

use prost::Message;
use tokio::{
    io::BufStream,
    net::UnixStream,
    sync::{mpsc, watch},
    task::JoinHandle,
};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{
    Code, Status, Streaming,
    transport::{Channel, Endpoint},
};

use crate::{
    Database, Instance, NewAccount,
    account::{
        AccountCredentials, AccountInfo, AccountSession, AccountStatus, CredentialBundle,
        KeyStorage, local_logins, local_state,
    },
    auth::{
        AuthKey, Permission,
        crypto::{PrivateKey, create_challenge_response, generate_keypair},
    },
    backend::database::InMemory,
    crdt::Doc,
    database::DatabaseKey,
    service::{
        ServiceServer,
        protocol::{
            Handshake, HandshakeAck, PROTOCOL_REVISION, PROTOCOL_VERSION, ServerFrame,
            ServiceRequest, ServiceResponse, read_frame, write_frame,
        },
        read_v1::{ReadClient, ReadError, ReadServer, wire::*},
    },
    store::Table,
    sync::{BootstrapRequest, RequestStatus, peer_types::Address},
};

use super::{LocalCapabilities, LocalClient, transcript};

const PASSWORD: &str = "fixture admin password";
const BOB_PASSWORD: &str = "fixture bob password";

async fn instance() -> (Instance, AccountSession, PrivateKey) {
    let (instance, admin) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::with_password("admin", PASSWORD),
    )
    .await
    .unwrap();
    let signer = admin
        .get_signing_key(&admin.get_default_key().unwrap())
        .unwrap();
    (instance, admin, signer)
}

struct Socket {
    dir: tempfile::TempDir,
    stop: watch::Sender<()>,
    task: JoinHandle<Result<(), tonic::transport::Error>>,
}

impl Socket {
    async fn start(instance: Instance, capabilities: LocalCapabilities) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let server = ReadServer::bind(instance, dir.path().join("v1.sock"))
            .await
            .unwrap()
            .with_local_capabilities(capabilities)
            .unwrap();
        let (stop, shutdown) = watch::channel(());
        let task = tokio::spawn(server.run(shutdown));
        Self { dir, stop, task }
    }

    fn path(&self) -> std::path::PathBuf {
        self.dir.path().join("v1.sock")
    }

    async fn stop(self) {
        drop(self.stop);
        tokio::time::timeout(Duration::from_secs(3), self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}

struct Raw {
    rpc: local_client::LocalClient<Channel>,
    producer: Vec<u8>,
}

impl Raw {
    async fn connect(path: &Path) -> Self {
        let channel = Endpoint::from_shared(format!("unix:{}", path.display()))
            .unwrap()
            .connect_timeout(Duration::from_secs(3))
            .connect()
            .await
            .unwrap();
        let mut rpc = local_client::LocalClient::new(channel);
        let producer = rpc
            .get_local_capabilities(LocalCapabilityRequest {})
            .await
            .unwrap()
            .into_inner()
            .producer;
        Self { rpc, producer }
    }

    async fn start(
        &mut self,
        operation: local_command::Operation,
        signer: Option<&PrivateKey>,
    ) -> (mpsc::Sender<LocalInput>, Streaming<LocalOutput>, Vec<u8>) {
        let command = LocalCommand {
            revision: REVISION,
            producer: self.producer.clone(),
            public_key: signer
                .map(|key| key.public_key().to_prefixed_string())
                .unwrap_or_default(),
            operation: Some(operation),
        }
        .encode_to_vec();
        let (tx, rx) = mpsc::channel(2);
        tx.try_send(LocalInput {
            frame: Some(local_input::Frame::Command(command.clone())),
        })
        .unwrap();
        let stream = self
            .rpc
            .execute(ReceiverStream::new(rx))
            .await
            .unwrap()
            .into_inner();
        (tx, stream, command)
    }
}

async fn legacy_socket(path: &Path) -> BufStream<UnixStream> {
    let mut socket = BufStream::new(UnixStream::connect(path).await.unwrap());
    write_frame(
        &mut socket,
        &Handshake {
            protocol_version: PROTOCOL_VERSION,
            protocol_revision: PROTOCOL_REVISION,
        },
    )
    .await
    .unwrap();
    assert!(
        read_frame::<_, HandshakeAck>(&mut socket)
            .await
            .unwrap()
            .is_some()
    );
    socket
}

async fn legacy(socket: &mut BufStream<UnixStream>, request: &ServiceRequest) -> ServiceResponse {
    write_frame(socket, request).await.unwrap();
    match read_frame(socket).await.unwrap().unwrap() {
        ServerFrame::Response(response) => *response,
        _ => panic!("expected a response"),
    }
}

fn denied<T>(result: Result<T, Status>, code: Code) {
    assert_eq!(
        result.err().expect("request should have failed").code(),
        code
    );
}

async fn challenge(stream: &mut Streaming<LocalOutput>) -> Challenge {
    match stream.message().await.unwrap().unwrap().frame {
        Some(local_output::Frame::Challenge(value)) => value,
        _ => panic!("expected local challenge"),
    }
}

async fn sign(tx: &mpsc::Sender<LocalInput>, signature: Vec<u8>, password: Option<&str>) {
    tx.send(LocalInput {
        frame: Some(local_input::Frame::Proof(LocalProof {
            signature,
            password: password.map(|p| p.as_bytes().to_vec()),
        })),
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn test_v1_local_disabled_does_not_disable_caller_read() {
    let (instance, _, _) = instance().await;
    let (signer, _) = generate_keypair();
    let key = DatabaseKey::new(signer);
    let db = Database::create(&instance, key.clone(), Doc::new())
        .await
        .unwrap();
    let socket = Socket::start(instance, LocalCapabilities::default()).await;
    let sdk = LocalClient::connect(socket.path()).await.unwrap();
    assert_eq!(sdk.capabilities(), LocalCapabilities::default());
    denied(sdk.login("admin", PASSWORD).await, Code::Unimplemented);
    denied(sdk.get_instance_metadata().await, Code::Unimplemented);
    let mut raw = Raw::connect(&socket.path()).await;
    let (tx, mut body, _) = raw
        .start(
            local_command::Operation::OpenLogin(OpenLogin {
                username: "admin".to_owned(),
            }),
            None,
        )
        .await;
    drop(tx);
    denied(body.message().await, Code::Unimplemented);
    let read = ReadClient::connect(socket.path()).await.unwrap();
    assert_eq!(
        read.capture(&key, db.root_id()).await.unwrap().database(),
        db.root_id()
    );
    drop((read, sdk, raw, body));
    socket.stop().await;
}

#[tokio::test]
async fn test_v1_local_gates_every_credential_copy_and_keeps_login_scope() {
    let (instance, admin, signer) = instance().await;
    // Exercise the legacy probe with credentials enabled first; the same
    // request must find the fixture's root copy, not simply a dead endpoint.
    let control = tempfile::tempdir().unwrap();
    let path = control.path().join("legacy.sock");
    let legacy_server = ServiceServer::bind(instance.clone(), &path).await.unwrap();
    let (stop, shutdown) = watch::channel(());
    let task = tokio::spawn(legacy_server.run(shutdown));
    let mut connected = legacy_socket(&path).await;
    assert!(matches!(
        legacy(
            &mut connected,
            &ServiceRequest::TrustedLoginAccount {
                username: "admin".to_owned(),
            }
        )
        .await,
        ServiceResponse::TrustedLoginChallenge { .. }
    ));
    let gated = LocalCapabilities {
        password_gated_credentials: true,
        administration: false,
    };
    assert!(
        ReadServer::bind(instance.clone(), control.path().join("v1.sock"))
            .await
            .unwrap()
            .with_local_capabilities(gated)
            .is_err()
    );
    drop((connected, stop));
    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    let (bob_secret, _) = generate_keypair();
    let (bob_id, _) = local_logins::register_key(
        &instance,
        admin.account().id(),
        "bob",
        BOB_PASSWORD,
        bob_secret,
    )
    .await
    .unwrap();
    let socket = Socket::start(instance.clone(), gated).await;
    let sdk = LocalClient::connect(socket.path()).await.unwrap();
    assert!(sdk.capabilities().password_gated_credentials);
    denied(sdk.list_logins(&signer).await, Code::Unimplemented);
    denied(sdk.login("admin", "wrong").await, Code::PermissionDenied);
    denied(sdk.login("absent", PASSWORD).await, Code::PermissionDenied);
    let login = sdk.login("admin", PASSWORD).await.unwrap();
    let bob = sdk.login("bob", BOB_PASSWORD).await.unwrap();
    assert_eq!(login.login_id(), admin.login_id());
    assert_eq!(bob.login_id(), bob_id);
    assert_eq!(login.account_id(), bob.account_id());
    assert_ne!(login.login_id(), bob.login_id());
    denied(
        sdk.read_login_state(&login, "wrong").await,
        Code::PermissionDenied,
    );
    assert_eq!(
        sdk.read_login_state(&bob, BOB_PASSWORD).await.unwrap(),
        None
    );

    let before = sdk
        .read_login_state(&login, PASSWORD)
        .await
        .unwrap()
        .unwrap();
    let mut revised: local_state::LocalAccountState = serde_json::from_slice(&before).unwrap();
    revised.last_login = Some(123);
    let value = serde_json::to_vec(&revised).unwrap();
    assert!(
        sdk.exchange_login_state(&login, PASSWORD, Some(&before), &value)
            .await
            .unwrap()
    );
    assert!(
        !sdk.exchange_login_state(&login, PASSWORD, Some(&before), &before)
            .await
            .unwrap()
    );
    assert_eq!(
        sdk.read_login_state(&login, PASSWORD)
            .await
            .unwrap()
            .as_deref(),
        Some(value.as_slice())
    );

    let mut raw = Raw::connect(&socket.path()).await;
    // A wire caller can construct selectors the SDK never constructs. Even a
    // valid proof of the chosen signer and a password for the named login do
    // not authorize a different login's ID on the same Account.
    let (tx, mut body, cmd) = raw
        .start(
            local_command::Operation::ReadLoginState(LoginSelector {
                username: "admin".to_owned(),
                login_id: bob_id,
            }),
            Some(&signer),
        )
        .await;
    let proof = challenge(&mut body).await;
    sign(&tx, signer.sign(&transcript(&proof, &cmd)), Some(PASSWORD)).await;
    drop(tx);
    denied(body.message().await, Code::PermissionDenied);

    // The wire probe can observe a successful anchor, but it cannot obtain
    // one without the password or turn the anchor itself into proof.
    for (password, correct) in [(PASSWORD, true), ("wrong", false)] {
        let (tx, mut body, cmd) = raw
            .start(
                local_command::Operation::OpenLogin(OpenLogin {
                    username: "admin".to_owned(),
                }),
                None,
            )
            .await;
        let proof = challenge(&mut body).await;
        tx.send(LocalInput {
            frame: Some(local_input::Frame::LoginPassword(LoginPassword {
                value: password.as_bytes().to_vec(),
            })),
        })
        .await
        .unwrap();
        if correct {
            assert!(matches!(body.message().await.unwrap().unwrap().frame,
                Some(local_output::Frame::Login(anchor)) if anchor.login_id == login.login_id()));
            sign(&tx, bob.signing_key().sign(&transcript(&proof, &cmd)), None).await;
        }
        drop(tx);
        denied(body.message().await, Code::PermissionDenied);
    }

    let legacy_path = socket.dir.path().join("legacy.sock");
    let (stop_legacy, rx) = watch::channel(());
    let legacy_server = ServiceServer::bind(instance.clone(), &legacy_path)
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), legacy_server.run(rx))
            .await
            .unwrap()
            .is_err()
    );
    let legacy_server = ServiceServer::bind(instance.clone(), &legacy_path)
        .await
        .unwrap()
        .without_credentials();
    let legacy_task = tokio::spawn(legacy_server.run(stop_legacy.subscribe()));
    let mut v0 = legacy_socket(&legacy_path).await;
    assert!(matches!(
        legacy(
            &mut v0,
            &ServiceRequest::TrustedLoginAccount {
                username: "admin".to_owned()
            }
        )
        .await,
        ServiceResponse::Unsupported
    ));
    let ServiceResponse::SignerChallenge { challenge } = legacy(
        &mut v0,
        &ServiceRequest::SignerChallenge {
            pubkey: signer.public_key(),
        },
    )
    .await
    else {
        panic!("caller proof remains available")
    };
    assert!(matches!(
        legacy(
            &mut v0,
            &ServiceRequest::TrustedLoginProve {
                signature: create_challenge_response(&challenge, &signer)
            }
        )
        .await,
        ServiceResponse::TrustedLoginOk
    ));
    assert!(matches!(
        legacy(
            &mut v0,
            &ServiceRequest::LocalAccountState {
                login_id: login.login_id().to_owned()
            }
        )
        .await,
        ServiceResponse::Unsupported
    ));

    // Do not allow rotation or release against an older anchor with a
    // mismatched current complete bundle. Seed the latter via the local engine
    // to simulate a preexisting split, not a new public writer.
    let bundle = CredentialBundle::seal(
        login.account_id(),
        std::slice::from_ref(&signer),
        "different fixture password",
    )
    .unwrap();
    revised.credentials = Some(KeyStorage::Encrypted { bundle });
    let split = serde_json::to_vec(&revised).unwrap();
    denied(
        sdk.exchange_login_state(&login, PASSWORD, Some(&value), &split)
            .await,
        Code::PermissionDenied,
    );
    assert!(
        local_state::exchange_raw(&instance, login.login_id(), Some(&value), &split)
            .await
            .unwrap()
    );
    denied(sdk.login("admin", PASSWORD).await, Code::PermissionDenied);
    denied(
        sdk.read_login_state(&login, PASSWORD).await,
        Code::PermissionDenied,
    );

    drop((v0, stop_legacy));
    tokio::time::timeout(Duration::from_secs(3), legacy_task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    drop((sdk, raw));
    socket.stop().await;
}

async fn grant_read(db: &Database, reader: &PrivateKey) {
    let pubkey = reader.public_key();
    db.with_transaction(|tx| async move {
        tx.get_settings()?
            .set_auth_key(&pubkey, AuthKey::active(None, Permission::Read))
            .await
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn test_v1_local_admin_and_target_decisions_are_not_database_read() {
    let (instance, admin, signer) = instance().await;
    instance.enable_sync().await.unwrap();
    let (read_only, _) = generate_keypair();
    let (requester, _) = generate_keypair();
    let db = Database::create(&instance, signer.clone(), Doc::new())
        .await
        .unwrap();
    grant_read(&db, &read_only).await;
    grant_read(
        &instance
            .databases_db()
            .await
            .unwrap()
            .with_key(signer.clone()),
        &read_only,
    )
    .await;
    grant_read(
        &instance.users_db().await.unwrap().with_key(signer.clone()),
        &read_only,
    )
    .await;
    let request = BootstrapRequest {
        tree_id: db.root_id().clone(),
        requesting_pubkey: requester.public_key(),
        requesting_key_name: "fixture requester".to_owned(),
        requested_permission: Permission::Write(2),
        require_direct_key: true,
        timestamp: "2026-01-01T00:00:00Z".to_owned(),
        status: RequestStatus::Pending,
        peer_address: Address::new("fixture", "not routed"),
        metadata: None,
    };
    let expected = request.clone();
    instance
        .sync()
        .unwrap()
        .sync_tree()
        .with_transaction(|tx| async move {
            tx.get_store::<Table<BootstrapRequest>>("bootstrap_requests")
                .await?
                .set("fixture", request)
                .await
        })
        .await
        .unwrap();

    let socket = Socket::start(
        instance.clone(),
        LocalCapabilities {
            password_gated_credentials: true,
            administration: true,
        },
    )
    .await;
    let sdk = LocalClient::connect(socket.path()).await.unwrap();
    let reads = ReadClient::connect(socket.path()).await.unwrap();
    let target_reader = DatabaseKey::new(read_only.clone());
    let target_admin = DatabaseKey::new(signer.clone());
    reads.capture(&target_reader, db.root_id()).await.unwrap();
    reads
        .capture(&target_reader, instance.databases_db_id())
        .await
        .unwrap();
    assert!(matches!(
        reads.capture(&target_admin, instance.users_db_id()).await,
        Err(ReadError::Denied)
    ));
    denied(sdk.list_logins(&read_only).await, Code::PermissionDenied);
    assert_eq!(sdk.list_logins(&signer).await.unwrap(), vec!["admin"]);

    let info = AccountInfo {
        username: "new-local".to_owned(),
        account_id: admin.account().id().clone(),
        credentials: AccountCredentials {
            root_key_id: requester.public_key(),
            bundle: KeyStorage::Encrypted {
                bundle: CredentialBundle::seal(
                    admin.account().id(),
                    std::slice::from_ref(&requester),
                    BOB_PASSWORD,
                )
                .unwrap(),
            },
        },
        created_at: 1,
        status: AccountStatus::Active,
    };
    denied(
        sdk.register_login(&read_only, &info).await,
        Code::PermissionDenied,
    );
    let id = sdk.register_login(&signer, &info).await.unwrap();
    assert_eq!(
        sdk.login("new-local", BOB_PASSWORD)
            .await
            .unwrap()
            .login_id(),
        id
    );
    denied(
        sdk.register_login(&signer, &info).await,
        Code::AlreadyExists,
    );

    let initial = sdk.get_instance_metadata().await.unwrap().unwrap();
    let mut updated = initial.clone();
    updated.sync_db = None;
    assert!(initial.sync_db.is_some());
    denied(
        sdk.set_instance_metadata(&read_only, &updated).await,
        Code::PermissionDenied,
    );
    assert_eq!(
        sdk.get_instance_metadata().await.unwrap().unwrap().sync_db,
        initial.sync_db
    );
    sdk.set_instance_metadata(&signer, &updated).await.unwrap();
    assert_eq!(
        sdk.get_instance_metadata().await.unwrap().unwrap().sync_db,
        None
    );
    sdk.set_instance_metadata(&signer, &initial).await.unwrap();

    denied(
        sdk.pending_access_requests(&target_reader, db.root_id())
            .await,
        Code::PermissionDenied,
    );
    assert_eq!(
        sdk.pending_access_requests(&target_admin, db.root_id())
            .await
            .unwrap(),
        vec![("fixture".to_owned(), expected)]
    );
    denied(
        sdk.finish_access_request(&target_reader, db.root_id(), "fixture", true)
            .await,
        Code::PermissionDenied,
    );
    denied(
        sdk.finish_access_request(&target_admin, db.root_id(), "fixture", false)
            .await,
        Code::FailedPrecondition,
    );
    sdk.finish_access_request(&target_admin, db.root_id(), "fixture", true)
        .await
        .unwrap();
    assert!(
        sdk.pending_access_requests(&target_admin, db.root_id())
            .await
            .unwrap()
            .is_empty()
    );
    assert!(matches!(
        reads
            .capture(&DatabaseKey::new(requester), db.root_id())
            .await,
        Err(ReadError::Denied)
    ));

    // Possession proof for one call is not a reusable connection login.
    let mut raw = Raw::connect(&socket.path()).await;
    let mut signature = None;
    for replay in [false, true] {
        let (tx, mut body, command) = raw
            .start(
                local_command::Operation::ListLogins(ListLogins {}),
                Some(&signer),
            )
            .await;
        let proof = challenge(&mut body).await;
        let chosen = if replay {
            signature.take().unwrap()
        } else {
            let sig = signer.sign(&transcript(&proof, &command));
            signature = Some(sig.clone());
            sig
        };
        sign(&tx, chosen, None).await;
        drop(tx);
        if replay {
            denied(body.message().await, Code::PermissionDenied);
        } else {
            assert!(matches!(
                body.message().await.unwrap().unwrap().frame,
                Some(local_output::Frame::Result(LocalResult {
                    value: Some(local_result::Value::LoginName(_))
                }))
            ));
        }
    }
    drop((sdk, reads, raw));
    socket.stop().await;
}
