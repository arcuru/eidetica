use std::collections::BTreeMap;

use tokio::sync::watch;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{
    Code,
    transport::{Endpoint, Server},
};

use crate::{
    Database, DatabaseKey, ID, NewAccount, Snapshot,
    account::Account,
    auth::{AuthKey, AuthSettings, Permission, SigningAlgorithm},
    backend::{BackendImpl, InstanceSecrets, database::InMemory},
    crdt::Doc,
};

use super::super::{ReadClient, ReadServer};
use super::*;
use list_local_accounts_frame::Frame;
use list_local_accounts_input::Frame as Input;
use local_admin_client::LocalAdminClient;

struct Socket {
    path: std::path::PathBuf,
    producer: Vec<u8>,
    raw: LocalAdminClient<Channel>,
    sdk: ReadClient,
    stop: watch::Sender<()>,
    task: tokio::task::JoinHandle<Result<(), tonic::transport::Error>>,
    _dir: tempfile::TempDir,
}

async fn channel(path: &std::path::Path) -> Channel {
    Endpoint::from_shared(format!("unix:{}", path.display()))
        .unwrap()
        .connect()
        .await
        .unwrap()
}

impl Socket {
    async fn start(instance: &Instance, enabled: bool) -> Self {
        Self::start_with_registration(instance, enabled, false).await
    }

    async fn start_with_registration(
        instance: &Instance,
        listing: bool,
        registration: bool,
    ) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v1.sock");
        let mut server = ReadServer::bind(instance.clone(), &path).await.unwrap();
        if listing {
            server = server.with_list_local_accounts();
        }
        if registration {
            server = server.with_register_local_account();
        }
        let (stop, rx) = watch::channel(());
        let task = tokio::spawn(server.run(rx));
        let channel = channel(&path).await;
        let caps = reads_client::ReadsClient::new(channel.clone())
            .get_capabilities(CapabilityRequest {})
            .await
            .unwrap()
            .into_inner();
        assert_eq!(caps.list_local_accounts, listing);
        assert_eq!(caps.register_local_account, registration);
        assert!(!caps.instance_metadata);
        let raw = LocalAdminClient::new(channel);
        let sdk = ReadClient::connect(&path).await.unwrap();
        Self {
            path,
            producer: caps.producer,
            raw,
            sdk,
            stop,
            task,
            _dir: dir,
        }
    }

    fn request(&self, key: &PrivateKey) -> ListLocalAccountsInput {
        frame(Input::Request(ListLocalAccountsRequest {
            revision: REVISION,
            producer: self.producer.clone(),
            public_key: key.public_key().to_prefixed_string(),
        }))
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

fn frame(frame: Input) -> ListLocalAccountsInput {
    ListLocalAccountsInput { frame: Some(frame) }
}

async fn fixture() -> (Instance, PrivateKey) {
    let (instance, session) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("synthetic-admin"),
    )
    .await
    .unwrap();
    (instance, session.default_signing_key().unwrap())
}

async fn start_proof(
    rpc: &mut LocalAdminClient<Channel>,
    request: ListLocalAccountsInput,
) -> (
    mpsc::Sender<ListLocalAccountsInput>,
    Streaming<ListLocalAccountsFrame>,
    Challenge,
) {
    let (tx, rx) = mpsc::channel(2);
    tx.try_send(request).unwrap();
    let mut request = Request::new(ReceiverStream::new(rx));
    request.set_timeout(CALL_TIMEOUT);
    let mut body = rpc.list_local_accounts(request).await.unwrap().into_inner();
    let Some(Frame::Challenge(challenge)) = body.message().await.unwrap().unwrap().frame else {
        panic!("expected challenge before any names");
    };
    (tx, body, challenge)
}

async fn attempt(
    socket: &mut Socket,
    key: &PrivateKey,
    proof: impl FnOnce(Challenge) -> Option<Vec<u8>>,
) -> Result<Vec<String>, Status> {
    let request = socket.request(key);
    let (tx, mut body, challenge) = start_proof(&mut socket.raw, request).await;
    assert_eq!(challenge.producer, socket.producer);
    if let Some(proof) = proof(challenge) {
        tx.send(frame(Input::Signature(proof))).await.unwrap();
    }
    drop(tx);
    let Some(Frame::Complete(complete)) = body.message().await?.unwrap().frame else {
        panic!("expected explicit completion");
    };
    assert!(body.message().await?.is_none());
    Ok(complete.names)
}

#[tokio::test]
async fn local_admin_listing_is_opt_in_and_requires_current_users_admin() {
    let (instance, admin) = fixture().await;
    let mut disabled = Socket::start(&instance, false).await;
    assert!(matches!(
        disabled.sdk.list_local_accounts(&admin).await,
        Err(ReadError::Unsupported)
    ));
    let request = disabled.request(&admin);
    let error = disabled
        .raw
        .list_local_accounts(tokio_stream::iter([request]))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::Unimplemented);
    disabled.stop().await;

    let unrelated = PrivateKey::generate();
    let app = Database::create(&instance, unrelated.clone(), Doc::new())
        .await
        .unwrap();
    let reader = PrivateKey::generate();
    let temporary = PrivateKey::generate();
    let users = instance.users_db().await.unwrap();
    crate::testing::add_auth_keys(
        &users,
        &[
            (
                &reader.public_key(),
                AuthKey::active(None, Permission::Read),
            ),
            (
                &temporary.public_key(),
                AuthKey::active(None, Permission::Admin(0)),
            ),
        ],
    )
    .await
    .unwrap();
    let service = Socket::start(&instance, true).await;
    assert_eq!(
        service.sdk.list_local_accounts(&admin).await.unwrap(),
        ["synthetic-admin"]
    );
    assert_eq!(
        service.sdk.list_local_accounts(&temporary).await.unwrap(),
        ["synthetic-admin"]
    );
    // The unrelated owner has real app Read, but listing is independent of it.
    service
        .sdk
        .capture(&DatabaseKey::new(unrelated.clone()), app.root_id())
        .await
        .unwrap();
    assert!(matches!(
        service
            .sdk
            .capture(&DatabaseKey::new(admin), instance.users_db_id())
            .await,
        Err(ReadError::Denied)
    ));
    let key = temporary.public_key();
    users
        .with_transaction(|tx| async move { tx.get_settings()?.revoke_auth_key(&key).await })
        .await
        .unwrap();
    for denied in [&unrelated, &reader, &temporary] {
        assert!(matches!(
            service.sdk.list_local_accounts(denied).await,
            Err(ReadError::Denied)
        ));
    }
    service.stop().await;
}

#[tokio::test]
async fn local_admin_listing_accepts_ml_dsa_44_users_admin() {
    let (instance, _) = fixture().await;
    let admin = PrivateKey::generate_with_algorithm(SigningAlgorithm::MlDsa44).unwrap();
    let unauthorized = PrivateKey::generate_with_algorithm(SigningAlgorithm::MlDsa44).unwrap();
    let users = instance.users_db().await.unwrap();
    crate::testing::add_auth_keys(
        &users,
        &[(
            &admin.public_key(),
            AuthKey::active(None, Permission::Admin(0)),
        )],
    )
    .await
    .unwrap();
    let service = Socket::start(&instance, true).await;
    assert_eq!(
        service.sdk.list_local_accounts(&admin).await.unwrap(),
        ["synthetic-admin"]
    );
    assert!(matches!(
        service.sdk.list_local_accounts(&unauthorized).await,
        Err(ReadError::Denied)
    ));
    service.stop().await;
}

#[tokio::test]
async fn local_admin_listing_fails_closed_when_users_database_is_missing() {
    let (instance, admin) = fixture().await;
    let metadata = instance
        .backend()
        .get_instance_metadata()
        .await
        .unwrap()
        .unwrap();
    let empty = InMemory::new();
    empty.set_instance_metadata(&metadata).await.unwrap();
    empty
        .set_instance_secrets(&InstanceSecrets {
            signing_key: instance.signing_key().unwrap().clone(),
        })
        .await
        .unwrap();
    let broken = Instance::open_backend(Box::new(empty)).await.unwrap();
    let service = Socket::start(&broken, true).await;
    assert!(matches!(
        service.sdk.list_local_accounts(&admin).await,
        Err(ReadError::Denied)
    ));
    service.stop().await;
}

#[tokio::test]
async fn local_admin_listing_rejects_missing_wrong_and_replayed_proof() {
    let (instance, admin) = fixture().await;
    let mut service = Socket::start(&instance, true).await;
    let public = admin.public_key().to_prefixed_string();
    let sign = |challenge: &Challenge| admin.sign(&transcript(challenge, &public));
    let mut saved = Vec::new();
    assert_eq!(
        attempt(&mut service, &admin, |challenge| {
            saved = sign(&challenge);
            Some(saved.clone())
        })
        .await
        .unwrap(),
        ["synthetic-admin"]
    );
    for error in [
        attempt(&mut service, &admin, |_| None).await,
        attempt(&mut service, &admin, |_| Some(saved)).await,
        attempt(&mut service, &admin, |mut challenge| {
            challenge.producer[0] ^= 1;
            Some(sign(&challenge))
        })
        .await,
        attempt(&mut service, &admin, |challenge| {
            Some(PrivateKey::generate().sign(&transcript(&challenge, &public)))
        })
        .await,
        attempt(&mut service, &admin, |challenge| {
            let query = super::super::tests::query(
                &DatabaseKey::new(admin.clone()),
                instance.users_db_id(),
            );
            Some(admin.sign(&Plan::parse(query).unwrap().transcript(&challenge)))
        })
        .await,
    ] {
        assert_eq!(error.unwrap_err().code(), Code::PermissionDenied);
    }
    service.stop().await;
}

#[tokio::test]
async fn local_admin_listing_limits_concurrency_and_proof_time() {
    let (instance, admin) = fixture().await;
    let mut service = Socket::start(&instance, true).await;
    let request = service.request(&admin);
    let mut held = Vec::new();
    for _ in 0..ACTIVE_CALLS {
        held.push(start_proof(&mut service.raw, request.clone()).await);
    }
    // A second connection cannot bypass the listing pool.
    let other = ReadClient::connect(&service.path).await.unwrap();
    assert!(matches!(
        other.list_local_accounts(&admin).await,
        Err(ReadError::Limit)
    ));
    let (_tx, mut body, _) = held.remove(0);
    let error = timeout(PROOF_TIMEOUT + Duration::from_secs(1), body.message())
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.code(), Code::DeadlineExceeded);
    assert_eq!(
        other.list_local_accounts(&admin).await.unwrap(),
        ["synthetic-admin"]
    );
    drop((other, body, held));
    service.stop().await;
}

#[tokio::test]
async fn local_admin_listing_rejects_oversized_proof_frame() {
    let (instance, admin) = fixture().await;
    let mut service = Socket::start(&instance, true).await;
    let error = attempt(&mut service, &admin, |_| Some(vec![0; 4 * 1024]))
        .await
        .unwrap_err();
    // The signature payload plus its protobuf envelope exceeds 4 KiB.
    assert_eq!(error.code(), Code::OutOfRange);
    service.stop().await;
}

#[tokio::test]
async fn local_admin_listing_limits_count_and_bytes_without_partial_success() {
    for names in [
        vec!["a".repeat(RESULT_BYTES)],
        (0..MAX_NAMES).map(|i| format!("synthetic-{i}")).collect(),
    ] {
        let (instance, admin) = fixture().await;
        // Listing uses keys only. Add synthetic native directory keys without
        // generating, unlocking or serializing any extra credentials.
        for name in names {
            assert!(
                instance
                    .require_local_engine()
                    .unwrap()
                    .compare_exchange_local_account_record(
                        &format!("login:{name}"),
                        None,
                        b"unused"
                    )
                    .await
                    .unwrap()
            );
        }
        let service = Socket::start(&instance, true).await;
        assert!(matches!(
            service.sdk.list_local_accounts(&admin).await,
            Err(ReadError::Limit)
        ));
        service.stop().await;
    }
}

async fn registration_target(instance: &Instance) -> (Account, PrivateKey) {
    let installation = PrivateKey::generate();
    let mut auth = AuthSettings::new();
    auth.add_key(
        &installation.public_key(),
        AuthKey::active(None, Permission::Admin(0)),
    )
    .unwrap();
    let account = Account::create(instance, installation.clone(), "synthetic-account", auth)
        .await
        .unwrap();
    (account, installation)
}

async fn registration_history(instance: &Instance) -> BTreeMap<ID, Snapshot> {
    let backend = instance.require_local_engine().unwrap();
    let mut history = BTreeMap::new();
    for root in backend.all_roots().await.unwrap() {
        let snapshot = backend.snapshot(&root).await.unwrap();
        history.insert(root, snapshot);
    }
    history
}

async fn registration_rows(instance: &Instance) -> BTreeMap<String, Vec<u8>> {
    let backend = instance.require_local_engine().unwrap();
    let mut rows = BTreeMap::new();
    for name in backend.local_account_names().await.unwrap() {
        let row = backend.local_account_record(&name).await.unwrap().unwrap();
        rows.insert(name, row);
    }
    rows
}

#[tokio::test]
async fn local_admin_registration_sdk_registers_existing_account_without_app_read() {
    let (instance, admin) = fixture().await;
    let (account, installation) = registration_target(&instance).await;
    let app_owner = PrivateKey::generate();
    let app = Database::create(&instance, app_owner.clone(), Doc::new())
        .await
        .unwrap();
    let history = registration_history(&instance).await;
    let rows = registration_rows(&instance).await;
    let socket = Socket::start_with_registration(&instance, false, true).await;
    socket
        .sdk
        .capture(&DatabaseKey::new(app_owner), app.root_id())
        .await
        .unwrap();
    for key in [&admin, &installation] {
        assert!(matches!(
            socket
                .sdk
                .capture(&DatabaseKey::new(key.clone()), app.root_id())
                .await,
            Err(ReadError::Denied)
        ));
    }

    let login = "synthetic-login";
    let password = "synthetic password";
    let login_id = socket
        .sdk
        .register_local_account(
            &admin,
            account.id(),
            &installation,
            NewAccount::with_password(login, password),
        )
        .await
        .unwrap();
    let (stored_id, info) = local_logins::lookup(&instance, login).await.unwrap();
    assert_eq!(stored_id, login_id);
    assert_ne!(login_id, account.id().to_string());
    assert_eq!(&info.account_id, account.id());
    let unlocked = info.credentials.unlock(account.id(), password).unwrap();
    assert_eq!(unlocked.key_ids(), [installation.public_key()]);
    assert_eq!(registration_history(&instance).await, history);

    let registered_rows = registration_rows(&instance).await;
    let mut other_rows = registered_rows.clone();
    assert!(other_rows.remove(&format!("login:{login}")).is_some());
    assert!(other_rows == rows, "registration changed other native rows");
    assert!(matches!(
        socket
            .sdk
            .register_local_account(
                &admin,
                account.id(),
                &installation,
                NewAccount::with_password(login, "synthetic replacement")
            )
            .await,
        Err(ReadError::LoginNameAlreadyExists)
    ));
    let (stored_id, _) = local_logins::lookup(&instance, login).await.unwrap();
    assert_eq!(stored_id, login_id);
    assert!(
        registration_rows(&instance).await == registered_rows,
        "duplicate changed native rows"
    );
    assert_eq!(registration_history(&instance).await, history);
    socket.stop().await;
}

#[tokio::test]
async fn local_admin_registration_sdk_denies_each_wrong_signer_without_mutation() {
    let (instance, admin) = fixture().await;
    let (account, installation) = registration_target(&instance).await;
    // This key is a direct admin on another Account, not on _users or the target.
    let (other_account, app_admin) = registration_target(&instance).await;
    let weaker = PrivateKey::generate();
    crate::testing::add_auth_keys(
        &instance.users_db().await.unwrap(),
        &[(
            &weaker.public_key(),
            AuthKey::active(None, Permission::Admin(20)),
        )],
    )
    .await
    .unwrap();
    let history = registration_history(&instance).await;
    let rows = registration_rows(&instance).await;
    let socket = Socket::start_with_registration(&instance, false, true).await;
    socket
        .sdk
        .capture(&DatabaseKey::new(app_admin.clone()), other_account.id())
        .await
        .unwrap();
    for (admin, installation, login) in [
        (&app_admin, &installation, "synthetic-wrong-admin"),
        (&weaker, &installation, "synthetic-weak-admin"),
        (&admin, &app_admin, "synthetic-wrong-installation"),
    ] {
        assert!(matches!(
            socket
                .sdk
                .register_local_account(
                    admin,
                    account.id(),
                    installation,
                    NewAccount::passwordless(login),
                )
                .await,
            Err(ReadError::Denied)
        ));
        assert!(
            registration_rows(&instance).await == rows,
            "mutated on {login}"
        );
        assert_eq!(registration_history(&instance).await, history);
    }
    socket.stop().await;
}

#[tokio::test]
async fn local_admin_registration_sdk_is_disabled_with_listing_enabled() {
    let (instance, admin) = fixture().await;
    let (account, installation) = registration_target(&instance).await;
    let history = registration_history(&instance).await;
    let rows = registration_rows(&instance).await;
    let socket = Socket::start(&instance, true).await;
    assert_eq!(
        socket.sdk.list_local_accounts(&admin).await.unwrap(),
        ["synthetic-admin"]
    );
    assert!(matches!(
        socket
            .sdk
            .register_local_account(
                &admin,
                account.id(),
                &installation,
                NewAccount::passwordless("synthetic-disabled"),
            )
            .await,
        Err(ReadError::Unsupported)
    ));
    assert!(
        registration_rows(&instance).await == rows,
        "mutated while disabled"
    );
    assert_eq!(registration_history(&instance).await, history);
    socket.stop().await;
}

#[tokio::test]
async fn local_admin_registration_checks_envelope_and_both_proofs_before_insert() {
    use super::super::enrollment::{INPUT_BYTES, transcript as sign_bytes};
    use enrollment_input::Frame::{Claim, Proof};
    let (instance, admin) = fixture().await;
    let (account, installation) = registration_target(&instance).await;
    let socket = Socket::start_with_registration(&instance, false, true).await;
    let rows = registration_rows(&instance).await;
    let mut rpc = enrollment_client::EnrollmentClient::new(channel(&socket.path).await);
    let bundle = crate::account::CredentialBundle::seal(
        account.id(),
        std::slice::from_ref(&installation),
        "synthetic",
    )
    .unwrap();
    let claim = EnrollmentClaim {
        revision: REVISION,
        producer: socket.producer.clone(),
        admin: admin.public_key().to_prefixed_string(),
        account: account.id().to_string(),
        installation: installation.public_key().to_prefixed_string(),
        username: "synthetic-raw".into(),
        bundle: serde_json::to_vec(&bundle).unwrap(),
    };
    let mut malformed = serde_json::to_value(&bundle).unwrap();
    malformed["nonce"] = serde_json::json!([]);
    for (bundle, expected) in [
        (
            serde_json::to_vec(&malformed).unwrap(),
            Code::InvalidArgument,
        ),
        (vec![0; INPUT_BYTES], Code::OutOfRange),
    ] {
        let input = EnrollmentInput {
            frame: Some(Claim(EnrollmentClaim {
                bundle,
                ..claim.clone()
            })),
        };
        let result = rpc
            .register_local_account(tokio_stream::iter([input]))
            .await;
        let err = match result {
            Ok(response) => response.into_inner().message().await.err().unwrap(),
            Err(e) => e,
        };
        assert_eq!(err.code(), expected);
    }
    let mut previous = None;
    for attempt in 0..4 {
        let (tx, rx) = mpsc::channel(2);
        tx.try_send(EnrollmentInput {
            frame: Some(Claim(claim.clone())),
        })
        .unwrap();
        let mut request = Request::new(ReceiverStream::new(rx));
        request.set_timeout(CALL_TIMEOUT);
        let mut body = rpc
            .register_local_account(request)
            .await
            .unwrap()
            .into_inner();
        let Some(enrollment_frame::Frame::Challenge(c)) =
            body.message().await.unwrap().unwrap().frame
        else {
            panic!("missing enrollment challenge")
        };
        let mut proof = EnrollmentProof {
            admin: admin.sign(&sign_bytes(&c, &claim, 0)),
            installation: installation.sign(&sign_bytes(&c, &claim, 1)),
        };
        match attempt {
            0 => {
                previous = Some(proof.clone());
                proof.installation.clear();
            }
            1 => proof = previous.take().unwrap(),
            2 => {
                let mut changed = claim.clone();
                changed.username.push('x');
                proof.admin = admin.sign(&sign_bytes(&c, &changed, 0));
            }
            _ => (),
        }
        tx.send(EnrollmentInput {
            frame: Some(Proof(proof)),
        })
        .await
        .unwrap();
        if attempt == 3 {
            tx.send(EnrollmentInput {
                frame: Some(Claim(claim.clone())),
            })
            .await
            .unwrap();
        }
        drop(tx);
        assert_eq!(
            body.message().await.err().unwrap().code(),
            if attempt == 3 {
                Code::InvalidArgument
            } else {
                Code::PermissionDenied
            }
        );
        assert!(registration_rows(&instance).await == rows);
    }
    drop(rpc);
    socket.stop().await;
}

#[derive(Clone, Copy)]
enum BadCompletion {
    Missing,
    Extra,
    FailedTrailers,
}

#[tonic::async_trait]
impl local_admin_server::LocalAdmin for BadCompletion {
    type ListLocalAccountsStream = Frames;

    async fn list_local_accounts(
        &self,
        request: Request<Streaming<ListLocalAccountsInput>>,
    ) -> Result<Response<Frames>, Status> {
        let script = *self;
        let mut input = request.into_inner();
        Ok(Response::new(Box::pin(async_stream::try_stream! {
            let Some(Input::Request(request)) = input.message().await?.and_then(|m| m.frame) else { panic!("expected request") };
            yield ListLocalAccountsFrame { frame: Some(Frame::Challenge(Challenge { producer: request.producer, nonce: vec![0; 32] })) };
            let proof = input.message().await?;
            assert!(matches!(proof.and_then(|m| m.frame), Some(Input::Signature(_))));
            let tail = input.message().await?;
            assert!(tail.is_none());
            if matches!(script, Self::Missing) { return; }
            let complete = ListLocalAccountsFrame { frame: Some(Frame::Complete(LocalAccountNames { names: vec!["synthetic-admin".into()] })) };
            yield complete.clone();
            match script {
                Self::Extra => yield complete,
                Self::FailedTrailers => Err(Status::unavailable("injected error after complete"))?,
                Self::Missing => unreachable!(),
            }
        })))
    }
}

#[tokio::test]
async fn local_admin_listing_sdk_requires_exact_completion_and_clean_trailers() {
    for script in [
        BadCompletion::Missing,
        BadCompletion::Extra,
        BadCompletion::FailedTrailers,
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v1.sock");
        let incoming = UnixListenerStream::new(tokio::net::UnixListener::bind(&path).unwrap());
        let (stop, rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(
            Server::builder()
                .add_service(local_admin_server::LocalAdminServer::new(script))
                .serve_with_incoming_shutdown(incoming, async {
                    let _ = rx.await;
                }),
        );
        let result = list(
            client(channel(&path).await),
            [0; 16],
            &PrivateKey::generate(),
        )
        .await;
        match script {
            BadCompletion::Extra => assert!(matches!(result, Err(ReadError::InvalidData(_)))),
            _ => assert!(matches!(result, Err(ReadError::Incomplete))),
        }
        drop(stop);
        timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}
