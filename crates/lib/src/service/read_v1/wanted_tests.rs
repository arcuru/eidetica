use prost::Message;
use tokio::sync::{mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{
    Streaming,
    transport::{Channel, Endpoint},
};

use super::{ReadServer, wanted::Method, wire::*};
use crate::{
    AccountSession, ID, Instance, NewAccount, PrivateKey, account::AccountStatus,
    backend::database::InMemory, crdt::Doc,
};
use wanted_frame::Frame;
use wanted_input::Frame as Input;

mod status_only {
    include!(concat!(
        env!("OUT_DIR"),
        "/read_v1_blob_status/eidetica.service.v1.rs"
    ));
}

#[test]
fn wanted_capability_cross_decodes_with_blob_status() {
    for blob_status in [false, true] {
        let old = status_only::Capabilities {
            revision: REVISION,
            producer: vec![42; 16],
            blob_status,
        };
        let old_bytes = old.encode_to_vec();
        let mut current = Capabilities::decode(old_bytes.as_slice()).unwrap();
        assert_eq!(current.revision, old.revision);
        assert_eq!(current.producer, old.producer);
        assert_eq!(current.blob_status, old.blob_status);
        assert!(!current.wanted_blobs);
        assert_eq!(current.encode_to_vec(), old_bytes);
        let disabled = [old_bytes.as_slice(), &[0xe8, 0x01, 0x00]].concat();
        assert_eq!(Capabilities::decode(disabled.as_slice()).unwrap(), current);
        current.wanted_blobs = true;
        let enabled = current.encode_to_vec();
        assert_eq!(
            enabled,
            [old_bytes.as_slice(), &[0xe8, 0x01, 0x01]].concat()
        );
        assert_eq!(
            status_only::Capabilities::decode(enabled.as_slice()).unwrap(),
            old
        );
    }
}

type Rpc = reads_client::ReadsClient<Channel>;
struct Call {
    send: mpsc::Sender<WantedInput>,
    body: Streaming<WantedFrame>,
}

impl Call {
    async fn start(rpc: &mut Rpc, method: Method, query: &WantedQuery) -> Self {
        let (send, recv) = mpsc::channel(1);
        send.try_send(WantedInput {
            frame: Some(Input::Query(query.clone())),
        })
        .unwrap();
        let request = ReceiverStream::new(recv);
        let body = match method {
            Method::Read => rpc.wanted_blobs(request).await,
            Method::Replace => rpc.set_wanted_blobs(request).await,
        }
        .unwrap()
        .into_inner();
        Self { send, body }
    }

    async fn challenge(&mut self) -> Challenge {
        let Some(Frame::Challenge(challenge)) = self.body.message().await.unwrap().unwrap().frame
        else {
            panic!("missing challenge")
        };
        challenge
    }

    async fn finish(self, proof: Option<Vec<u8>>) -> Frame {
        self.try_finish(proof).await.unwrap()
    }

    async fn try_finish(mut self, proof: Option<Vec<u8>>) -> Result<Frame, tonic::Status> {
        if let Some(signature) = proof {
            self.send
                .send(WantedInput {
                    frame: Some(Input::Signature(signature)),
                })
                .await
                .unwrap();
        }
        drop(self.send);
        let frame = self.body.message().await?.unwrap().frame.unwrap();
        assert!(self.body.message().await?.is_none());
        Ok(frame)
    }
}

fn query(login: &AccountSession, database: &ID) -> WantedQuery {
    WantedQuery {
        revision: REVISION,
        username: login.username().into(),
        login_id: login.login_id().into(),
        database: database.to_string(),
        cids: vec![],
    }
}

#[tokio::test]
async fn wanted_proof_binds_one_call_and_rechecks_active_login() {
    let (instance, mut owner) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
            .await
            .unwrap();
    let key = owner.get_default_key().unwrap();
    let db = owner.create_database(Doc::new(), &key).await.unwrap();
    let info = owner.account_info().unwrap();
    let root = &info.credentials.root_key_id;
    let signing = owner.get_signing_key(root).unwrap();
    let account = owner.account().id();
    owner
        .admin()
        .await
        .unwrap()
        .register_account_login(account, signing.clone(), NewAccount::passwordless("alias"))
        .await
        .unwrap();
    let alias = instance.login_account("alias", "").await.unwrap();
    assert_ne!(owner.login_id(), alias.login_id());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wanted.sock");
    let server = ReadServer::bind(instance.clone(), &path)
        .await
        .unwrap()
        .with_wanted_blobs();
    let (stop, shutdown) = watch::channel(());
    let task = tokio::spawn(server.run(shutdown));
    let channel = Endpoint::from_shared(format!("unix:{}", path.display()))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut rpc = Rpc::new(channel);
    let denied = Frame::Failure(WantedFailure::WantedDenied.into());
    let cid = ID::from_bytes(b"absent");
    let read = query(&owner, db.root_id());
    let mut replace = read.clone();
    replace.cids.push(cid.to_string());
    for method in [Method::Read, Method::Replace] {
        let mut unsupported = read.clone();
        unsupported.revision += 1;
        assert_eq!(
            Call::start(&mut rpc, method, &unsupported)
                .await
                .finish(None)
                .await,
            Frame::Failure(WantedFailure::WantedUnsupported.into())
        );
        for name in [db.root_id().to_string(), format!("{cid}a")] {
            let mut invalid = replace.clone();
            invalid.cids.push(name);
            let mut call = Call::start(&mut rpc, method, &invalid).await;
            let proof =
                signing.sign(&invalid.transcript(method, &call.challenge().await, account, root));
            assert_eq!(
                call.finish(Some(proof)).await,
                Frame::Failure(WantedFailure::WantedInvalid.into())
            );
        }
        let mut invalid_database = read.clone();
        invalid_database.database = "b".repeat(126);
        let mut call = Call::start(&mut rpc, method, &invalid_database).await;
        let proof = signing.sign(&invalid_database.transcript(
            method,
            &call.challenge().await,
            account,
            root,
        ));
        assert_eq!(
            call.finish(Some(proof)).await,
            Frame::Failure(WantedFailure::WantedInvalid.into())
        );
        let mut oversized = replace.clone();
        oversized.cids = vec![cid.to_string(); MESSAGE_BYTES / (cid.to_string().len() + 2) + 1];
        assert_eq!(
            Call::start(&mut rpc, method, &oversized)
                .await
                .try_finish(None)
                .await
                .unwrap_err()
                .code(),
            tonic::Code::OutOfRange
        );
    }
    assert!(db.wanted_blobs().await.unwrap().is_empty());
    let engine = instance.require_local_engine().unwrap();
    let original = engine
        .local_account_record("login:owner")
        .await
        .unwrap()
        .unwrap();
    for (method, request) in [(Method::Replace, &replace), (Method::Read, &read)] {
        let mut call = Call::start(&mut rpc, method, request).await;
        let challenge = call.challenge().await;
        let signature = signing.sign(&request.transcript(method, &challenge, account, root));
        let expected = if method == Method::Replace {
            vec![]
        } else {
            vec![cid.to_string()]
        };
        assert_eq!(
            call.finish(Some(signature.clone())).await,
            Frame::Complete(WantedSet { cids: expected })
        );
        let mut replay = Call::start(&mut rpc, method, request).await;
        assert_ne!(replay.challenge().await.nonce, challenge.nonce);
        assert_eq!(replay.finish(Some(signature)).await, denied);

        let mut missing = request.clone();
        missing.username = "missing".into();
        assert_eq!(
            Call::start(&mut rpc, method, &missing)
                .await
                .finish(None)
                .await,
            denied
        );
        let mut wrong = request.clone();
        wrong.login_id = alias.login_id().into();
        let mut call = Call::start(&mut rpc, method, &wrong).await;
        let proof = signing.sign(&wrong.transcript(method, &call.challenge().await, account, root));
        assert_eq!(call.finish(Some(proof)).await, denied);

        for change in ["key", "login", "method", "database", "payload"] {
            let mut call = Call::start(&mut rpc, method, request).await;
            let challenge = call.challenge().await;
            let mut signed = request.clone();
            let mut operation = method;
            let mut signer = signing.clone();
            match change {
                "key" => signer = PrivateKey::generate(),
                "login" => {
                    signed.username = alias.username().into();
                    signed.login_id = alias.login_id().into();
                }
                "method" => {
                    operation = if method == Method::Read {
                        Method::Replace
                    } else {
                        Method::Read
                    }
                }
                "database" => signed.database = account.to_string(),
                _ => signed.cids.push(cid.to_string()),
            }
            let proof = signer.sign(&signed.transcript(operation, &challenge, account, root));
            assert_eq!(call.finish(Some(proof)).await, denied, "{change}");
        }

        // Synthetic directory changes after the challenge, before applying proof.
        for change in ["disabled", "account", "root", "login", "username"] {
            let mut call = Call::start(&mut rpc, method, request).await;
            let proof =
                signing.sign(&request.transcript(method, &call.challenge().await, account, root));
            let mut modified = info.clone();
            let mut login_id = owner.login_id();
            match change {
                "disabled" => modified.status = AccountStatus::Disabled,
                "account" => modified.account_id = db.root_id().clone(),
                "root" => modified.credentials.root_key_id = PrivateKey::generate().public_key(),
                "login" => login_id = alias.login_id(),
                _ => modified.username = alias.username().into(),
            }
            let bytes =
                serde_json::to_vec(&serde_json::json!({"info":modified, "login_id":login_id}))
                    .unwrap();
            assert!(
                engine
                    .compare_exchange_local_account_record("login:owner", Some(&original), &bytes)
                    .await
                    .unwrap()
            );
            if change == "username" {
                // A malformed directory record is a failure, not a missing set.
                assert_eq!(
                    call.try_finish(Some(proof)).await.unwrap_err().code(),
                    tonic::Code::Internal
                );
            } else {
                assert_eq!(call.finish(Some(proof)).await, denied, "{change}");
            }
            if change == "disabled" {
                assert_eq!(
                    Call::start(&mut rpc, method, request)
                        .await
                        .finish(None)
                        .await,
                    denied
                );
            }
            assert!(
                engine
                    .compare_exchange_local_account_record("login:owner", Some(&bytes), &original)
                    .await
                    .unwrap()
            );
        }
    }
    // The same root may freshly prove the other login, not inherit the first set.
    let alias_query = query(&alias, db.root_id());
    let mut call = Call::start(&mut rpc, Method::Read, &alias_query).await;
    let proof =
        signing.sign(&alias_query.transcript(Method::Read, &call.challenge().await, account, root));
    assert_eq!(
        call.finish(Some(proof)).await,
        Frame::Complete(WantedSet { cids: vec![] })
    );
    assert_eq!(db.wanted_blobs().await.unwrap(), vec![cid]);
    drop((rpc, stop));
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn wanted_disabled_rejects_direct_calls_even_with_status() {
    let (instance, login) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
            .await
            .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("status.sock");
    let server = ReadServer::bind(instance, &path)
        .await
        .unwrap()
        .with_blob_status();
    let (stop, shutdown) = watch::channel(());
    let task = tokio::spawn(server.run(shutdown));
    let channel = Endpoint::from_shared(format!("unix:{}", path.display()))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut rpc = Rpc::new(channel);
    let caps = rpc
        .get_capabilities(CapabilityRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(caps.blob_status && !caps.wanted_blobs);
    let request = query(&login, login.account().id());
    for method in [Method::Read, Method::Replace] {
        assert_eq!(
            Call::start(&mut rpc, method, &request)
                .await
                .finish(None)
                .await,
            Frame::Failure(WantedFailure::WantedUnsupported.into())
        );
    }
    drop((rpc, stop));
    task.await.unwrap().unwrap();
}
