use futures_util::StreamExt;
use tonic::Response;

use crate::{
    auth::{DelegatedTreeRef, PermissionBounds},
    service::read_v1::AccessDecisionError as E,
};

use super::*;
use decide_access_frame::Frame as Reply;
use decide_access_input::Frame as DecisionInput;

fn claim(
    socket: &Socket,
    db: &Database,
    request_id: &str,
    key: &PrivateKey,
) -> DecideAccessRequest {
    DecideAccessRequest {
        revision: REVISION,
        producer: socket.producer.clone(),
        public_key: key.public_key().to_prefixed_string(),
        target: db.root_id().to_string(),
        request_id: request_id.to_owned(),
        decision: AccessDecision::Reject as i32,
    }
}

fn frame(frame: DecisionInput) -> DecideAccessInput {
    DecideAccessInput { frame: Some(frame) }
}

async fn request_status(instance: &Instance, request_id: &str) -> RequestStatus {
    let tx = instance
        .sync()
        .unwrap()
        .sync_tree()
        .new_transaction()
        .await
        .unwrap();
    tx.get_store::<Table<BootstrapRequest>>("bootstrap_requests")
        .await
        .unwrap()
        .get(request_id)
        .await
        .unwrap()
        .status
}

#[tokio::test]
async fn access_decision_opt_in_is_independent_and_does_not_start_sync() {
    let instance = instance().await;
    let owner = PrivateKey::generate();
    let db = database(&instance, &owner).await;
    let (id, _) = record(db.root_id(), RequestStatus::Pending);
    let mut list_only = Socket::with_options(&instance, true, false).await;
    assert!(matches!(
        list_only
            .sdk
            .reject_access_request(db.root_id(), &id, &owner)
            .await,
        Err(E::Unsupported)
    ));
    let request = claim(&list_only, &db, &id, &owner);
    assert_eq!(
        list_only
            .raw
            .decide(tokio_stream::iter([frame(DecisionInput::Request(request))]))
            .await
            .unwrap_err()
            .code(),
        Code::Unimplemented
    );
    list_only.stop().await;

    let decision_only = Socket::with_options(&instance, false, true).await;
    assert!(matches!(
        decision_only
            .sdk
            .list_pending_access_requests(db.root_id(), &owner)
            .await,
        Err(ReadError::Unsupported)
    ));
    assert!(matches!(
        decision_only
            .sdk
            .complete_access_request(db.root_id(), &id, &owner)
            .await,
        Err(E::SyncUnavailable)
    ));
    assert!(instance.sync().is_none());
    decision_only.stop().await;
}

#[tokio::test]
async fn access_decision_requires_current_target_admin_and_never_changes_auth() {
    let instance = instance().await;
    instance.enable_sync().await.unwrap();
    let owner = PrivateKey::generate();
    let reader = PrivateKey::generate();
    let unrelated = PrivateKey::generate();
    let ml_admin = PrivateKey::generate_with_algorithm(SigningAlgorithm::MlDsa44).unwrap();
    let db = database(&instance, &owner).await;
    let other = database(&instance, &unrelated).await;
    let pk = ml_admin.public_key();
    crate::testing::add_auth_keys(
        &db,
        &[
            (
                &reader.public_key(),
                AuthKey::active(None, Permission::Read),
            ),
            (&pk, AuthKey::active(None, Permission::Admin(0))),
        ],
    )
    .await
    .unwrap();
    let first = record(db.root_id(), RequestStatus::Pending);
    let second = record(db.root_id(), RequestStatus::Pending);
    let foreign = record(other.root_id(), RequestStatus::Pending);
    seed(&instance, &[first.clone(), second.clone(), foreign.clone()]).await;
    let socket = Socket::with_options(&instance, false, true).await;
    for key in [&reader, &unrelated] {
        assert!(matches!(
            socket
                .sdk
                .reject_access_request(db.root_id(), &first.0, key)
                .await,
            Err(E::Denied)
        ));
    }
    assert!(matches!(
        socket
            .sdk
            .reject_access_request(db.root_id(), &foreign.0, &owner)
            .await,
        Err(E::NotFound)
    ));
    assert_eq!(
        request_status(&instance, &foreign.0).await,
        RequestStatus::Pending
    );
    assert_eq!(
        request_status(&instance, &first.0).await,
        RequestStatus::Pending
    );

    let before = db.snapshot().await.unwrap();
    socket
        .sdk
        .reject_access_request(db.root_id(), &first.0, &ml_admin)
        .await
        .unwrap();
    let rejected = request_status(&instance, &first.0).await;
    assert!(
        matches!(&rejected, RequestStatus::Rejected { rejected_by, .. } if *rejected_by == SigKey::from_pubkey(&pk).display_id())
    );
    socket
        .sdk
        .reject_access_request(db.root_id(), &first.0, &owner)
        .await
        .unwrap();
    assert!(matches!(
        socket
            .sdk
            .complete_access_request(db.root_id(), &first.0, &owner)
            .await,
        Err(E::Conflict)
    ));
    assert_eq!(rejected, request_status(&instance, &first.0).await);
    assert_eq!(before, db.snapshot().await.unwrap());

    db.with_transaction(|tx| async move { tx.get_settings()?.revoke_auth_key(&pk).await })
        .await
        .unwrap();
    assert!(matches!(
        socket
            .sdk
            .reject_access_request(db.root_id(), &second.0, &ml_admin)
            .await,
        Err(E::Denied)
    ));
    assert_eq!(
        request_status(&instance, &second.0).await,
        RequestStatus::Pending
    );
    socket.stop().await;
}

#[tokio::test]
async fn access_decision_completion_preserves_native_grant_requirements() {
    let instance = instance().await;
    instance.enable_sync().await.unwrap();
    let owner = PrivateKey::generate();
    let member = PrivateKey::generate();
    let db = database(&instance, &owner).await;
    let authority = database(&instance, &member).await;
    let permission = Permission::Write(7);
    let pointer = DelegatedTreeRef {
        permission_bounds: PermissionBounds {
            min: None,
            max: permission,
        },
        tree: crate::auth::TreeReference {
            root: authority.root_id().clone(),
            tips: authority.snapshot().await.unwrap().into_tips(),
        },
    };
    db.with_transaction(|tx| async move { tx.get_settings()?.add_delegated_tree(pointer).await })
        .await
        .unwrap();
    let mut ordinary = record(db.root_id(), RequestStatus::Pending);
    ordinary.1.requesting_pubkey = member.public_key();
    ordinary.1.require_direct_key = false;
    let mut direct = record(db.root_id(), RequestStatus::Pending);
    direct.1.requesting_pubkey = member.public_key();
    seed(&instance, &[ordinary.clone(), direct.clone()]).await;
    let socket = Socket::with_options(&instance, false, true).await;
    let before = db.snapshot().await.unwrap();
    assert!(matches!(
        socket
            .sdk
            .complete_access_request(db.root_id(), &direct.0, &owner)
            .await,
        Err(E::GrantRequired)
    ));
    assert_eq!(
        request_status(&instance, &direct.0).await,
        RequestStatus::Pending
    );
    socket
        .sdk
        .complete_access_request(db.root_id(), &ordinary.0, &owner)
        .await
        .unwrap();
    assert_eq!(before, db.snapshot().await.unwrap());

    let member_key = member.public_key();
    crate::testing::add_auth_keys(
        &db,
        &[(&member_key, AuthKey::active(None, Permission::Read))],
    )
    .await
    .unwrap();
    assert!(matches!(
        socket
            .sdk
            .complete_access_request(db.root_id(), &direct.0, &owner)
            .await,
        Err(E::GrantRequired)
    ));
    let member_copy = member_key.clone();
    db.with_transaction(|tx| async move {
        tx.get_settings()?
            .set_auth_key(&member_copy, AuthKey::active(None, permission))
            .await
    })
    .await
    .unwrap();
    let before = db.snapshot().await.unwrap();
    socket
        .sdk
        .complete_access_request(db.root_id(), &direct.0, &owner)
        .await
        .unwrap();
    let approved = request_status(&instance, &direct.0).await;
    assert!(
        matches!(&approved, RequestStatus::Approved { approved_by, .. } if *approved_by == SigKey::from_pubkey(&owner.public_key()).display_id())
    );
    assert_eq!(before, db.snapshot().await.unwrap());
    db.with_transaction(|tx| async move { tx.get_settings()?.revoke_auth_key(&member_key).await })
        .await
        .unwrap();
    socket
        .sdk
        .complete_access_request(db.root_id(), &direct.0, &owner)
        .await
        .unwrap();
    assert!(matches!(
        socket
            .sdk
            .reject_access_request(db.root_id(), &direct.0, &owner)
            .await,
        Err(E::Conflict)
    ));
    assert_eq!(approved, request_status(&instance, &direct.0).await);
    socket.stop().await;
}

async fn challenge(
    socket: &mut Socket,
    claim: DecideAccessRequest,
) -> (
    mpsc::Sender<DecideAccessInput>,
    Streaming<DecideAccessFrame>,
    Challenge,
) {
    let (tx, rx) = mpsc::channel(1);
    tx.try_send(frame(DecisionInput::Request(claim))).unwrap();
    let mut request = Request::new(ReceiverStream::new(rx));
    request.set_timeout(CALL_TIMEOUT);
    let mut body = socket.raw.decide(request).await.unwrap().into_inner();
    let Some(Reply::Challenge(challenge)) = body.message().await.unwrap().unwrap().frame else {
        panic!("expected decision challenge");
    };
    (tx, body, challenge)
}

#[tokio::test]
async fn access_decision_proof_binds_all_fields_and_requires_explicit_decision() {
    let instance = instance().await;
    instance.enable_sync().await.unwrap();
    let owner = PrivateKey::generate();
    let db = database(&instance, &owner).await;
    let pending = record(db.root_id(), RequestStatus::Pending);
    seed(&instance, std::slice::from_ref(&pending)).await;
    let mut socket = Socket::with_options(&instance, false, true).await;
    let request = claim(&socket, &db, &pending.0, &owner);
    for value in [0, 99] {
        let mut invalid = request.clone();
        invalid.decision = value;
        let mut body = socket
            .raw
            .decide(tokio_stream::iter([frame(DecisionInput::Request(invalid))]))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(
            body.message().await.unwrap_err().code(),
            Code::InvalidArgument
        );
    }
    for field in 0..7 {
        let (tx, mut body, mut challenge) = challenge(&mut socket, request.clone()).await;
        let mut signed = request.clone();
        match field {
            0 => challenge.nonce[0] ^= 1,
            1 => challenge.producer[0] ^= 1,
            2 => signed.request_id = record(db.root_id(), RequestStatus::Pending).0,
            3 => signed.target = record(db.root_id(), RequestStatus::Pending).0,
            4 => signed.public_key = PrivateKey::generate().public_key().to_prefixed_string(),
            5 => signed.decision = AccessDecision::Complete as i32,
            _ => (),
        }
        let message = if field == 6 {
            transcript(&challenge, &socket.claim(&db, &owner))
        } else {
            decisions::transcript(&challenge, &signed)
        };
        tx.send(frame(DecisionInput::Signature(owner.sign(&message))))
            .await
            .unwrap();
        drop(tx);
        assert_eq!(
            body.message().await.unwrap().unwrap().frame,
            Some(Reply::Outcome(AccessDecisionOutcome::Denied as i32))
        );
        assert!(body.message().await.unwrap().is_none());
    }
    assert_eq!(
        request_status(&instance, &pending.0).await,
        RequestStatus::Pending
    );
    socket
        .sdk
        .reject_access_request(db.root_id(), &pending.0, &owner)
        .await
        .unwrap();
    socket.stop().await;
}

#[tokio::test]
async fn access_decision_bounds_slots_frames_and_wait_for_half_close() {
    let instance = instance().await;
    instance.enable_sync().await.unwrap();
    let owner = PrivateKey::generate();
    let db = database(&instance, &owner).await;
    let pending = record(db.root_id(), RequestStatus::Pending);
    seed(&instance, std::slice::from_ref(&pending)).await;
    let mut socket = Socket::with_options(&instance, false, true).await;
    let request = claim(&socket, &db, &pending.0, &owner);
    let mut held = Vec::new();
    for _ in 0..ACTIVE_CALLS {
        let (tx, body, challenge) = challenge(&mut socket, request.clone()).await;
        tx.send(frame(DecisionInput::Signature(
            owner.sign(&decisions::transcript(&challenge, &request)),
        )))
        .await
        .unwrap();
        held.push((tx, body));
    }
    assert!(matches!(
        socket
            .sdk
            .reject_access_request(db.root_id(), &pending.0, &owner)
            .await,
        Err(E::Limit)
    ));
    for (_tx, mut body) in held {
        assert_eq!(
            timeout(CALL_TIMEOUT, body.message())
                .await
                .unwrap()
                .unwrap_err()
                .code(),
            Code::DeadlineExceeded
        );
    }
    let (tx, mut body, _) = challenge(&mut socket, request).await;
    tx.send(frame(DecisionInput::Signature(vec![0; INPUT_BYTES])))
        .await
        .unwrap();
    drop(tx);
    assert_eq!(body.message().await.unwrap_err().code(), Code::OutOfRange);
    assert_eq!(
        request_status(&instance, &pending.0).await,
        RequestStatus::Pending
    );
    socket.stop().await;
}

struct DropReply(AccessRequests);

#[tonic::async_trait]
impl access_requests_server::AccessRequests for DropReply {
    type ListPendingStream = Frames;
    type DecideStream = decisions::Frames;

    async fn list_pending(
        &self,
        _: Request<Streaming<ListPendingInput>>,
    ) -> Result<Response<Frames>, Status> {
        Err(Status::unimplemented("decision test service"))
    }

    async fn decide(
        &self,
        request: Request<Streaming<DecideAccessInput>>,
    ) -> Result<Response<Self::DecideStream>, Status> {
        let mut real = self.0.decision_stream(request.into_inner())?;
        Ok(Response::new(Box::pin(async_stream::try_stream! {
            yield real.next().await.unwrap()?;
            let outcome = real.next().await.unwrap()?;
            assert_eq!(outcome.frame, Some(Reply::Outcome(AccessDecisionOutcome::Recorded as i32)));
            Err(Status::unavailable("reply lost after recording"))?;
        })))
    }
}

#[tokio::test]
async fn access_decision_lost_reply_is_uncertain_even_when_committed() {
    let instance = instance().await;
    instance.enable_sync().await.unwrap();
    let owner = PrivateKey::generate();
    let db = database(&instance, &owner).await;
    let pending = record(db.root_id(), RequestStatus::Pending);
    seed(&instance, std::slice::from_ref(&pending)).await;
    let producer = [8; 16];
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("drop.sock");
    let incoming = UnixListenerStream::new(tokio::net::UnixListener::bind(&path).unwrap());
    let (stop, rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(
        Server::builder()
            .add_service(access_requests_server::AccessRequestsServer::new(
                DropReply(AccessRequests::new(instance.clone(), producer, false, true)),
            ))
            .serve_with_incoming_shutdown(incoming, async {
                let _ = rx.await;
            }),
    );
    assert!(matches!(
        decisions::decide(
            client(channel(&path).await),
            producer,
            db.root_id(),
            &pending.0,
            &owner,
            AccessDecision::Reject
        )
        .await,
        Err(E::Uncertain)
    ));
    assert!(matches!(
        request_status(&instance, &pending.0).await,
        RequestStatus::Rejected { .. }
    ));
    drop(stop);
    timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
