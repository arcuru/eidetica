use std::pin::Pin;

use futures_util::Stream;
use tokio::{
    sync::mpsc,
    time::{Instant, timeout, timeout_at},
};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Status, Streaming, transport::Channel};

use crate::{
    Error, ID, PrivateKey,
    auth::{AuthError, PublicKey, SigKey, generate_challenge},
    service::read_v1::AccessDecisionError,
    sync::SyncError,
};

use super::{
    AccessRequests, CALL_TIMEOUT, PROOF_TIMEOUT, WORK_TIMEOUT,
    wire::{self, *},
};
use decide_access_frame::Frame;
use decide_access_input::Frame as Input;

type Outcome = AccessDecisionOutcome;
pub(crate) type Frames = Pin<Box<dyn Stream<Item = Result<DecideAccessFrame, Status>> + Send>>;

impl AccessRequests {
    pub(super) fn decision_stream(
        &self,
        mut input: Streaming<DecideAccessInput>,
    ) -> Result<Frames, Status> {
        let permit = self
            .decision_calls
            .as_ref()
            .ok_or_else(|| Status::unimplemented("access decisions are disabled"))?
            .clone()
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("access decision call limit reached"))?;
        let instance = self.instance.clone();
        let producer = self.producer;
        let proof_deadline = Instant::now() + PROOF_TIMEOUT;
        Ok(Box::pin(async_stream::try_stream! {
            let _permit = permit;
            let Some(Input::Request(claim)) = input_at(&mut input, proof_deadline).await? else {
                Err(Status::invalid_argument("expected access decision request"))?;
                return;
            };
            if claim.revision != REVISION {
                Err(Status::unimplemented("unsupported service revision"))?;
            }
            if claim.producer.as_slice() != producer {
                Err(Status::invalid_argument("unrecognized access decision producer"))?;
            }
            let reject = match AccessDecision::try_from(claim.decision) {
                Ok(AccessDecision::Complete) => false,
                Ok(AccessDecision::Reject) => true,
                _ => Err(Status::invalid_argument("explicit access decision required"))?,
            };
            let target = wire::id(&claim.target).map_err(|_| Status::invalid_argument("invalid target ID"))?;
            wire::id(&claim.request_id).map_err(|_| Status::invalid_argument("invalid request ID"))?;
            let key = PublicKey::from_prefixed_string(&claim.public_key)
                .ok().filter(|key| key.to_prefixed_string() == claim.public_key)
                .ok_or_else(|| Status::invalid_argument("invalid signing key"))?;
            let challenge = Challenge { producer: producer.to_vec(), nonce: generate_challenge() };
            yield DecideAccessFrame { frame: Some(Frame::Challenge(challenge.clone())) };
            let proved = match input_at(&mut input, proof_deadline).await? {
                Some(Input::Signature(proof)) => key.verify(&transcript(&challenge, &claim), &proof).is_ok(),
                _ => false,
            };
            let outcome = if !proved {
                Outcome::Denied
            } else {
                if input_at(&mut input, proof_deadline).await?.is_some() {
                    Err(Status::invalid_argument("request must end after proof"))?;
                }
                drop(input);
                if let Some(sync) = instance.sync() {
                    // Dropping this future bounds service work, not the effects of a
                    // commit that has already started or finished.
                    let result = timeout(WORK_TIMEOUT, sync.finish_access_request(
                        &target, &claim.request_id, &key, &SigKey::from_pubkey(&key), reject,
                    )).await.map_err(|_| Status::deadline_exceeded("access decision timed out"))?;
                    decision_outcome(result)?
                } else {
                    Outcome::SyncUnavailable
                }
            };
            yield DecideAccessFrame { frame: Some(Frame::Outcome(outcome as i32)) };
        }))
    }
}

fn decision_outcome(result: crate::Result<()>) -> Result<Outcome, Status> {
    match result {
        Ok(()) => Ok(Outcome::Recorded),
        Err(Error::Auth(err)) if matches!(*err, AuthError::PermissionDenied { .. }) => {
            Ok(Outcome::Denied)
        }
        Err(Error::Sync(err)) => match *err {
            SyncError::AccessGrantRequired => Ok(Outcome::GrantRequired),
            SyncError::RequestNotFound(_) => Ok(Outcome::NotFound),
            SyncError::InvalidRequestState { .. } => Ok(Outcome::Conflict),
            _ => Err(Status::internal("access decision failed")),
        },
        Err(_) => Err(Status::internal("access decision failed")),
    }
}

async fn input_at(
    input: &mut Streaming<DecideAccessInput>,
    deadline: Instant,
) -> Result<Option<Input>, Status> {
    let timed_out = || Status::deadline_exceeded("access decision proof timed out");
    if Instant::now() >= deadline {
        return Err(timed_out());
    }
    timeout_at(deadline, input.message())
        .await
        .map_err(|_| timed_out())??
        .map(|m| {
            m.frame
                .ok_or_else(|| Status::invalid_argument("unknown input frame"))
        })
        .transpose()
}

pub(super) fn transcript(challenge: &Challenge, claim: &DecideAccessRequest) -> Vec<u8> {
    let mut bytes = b"eidetica.service.v1/AccessRequests/Decide\0".to_vec();
    bytes.extend_from_slice(&claim.revision.to_be_bytes());
    bytes.extend_from_slice(&challenge.producer);
    bytes.extend_from_slice(&challenge.nonce);
    for text in [&claim.public_key, &claim.target, &claim.request_id] {
        bytes.extend_from_slice(&(text.len() as u32).to_be_bytes());
        bytes.extend_from_slice(text.as_bytes());
    }
    bytes.extend_from_slice(&claim.decision.to_be_bytes());
    bytes
}

pub(in crate::service::read_v1) async fn decide(
    mut rpc: access_requests_client::AccessRequestsClient<Channel>,
    producer: [u8; 16],
    target: &ID,
    request_id: &str,
    key: &PrivateKey,
    decision: AccessDecision,
) -> Result<(), AccessDecisionError> {
    use AccessDecisionError as E;
    let target = target.to_string();
    wire::id(&target).map_err(|_| E::InvalidInput)?;
    wire::id(request_id).map_err(|_| E::InvalidInput)?;
    let claim = DecideAccessRequest {
        revision: REVISION,
        producer: producer.to_vec(),
        public_key: key.public_key().to_prefixed_string(),
        target,
        request_id: request_id.to_owned(),
        decision: decision as i32,
    };
    let (send, recv) = mpsc::channel(1);
    send.try_send(DecideAccessInput {
        frame: Some(Input::Request(claim.clone())),
    })
    .map_err(|_| E::Incomplete)?;
    let mut request = Request::new(ReceiverStream::new(recv));
    request.set_timeout(CALL_TIMEOUT);
    // A single future owns both phases; track whether the outer timeout can
    // still safely report a pre-proof failure.
    let mut submitting = false;
    timeout(CALL_TIMEOUT, async {
        let mut body = rpc
            .decide(request)
            .await
            .map_err(before_proof)?
            .into_inner();
        let Some(Frame::Challenge(challenge)) = body
            .message()
            .await
            .map_err(before_proof)?
            .and_then(|m| m.frame)
        else {
            return Err(E::Incomplete);
        };
        if challenge.producer.as_slice() != producer || challenge.nonce.len() != 32 {
            return Err(E::InvalidInput);
        }
        let proof = key.sign(&transcript(&challenge, &claim));
        submitting = true;
        send.send(DecideAccessInput {
            frame: Some(Input::Signature(proof)),
        })
        .await
        .map_err(|_| E::Uncertain)?;
        drop(send);
        let Some(Frame::Outcome(outcome)) = body
            .message()
            .await
            .map_err(|_| E::Uncertain)?
            .and_then(|m| m.frame)
        else {
            return Err(E::Uncertain);
        };
        if !matches!(body.message().await, Ok(None)) {
            return Err(E::Uncertain);
        }
        match Outcome::try_from(outcome) {
            Ok(Outcome::Recorded) => Ok(()),
            Ok(Outcome::Denied) => Err(E::Denied),
            Ok(Outcome::SyncUnavailable) => Err(E::SyncUnavailable),
            Ok(Outcome::GrantRequired) => Err(E::GrantRequired),
            Ok(Outcome::NotFound) => Err(E::NotFound),
            Ok(Outcome::Conflict) => Err(E::Conflict),
            _ => Err(E::Uncertain),
        }
    })
    .await
    .unwrap_or(Err(if submitting {
        E::Uncertain
    } else {
        E::Incomplete
    }))
}

fn before_proof(status: Status) -> AccessDecisionError {
    use AccessDecisionError as E;
    match status.code() {
        tonic::Code::Unimplemented => E::Unsupported,
        tonic::Code::ResourceExhausted => E::Limit,
        tonic::Code::InvalidArgument | tonic::Code::OutOfRange => E::InvalidInput,
        _ => E::Incomplete,
    }
}
