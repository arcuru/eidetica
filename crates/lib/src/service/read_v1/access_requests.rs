use std::{io::Cursor, pin::Pin, sync::Arc, time::Duration};

use futures_util::Stream;
use prost::Message;
use tokio::{
    sync::{Semaphore, mpsc},
    time::{Instant, timeout, timeout_at},
};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming, transport::Channel};

use crate::{
    ID, Instance, PrivateKey,
    auth::{PublicKey, SigKey, generate_challenge},
    sync::{BootstrapRequest, RequestStatus},
};

use super::{
    ReadError,
    server::PROOF_TIMEOUT,
    wire::{self, *},
};
use list_pending_frame::Frame;
use list_pending_input::Frame as Input;

pub(super) mod decisions;

// Includes room for the canonical ML-DSA-44 key and target or the raw signature.
pub(super) const INPUT_BYTES: usize = 4 * 1024;
pub(super) const OUTPUT_BYTES: usize = 64 * 1024;
const MAX_RECORDS: usize = 1024;
const ACTIVE_CALLS: usize = 4;
const WORK_TIMEOUT: Duration = Duration::from_secs(3);
const CALL_TIMEOUT: Duration = Duration::from_secs(7);

type Frames = Pin<Box<dyn Stream<Item = Result<ListPendingFrame, Status>> + Send>>;

pub(super) struct AccessRequests {
    instance: Instance,
    producer: [u8; 16],
    calls: Option<Arc<Semaphore>>,
    decision_calls: Option<Arc<Semaphore>>,
}

impl AccessRequests {
    pub(super) fn new(instance: Instance, producer: [u8; 16], list: bool, decide: bool) -> Self {
        Self {
            instance,
            producer,
            calls: list.then(|| Arc::new(Semaphore::new(ACTIVE_CALLS))),
            decision_calls: decide.then(|| Arc::new(Semaphore::new(ACTIVE_CALLS))),
        }
    }
}

#[tonic::async_trait]
impl access_requests_server::AccessRequests for AccessRequests {
    type ListPendingStream = Frames;
    type DecideStream = decisions::Frames;

    async fn decide(
        &self,
        request: Request<Streaming<DecideAccessInput>>,
    ) -> Result<Response<Self::DecideStream>, Status> {
        self.decision_stream(request.into_inner())
            .map(Response::new)
    }

    async fn list_pending(
        &self,
        request: Request<Streaming<ListPendingInput>>,
    ) -> Result<Response<Frames>, Status> {
        let permit = self
            .calls
            .as_ref()
            .ok_or_else(|| Status::unimplemented("pending access request listing is disabled"))?
            .clone()
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("pending access request call limit reached"))?;
        let mut input = request.into_inner();
        let instance = self.instance.clone();
        let producer = self.producer;
        let proof_deadline = Instant::now() + PROOF_TIMEOUT;
        let frames = async_stream::try_stream! {
            let _permit = permit;
            let Some(Input::Request(request)) = input_at(&mut input, proof_deadline).await? else {
                Err(Status::invalid_argument("expected pending access list request"))?;
                return;
            };
            if request.revision != REVISION {
                Err(Status::unimplemented("unsupported service revision"))?;
            }
            if request.producer.as_slice() != producer {
                Err(Status::invalid_argument("unrecognized pending access producer"))?;
            }
            let target = wire::id(&request.target)
                .map_err(|_| Status::invalid_argument("invalid target ID"))?;
            let key = PublicKey::from_prefixed_string(&request.public_key)
                .ok().filter(|key| key.to_prefixed_string() == request.public_key)
                .ok_or_else(|| Status::invalid_argument("invalid signing key"))?;
            let challenge = Challenge { producer: producer.to_vec(), nonce: generate_challenge() };
            yield ListPendingFrame { frame: Some(Frame::Challenge(challenge.clone())) };

            let denied = || Status::permission_denied("pending access proof or permission denied");
            let Some(Input::Signature(proof)) = input_at(&mut input, proof_deadline).await? else {
                Err(denied())?;
                return;
            };
            key.verify(&transcript(&challenge, &request), &proof).map_err(|_| denied())?;
            if input_at(&mut input, proof_deadline).await?.is_some() {
                Err(Status::invalid_argument("request must end after proof"))?;
            }
            drop(input);
            let sync = instance.sync()
                .ok_or_else(|| Status::failed_precondition("Sync is not enabled"))?;
            let deadline = Instant::now() + WORK_TIMEOUT;
            let timed_out = || Status::deadline_exceeded("pending access listing timed out");
            let records = timeout_at(deadline, sync.pending_access_requests_for(
                &target, &key, &SigKey::from_pubkey(&key),
            )).await.map_err(|_| timed_out())?.map_err(|err| {
                if err.is_permission_denied() { denied() }
                else { Status::internal("pending access listing failed") }
            })?;
            let complete = encode(request.target, &records)?;
            if Instant::now() >= deadline {
                Err(timed_out())?;
            }
            yield complete;
        };
        Ok(Response::new(Box::pin(frames)))
    }
}

fn encode(
    target: String,
    records: &[(String, BootstrapRequest)],
) -> Result<ListPendingFrame, Status> {
    if records.len() > MAX_RECORDS {
        return Err(Status::resource_exhausted(
            "pending access list count limit reached",
        ));
    }
    // Bound serialization as well as the envelope. Write into a fixed slice, not
    // a growable buffer: requester-provided metadata can be larger than the cap.
    let too_large = || Status::resource_exhausted("pending access list byte limit reached");
    let mut json = vec![0; OUTPUT_BYTES];
    let mut buffer = Cursor::new(json.as_mut_slice());
    serde_json::to_writer(&mut buffer, records).map_err(|err| {
        if err.io_error_kind() == Some(std::io::ErrorKind::WriteZero) {
            too_large()
        } else {
            Status::internal("pending access list encoding failed")
        }
    })?;
    let size = buffer.position() as usize;
    json.truncate(size);
    let complete = ListPendingFrame {
        frame: Some(Frame::Complete(PendingAccessRequests {
            target,
            records_json: json,
        })),
    };
    if complete.encoded_len() > OUTPUT_BYTES {
        return Err(too_large());
    }
    Ok(complete)
}

async fn input_at(
    input: &mut Streaming<ListPendingInput>,
    deadline: Instant,
) -> Result<Option<Input>, Status> {
    let timed_out = || Status::deadline_exceeded("pending access proof timed out");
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

fn transcript(challenge: &Challenge, request: &ListPendingRequest) -> Vec<u8> {
    let mut bytes = b"eidetica.service.v1/AccessRequests/ListPending\0".to_vec();
    bytes.extend_from_slice(&challenge.producer);
    bytes.extend_from_slice(&challenge.nonce);
    // Both sides use canonical text. Delimit the two variable-sized fields.
    bytes.extend_from_slice(&(request.public_key.len() as u32).to_be_bytes());
    bytes.extend_from_slice(request.public_key.as_bytes());
    bytes.extend_from_slice(request.target.as_bytes());
    bytes
}

pub(super) fn client(channel: Channel) -> access_requests_client::AccessRequestsClient<Channel> {
    access_requests_client::AccessRequestsClient::new(channel)
        .max_encoding_message_size(INPUT_BYTES)
        .max_decoding_message_size(OUTPUT_BYTES)
}

pub(super) async fn list(
    mut rpc: access_requests_client::AccessRequestsClient<Channel>,
    producer: [u8; 16],
    target: &ID,
    key: &PrivateKey,
) -> Result<Vec<(String, BootstrapRequest)>, ReadError> {
    let target_text = target.to_string();
    wire::id(&target_text)?;
    let claim = ListPendingRequest {
        revision: REVISION,
        producer: producer.to_vec(),
        public_key: key.public_key().to_prefixed_string(),
        target: target_text,
    };
    let (send, recv) = mpsc::channel(1);
    send.try_send(ListPendingInput {
        frame: Some(Input::Request(claim.clone())),
    })
    .map_err(|_| ReadError::Incomplete)?;
    let mut request = Request::new(ReceiverStream::new(recv));
    request.set_timeout(CALL_TIMEOUT);
    timeout(CALL_TIMEOUT, async {
        let mut body = rpc
            .list_pending(request)
            .await
            .map_err(status_error)?
            .into_inner();
        let Some(Frame::Challenge(challenge)) = body
            .message()
            .await
            .map_err(status_error)?
            .and_then(|m| m.frame)
        else {
            return Err(ReadError::Incomplete);
        };
        if challenge.producer.as_slice() != producer || challenge.nonce.len() != 32 {
            return Err(ReadError::InvalidData(
                "unrecognized pending access producer or challenge",
            ));
        }
        send.send(ListPendingInput {
            frame: Some(Input::Signature(key.sign(&transcript(&challenge, &claim)))),
        })
        .await
        .map_err(|_| ReadError::Incomplete)?;
        drop(send);
        let Some(Frame::Complete(complete)) = body
            .message()
            .await
            .map_err(status_error)?
            .and_then(|m| m.frame)
        else {
            return Err(ReadError::Incomplete);
        };
        match body.message().await {
            Ok(None) => decode(complete, &claim.target, target),
            Ok(Some(_)) => Err(ReadError::InvalidData(
                "frame after pending access list completion",
            )),
            Err(_) => Err(ReadError::Incomplete),
        }
    })
    .await
    .map_err(|_| ReadError::Incomplete)?
}

fn decode(
    complete: PendingAccessRequests,
    target_text: &str,
    target: &ID,
) -> Result<Vec<(String, BootstrapRequest)>, ReadError> {
    if complete.target != target_text {
        return Err(ReadError::InvalidData(
            "pending access list target mismatch",
        ));
    }
    let records: Vec<(String, BootstrapRequest)> =
        serde_json::from_slice(&complete.records_json)
            .map_err(|_| ReadError::InvalidData("invalid pending access records"))?;
    if records.len() > MAX_RECORDS {
        return Err(ReadError::Limit);
    }
    for (id, record) in &records {
        wire::id(id)?;
        if &record.tree_id != target || record.status != RequestStatus::Pending {
            return Err(ReadError::InvalidData(
                "record is not pending for the requested target",
            ));
        }
    }
    Ok(records)
}

fn status_error(status: Status) -> ReadError {
    match status.code() {
        tonic::Code::Unimplemented => ReadError::Unsupported,
        tonic::Code::FailedPrecondition => ReadError::SyncUnavailable,
        tonic::Code::ResourceExhausted => ReadError::Limit,
        tonic::Code::PermissionDenied => ReadError::Denied,
        tonic::Code::InvalidArgument => ReadError::InvalidData("invalid pending access request"),
        _ => ReadError::Incomplete,
    }
}

#[cfg(test)]
mod tests;
