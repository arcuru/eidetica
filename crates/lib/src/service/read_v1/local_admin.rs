use std::{pin::Pin, sync::Arc, time::Duration};

use futures_util::Stream;
use prost::Message;
use tokio::{
    sync::{Semaphore, mpsc},
    time::{Instant, timeout, timeout_at},
};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming, transport::Channel};

use crate::{
    Instance, PrivateKey,
    account::local_logins,
    auth::{PublicKey, generate_challenge},
    service::server::gate_local_login_admin_key,
};

use super::{
    ReadError,
    client::framing::{CheckedChannel, checked_local_admin},
    server::PROOF_TIMEOUT,
    wire::*,
};

// Fits both the canonical ML-DSA-44 key request and its raw signature frame.
pub(super) const REQUEST_BYTES: usize = 4 * 1024;
pub(super) const RESULT_BYTES: usize = 64 * 1024;
const MAX_NAMES: usize = 1024;
const ACTIVE_CALLS: usize = 4;
const WORK_TIMEOUT: Duration = Duration::from_secs(3);
const CALL_TIMEOUT: Duration = Duration::from_secs(7);

type Frames = Pin<Box<dyn Stream<Item = Result<ListLocalAccountsFrame, Status>> + Send>>;

pub(super) struct LocalAdmin {
    instance: Instance,
    producer: [u8; 16],
    calls: Option<Arc<Semaphore>>,
}

impl LocalAdmin {
    pub(super) fn new(instance: Instance, producer: [u8; 16], enabled: bool) -> Self {
        Self {
            instance,
            producer,
            calls: enabled.then(|| Arc::new(Semaphore::new(ACTIVE_CALLS))),
        }
    }
}

#[tonic::async_trait]
impl local_admin_server::LocalAdmin for LocalAdmin {
    type ListLocalAccountsStream = Frames;

    async fn list_local_accounts(
        &self,
        request: Request<Streaming<ListLocalAccountsInput>>,
    ) -> Result<Response<Frames>, Status> {
        use list_local_accounts_input::Frame as Input;

        let permit = self
            .calls
            .as_ref()
            .ok_or_else(|| Status::unimplemented("local account listing is disabled"))?
            .clone()
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("local admin call limit reached"))?;
        let mut input = request.into_inner();
        let producer = self.producer;
        let instance = self.instance.clone();
        let proof_deadline = Instant::now() + PROOF_TIMEOUT;
        let frames = async_stream::try_stream! {
            let _permit = permit;
            let Some(Input::Request(request)) = input_at(&mut input, proof_deadline).await? else {
                Err(Status::invalid_argument("expected local account list request"))?;
                return;
            };
            if request.revision != REVISION {
                Err(Status::unimplemented("unsupported service revision"))?;
            }
            if request.producer.as_slice() != producer {
                Err(Status::failed_precondition("unrecognized local admin producer"))?;
            }
            let key = PublicKey::from_prefixed_string(&request.public_key)
                .ok().filter(|key| key.to_prefixed_string() == request.public_key)
                .ok_or_else(|| Status::invalid_argument("invalid signing key"))?;
            let challenge = Challenge { producer: producer.to_vec(), nonce: generate_challenge() };
            yield ListLocalAccountsFrame {
                frame: Some(list_local_accounts_frame::Frame::Challenge(challenge.clone())),
            };
            let denied = || Status::permission_denied("local admin proof or permission denied");
            let Some(Input::Signature(proof)) = input_at(&mut input, proof_deadline).await? else {
                Err(denied())?;
                return;
            };
            key.verify(&transcript(&challenge, &request.public_key), &proof).map_err(|_| denied())?;
            if input_at(&mut input, proof_deadline).await?.is_some() {
                Err(Status::invalid_argument("request must end after proof"))?;
            }
            drop(input);
            let work_deadline = Instant::now() + WORK_TIMEOUT;
            let names = timeout_at(work_deadline, async {
                gate_local_login_admin_key(&instance, &key).await.map_err(|_| denied())?;
                let users = instance.users_db().await.map_err(|_| denied())?;
                local_logins::list(&users).await.map_err(|_| Status::internal("local account listing failed"))
            }).await.map_err(|_| Status::deadline_exceeded("local account listing timed out"))??;
            if names.len() > MAX_NAMES {
                Err(Status::resource_exhausted("local account list count limit reached"))?;
            }
            let complete = ListLocalAccountsFrame {
                frame: Some(list_local_accounts_frame::Frame::Complete(LocalAccountNames { names })),
            };
            if complete.encoded_len() > RESULT_BYTES {
                Err(Status::resource_exhausted("local account list byte limit reached"))?;
            }
            if Instant::now() >= work_deadline {
                Err(Status::deadline_exceeded("local account listing timed out"))?;
            }
            yield complete;
        };
        Ok(Response::new(Box::pin(frames)))
    }
}

async fn input_at(
    input: &mut Streaming<ListLocalAccountsInput>,
    deadline: Instant,
) -> Result<Option<list_local_accounts_input::Frame>, Status> {
    // Check the clock even if a frame is already buffered and immediately ready.
    if Instant::now() >= deadline {
        return Err(Status::deadline_exceeded("local admin proof timed out"));
    }
    timeout_at(deadline, input.message())
        .await
        .map_err(|_| Status::deadline_exceeded("local admin proof timed out"))??
        .map(|m| {
            m.frame
                .ok_or_else(|| Status::invalid_argument("unknown input frame"))
        })
        .transpose()
}

// Fixed producer (16) and nonce (32), followed by the sole variable field
// (canonical public key text). Distinct from Capture and every other command.
fn transcript(challenge: &Challenge, public_key: &str) -> Vec<u8> {
    let mut bytes = b"eidetica.service.v1/LocalAdmin/ListLocalAccounts\0".to_vec();
    bytes.extend_from_slice(&challenge.producer);
    bytes.extend_from_slice(&challenge.nonce);
    bytes.extend_from_slice(public_key.as_bytes());
    bytes
}

pub(super) fn client(channel: Channel) -> local_admin_client::LocalAdminClient<CheckedChannel> {
    local_admin_client::LocalAdminClient::new(CheckedChannel::new(channel, checked_local_admin))
        .max_encoding_message_size(REQUEST_BYTES)
        .max_decoding_message_size(RESULT_BYTES)
}

pub(super) async fn list(
    mut rpc: local_admin_client::LocalAdminClient<CheckedChannel>,
    producer: [u8; 16],
    key: &PrivateKey,
) -> Result<Vec<String>, ReadError> {
    use list_local_accounts_frame::Frame;
    use list_local_accounts_input::Frame as Input;

    let public_key = key.public_key().to_prefixed_string();
    let (send, recv) = mpsc::channel(1);
    send.try_send(ListLocalAccountsInput {
        frame: Some(Input::Request(ListLocalAccountsRequest {
            revision: REVISION,
            producer: producer.to_vec(),
            public_key: public_key.clone(),
        })),
    })
    .map_err(|_| ReadError::Incomplete)?;
    let mut request = Request::new(ReceiverStream::new(recv));
    request.set_timeout(CALL_TIMEOUT);
    timeout(CALL_TIMEOUT, async {
        let mut body = rpc
            .list_local_accounts(request)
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
                "unrecognized local admin producer or challenge",
            ));
        }
        send.send(ListLocalAccountsInput {
            frame: Some(Input::Signature(
                key.sign(&transcript(&challenge, &public_key)),
            )),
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
        if complete.names.len() > MAX_NAMES {
            return Err(ReadError::Limit);
        }
        match body.message().await {
            Ok(None) => Ok(complete.names),
            Ok(Some(_)) => Err(ReadError::InvalidData(
                "frame after local account list completion",
            )),
            Err(_) => Err(ReadError::Incomplete),
        }
    })
    .await
    .map_err(|_| ReadError::Incomplete)?
}

fn status_error(status: Status) -> ReadError {
    match status.code() {
        tonic::Code::Unimplemented => ReadError::Unsupported,
        tonic::Code::FailedPrecondition => {
            ReadError::InvalidData("unrecognized local admin producer")
        }
        tonic::Code::ResourceExhausted => ReadError::Limit,
        tonic::Code::PermissionDenied => ReadError::Denied,
        _ => ReadError::Incomplete,
    }
}

#[cfg(test)]
mod tests;
