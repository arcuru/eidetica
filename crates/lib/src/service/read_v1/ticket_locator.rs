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
    ID, Instance, PrivateKey,
    auth::{Permission, PublicKey, SigKey, generate_challenge},
    service::server::gate_tree_permission,
    sync::{Address, DatabaseTicket},
};

use super::{
    ReadError,
    server::PROOF_TIMEOUT,
    wire::{self, *},
};
use create_ticket_frame::Frame;
use create_ticket_input::Frame as Input;

pub(super) const INPUT_BYTES: usize = 4 * 1024;
pub(super) const OUTPUT_BYTES: usize = 64 * 1024;
const MAX_ADDRESSES: usize = 64;
const ACTIVE_CALLS: usize = 4;
const WORK_TIMEOUT: Duration = Duration::from_secs(3);
const CALL_TIMEOUT: Duration = Duration::from_secs(7);

type Frames = Pin<Box<dyn Stream<Item = Result<CreateTicketFrame, Status>> + Send>>;

pub(super) struct TicketLocators {
    instance: Instance,
    producer: [u8; 16],
    calls: Option<Arc<Semaphore>>,
}

impl TicketLocators {
    pub(super) fn new(instance: Instance, producer: [u8; 16], enabled: bool) -> Self {
        Self {
            instance,
            producer,
            calls: enabled.then(|| Arc::new(Semaphore::new(ACTIVE_CALLS))),
        }
    }
}

#[tonic::async_trait]
impl ticket_locators_server::TicketLocators for TicketLocators {
    type CreateTicketStream = Frames;

    async fn create_ticket(
        &self,
        request: Request<Streaming<CreateTicketInput>>,
    ) -> Result<Response<Frames>, Status> {
        let permit = self
            .calls
            .as_ref()
            .ok_or_else(|| Status::unimplemented("ticket creation is disabled"))?
            .clone()
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("ticket creation call limit reached"))?;
        let instance = self.instance.clone();
        let producer = self.producer;
        let mut input = request.into_inner();
        let proof_deadline = Instant::now() + PROOF_TIMEOUT;
        let frames = async_stream::try_stream! {
            let _permit = permit;
            let Some(Input::Request(claim)) = input_at(&mut input, proof_deadline).await? else {
                Err(Status::invalid_argument("expected ticket request"))?;
                return;
            };
            if claim.revision != REVISION {
                Err(Status::unimplemented("unsupported service revision"))?;
            }
            if claim.producer.as_slice() != producer {
                Err(Status::invalid_argument("unrecognized ticket producer"))?;
            }
            let target = wire::id(&claim.target).map_err(|_| Status::invalid_argument("invalid target ID"))?;
            let key = PublicKey::from_prefixed_string(&claim.public_key)
                .ok().filter(|key| key.to_prefixed_string() == claim.public_key)
                .ok_or_else(|| Status::invalid_argument("invalid signing key"))?;
            let challenge = Challenge { producer: producer.to_vec(), nonce: generate_challenge() };
            yield CreateTicketFrame { frame: Some(Frame::Challenge(challenge.clone())) };

            let denied = || Status::permission_denied("ticket proof or permission denied");
            let Some(Input::Signature(proof)) = input_at(&mut input, proof_deadline).await? else {
                Err(denied())?;
                return;
            };
            key.verify(&transcript(&challenge, &claim), &proof).map_err(|_| denied())?;
            if input_at(&mut input, proof_deadline).await?.is_some() {
                Err(Status::invalid_argument("request must end after proof"))?;
            }
            drop(input);
            let deadline = Instant::now() + WORK_TIMEOUT;
            let timed_out = || Status::deadline_exceeded("ticket creation timed out");
            let complete = timeout_at(deadline, async {
                // Unlike the legacy CreateTicket dispatch, a missing root is not
                // a create-flow pass-through. Check before observing Sync.
                gate_tree_permission(&instance, &key, &SigKey::from_pubkey(&key), &target, Permission::Read, true)
                    .await.map_err(|_| denied())?;
                if instance.sync().is_none() {
                    return Err(Status::failed_precondition("Sync is not enabled"));
                }
                let ticket = crate::account::ticket_locator(&instance, &target).await
                    .map_err(|_| Status::internal("ticket creation failed"))?;
                encode(claim.target, &ticket)
            }).await.map_err(|_| timed_out())??;
            if Instant::now() >= deadline {
                Err(timed_out())?;
            }
            yield complete;
        };
        Ok(Response::new(Box::pin(frames)))
    }
}

fn encode(target: String, ticket: &DatabaseTicket) -> Result<CreateTicketFrame, Status> {
    let limit = || Status::resource_exhausted("ticket locator limit reached");
    let hints = ticket.addresses();
    if hints.len() > MAX_ADDRESSES {
        return Err(limit());
    }
    // Check the address bytes before copying them into the wire response.
    let mut remaining = OUTPUT_BYTES;
    for hint in hints {
        remaining = remaining
            .checked_sub(hint.transport_type.len())
            .ok_or_else(limit)?;
        remaining = remaining
            .checked_sub(hint.address.len())
            .ok_or_else(limit)?;
    }
    let frame = CreateTicketFrame {
        frame: Some(Frame::Complete(TicketLocator {
            target,
            addresses: hints
                .iter()
                .map(|hint| TicketAddress {
                    transport_type: hint.transport_type.clone(),
                    address: hint.address.clone(),
                })
                .collect(),
        })),
    };
    if frame.encoded_len() > OUTPUT_BYTES {
        return Err(limit());
    }
    Ok(frame)
}

async fn input_at(
    input: &mut Streaming<CreateTicketInput>,
    deadline: Instant,
) -> Result<Option<Input>, Status> {
    let timed_out = || Status::deadline_exceeded("ticket proof timed out");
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

fn transcript(challenge: &Challenge, claim: &CreateTicketRequest) -> Vec<u8> {
    let mut bytes = b"eidetica.service.v1/TicketLocators/CreateTicket\0".to_vec();
    bytes.extend_from_slice(&claim.revision.to_be_bytes());
    bytes.extend_from_slice(&challenge.producer);
    bytes.extend_from_slice(&challenge.nonce);
    bytes.extend_from_slice(&(claim.public_key.len() as u32).to_be_bytes());
    bytes.extend_from_slice(claim.public_key.as_bytes());
    bytes.extend_from_slice(claim.target.as_bytes());
    bytes
}

pub(super) fn client(channel: Channel) -> ticket_locators_client::TicketLocatorsClient<Channel> {
    ticket_locators_client::TicketLocatorsClient::new(channel)
        .max_encoding_message_size(INPUT_BYTES)
        .max_decoding_message_size(OUTPUT_BYTES)
}

pub(super) async fn create(
    mut rpc: ticket_locators_client::TicketLocatorsClient<Channel>,
    producer: [u8; 16],
    target: &ID,
    key: &PrivateKey,
) -> Result<DatabaseTicket, ReadError> {
    let target_text = target.to_string();
    wire::id(&target_text)?;
    let claim = CreateTicketRequest {
        revision: REVISION,
        producer: producer.to_vec(),
        public_key: key.public_key().to_prefixed_string(),
        target: target_text,
    };
    let (send, recv) = mpsc::channel(1);
    send.try_send(CreateTicketInput {
        frame: Some(Input::Request(claim.clone())),
    })
    .map_err(|_| ReadError::Incomplete)?;
    let mut request = Request::new(ReceiverStream::new(recv));
    request.set_timeout(CALL_TIMEOUT);
    timeout(CALL_TIMEOUT, async {
        let mut body = rpc
            .create_ticket(request)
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
                "unrecognized ticket producer or challenge",
            ));
        }
        send.send(CreateTicketInput {
            frame: Some(Input::Signature(key.sign(&transcript(&challenge, &claim)))),
        })
        .await
        .map_err(|_| ReadError::Incomplete)?;
        drop(send);
        let Some(Frame::Complete(locator)) = body
            .message()
            .await
            .map_err(status_error)?
            .and_then(|m| m.frame)
        else {
            return Err(ReadError::Incomplete);
        };
        match body.message().await {
            Ok(None) => decode(locator, target, &claim.target),
            Ok(Some(_)) => Err(ReadError::InvalidData("frame after ticket completion")),
            Err(_) => Err(ReadError::Incomplete),
        }
    })
    .await
    .map_err(|_| ReadError::Incomplete)?
}

fn decode(
    locator: TicketLocator,
    target: &ID,
    canonical: &str,
) -> Result<DatabaseTicket, ReadError> {
    if locator.target != canonical {
        return Err(ReadError::InvalidData("ticket target mismatch"));
    }
    if locator.addresses.len() > MAX_ADDRESSES {
        return Err(ReadError::Limit);
    }
    Ok(DatabaseTicket::with_addresses(
        target.clone(),
        locator
            .addresses
            .into_iter()
            .map(|hint| Address::new(hint.transport_type, hint.address))
            .collect(),
    ))
}

fn status_error(status: Status) -> ReadError {
    match status.code() {
        tonic::Code::Unimplemented => ReadError::Unsupported,
        tonic::Code::FailedPrecondition => ReadError::SyncUnavailable,
        tonic::Code::ResourceExhausted | tonic::Code::OutOfRange => ReadError::Limit,
        tonic::Code::PermissionDenied => ReadError::Denied,
        tonic::Code::InvalidArgument => ReadError::InvalidData("invalid ticket request"),
        _ => ReadError::Incomplete,
    }
}

#[cfg(test)]
mod tests;
