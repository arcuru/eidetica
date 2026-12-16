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
    ID, Instance, PrivateKey, Snapshot as Cut,
    auth::{Permission, PublicKey, SigKey, crypto::CHALLENGE_SIZE, generate_challenge},
    backend::BackendError,
    clock::{Clock, SystemClock},
    crdt::Doc,
    service::server::gate_tree_permission,
    sync::{
        Address, DatabaseTicket, SyncError,
        protocol::{SyncRequestAuth, SyncTreeRequest},
    },
};

use super::{
    ReadError,
    drain::Drain,
    server::PROOF_TIMEOUT,
    wire::{self, *},
};
use join_ticket_claim::Permission as WirePermission;
use join_ticket_frame::Frame;
use join_ticket_input::Frame as Input;
use join_ticket_result::Outcome as ResultKind;

pub(super) const INPUT_BYTES: usize = 24 * 1024;
pub(super) const OUTPUT_BYTES: usize = 16 * 1024;
const MAX_METADATA: usize = 8 * 1024;
const MAX_HINTS: usize = 16;
const MAX_HINT_BYTES: usize = 4 * 1024;
const ACTIVE_CALLS: usize = 4;
const ADMISSION_TIMEOUT: Duration = Duration::from_secs(3);
// The native route selector already bounds each tier (65s + 30s + 30s).
const PREPARE_TIMEOUT: Duration = Duration::from_secs(135);
const PRE_FINAL_TIMEOUT: Duration = Duration::from_secs(145);

/// Native named-key bootstrap options. The private key is passed separately.
pub struct JoinTicketOptions<'a> {
    pub name: &'a str,
    pub permission: Permission,
    pub direct_membership: bool,
    pub metadata: Option<&'a Doc>,
}

/// Outcomes and failures of the explicit ticket join RPC. None implies a retry.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum JoinTicketError {
    #[error("ticket join is disabled or unsupported")]
    Unsupported,
    #[error("invalid ticket join input or proof framing")]
    InvalidInput,
    #[error("ticket join resource limit reached")]
    Limit,
    #[error("ticket join proof or permission denied")]
    Denied,
    #[error("Sync is not enabled on the serving instance")]
    SyncUnavailable,
    #[error("ticket join unavailable")]
    Unavailable,
    #[error("bootstrap request pending approval (request_id: {request_id}): {message}")]
    BootstrapPending { request_id: String, message: String },
    #[error("bootstrap request rejected (request_id: {request_id}): {message}")]
    BootstrapRejected { request_id: String, message: String },
    #[error("ticket join ended before final proof submission")]
    Incomplete,
    /// No clean terminal result after final proof submission started.
    #[error("ticket join outcome is uncertain")]
    Uncertain,
}

type Frames = Pin<Box<dyn Stream<Item = Result<JoinTicketFrame, Status>> + Send>>;

pub(super) struct TicketJoins {
    instance: Instance,
    producer: [u8; 16],
    calls: Option<Arc<Semaphore>>,
}

impl TicketJoins {
    pub(super) fn new(instance: Instance, producer: [u8; 16], enabled: bool) -> Self {
        Self {
            instance,
            producer,
            calls: enabled.then(|| Arc::new(Semaphore::new(ACTIVE_CALLS))),
        }
    }
}

#[tonic::async_trait]
impl ticket_joins_server::TicketJoins for TicketJoins {
    type JoinStream = Frames;

    async fn join(
        &self,
        request: Request<Streaming<JoinTicketInput>>,
    ) -> Result<Response<Frames>, Status> {
        let permit = self
            .calls
            .as_ref()
            .ok_or_else(|| Status::unimplemented("ticket join is disabled"))?
            .clone()
            .try_acquire_owned()
            .map_err(|_| Status::resource_exhausted("ticket join call limit reached"))?;
        let drain = request
            .extensions()
            .get::<Drain>()
            .cloned()
            .ok_or_else(|| Status::internal("missing ticket join connection drain"))?;
        let instance = self.instance.clone();
        let producer = self.producer;
        let mut input = request.into_inner();
        let first_deadline = Instant::now() + PROOF_TIMEOUT;
        let frames = async_stream::try_stream! {
            let Some(Input::Claim(claim)) = input_at(&mut input, first_deadline).await? else {
                Err(invalid())?;
                return;
            };
            let Plan { ticket, key, permission, metadata } = Plan::parse(&claim, producer)?;
            let target = ticket.database_id();
            let challenge = Challenge { producer: producer.to_vec(), nonce: generate_challenge() };
            yield frame(Frame::Challenge(challenge.clone()));
            let Some(Input::Signature(proof)) = input_at(&mut input, first_deadline).await? else {
                Err(denied())?;
                return;
            };
            key.verify(&claim_transcript(&challenge, &claim), &proof).map_err(|_| denied())?;
            let prepare_until = Instant::now() + ADMISSION_TIMEOUT + PREPARE_TIMEOUT;
            let preparation = drain.begin(Some(prepare_until))?;
            check_admission(&instance, target, &key).await?;
            let sync = instance.sync().ok_or_else(|| Status::failed_precondition("Sync is not enabled"))?;
            let route_until = prepare_until.min(Instant::now() + PREPARE_TIMEOUT);
            let (address, peer, tips) = timeout_at(route_until, sync.prepare_ticket_bootstrap(&ticket))
                .await.map_err(|_| unavailable())?.map_err(|_| unavailable())?;
            drop(preparation);
            let final_deadline = Instant::now() + PROOF_TIMEOUT;
            yield frame(Frame::Route(JoinTicketRoute {
                address: Some(encode_address(&address)),
                peer: peer.to_prefixed_string(),
                tips: Some(snapshot(&tips)),
            }));
            let Some(Input::Proof(proof)) = input_at(&mut input, final_deadline).await? else {
                yield terminal(ResultKind::Failure(JoinTicketFailure::InvalidInput.into()))?;
                return;
            };
            let auth = verify_final(&challenge, &proof, &key, &peer, target, permission, claim.direct_membership);
            if input_at(&mut input, final_deadline).await?.is_some() {
                yield terminal(ResultKind::Failure(JoinTicketFailure::InvalidInput.into()))?;
                return;
            }
            drop(input);
            let Ok(auth) = auth else {
                yield terminal(ResultKind::Failure(JoinTicketFailure::Denied.into()))?;
                return;
            };
            let request = SyncTreeRequest {
                tree_id: target.clone(),
                our_tips: Cut::EMPTY,
                peer_pubkey: None,
                requesting_key: Some(key.clone()),
                requesting_key_name: Some(claim.name),
                requested_permission: Some(permission),
                metadata,
                auth: Some(auth),
                dependency_path: vec![],
                bounds: None,
            };
            let admission = drain.begin(Some(Instant::now() + ADMISSION_TIMEOUT))?;
            if let Err(error) = check_admission(&instance, target, &key).await {
                let failure = if error.code() == tonic::Code::PermissionDenied {
                    JoinTicketFailure::Denied
                } else {
                    JoinTicketFailure::Unavailable
                };
                yield terminal(ResultKind::Failure(failure.into()))?;
                return;
            }
            // Once dispatched, a lost stream cannot cancel this native operation
            // or release its slot. Do not apply a read deadline to the transfer.
            let delivery = drain.begin(None)?;
            drop(admission);
            let exchange = delivery.clone();
            let operation = tokio::spawn(async move {
                let _permit = permit;
                let _exchange = exchange;
                sync.bootstrap_with_signed_request(&address, &peer, request).await
            });
            let result = operation.await.map_err(|_| Status::internal("ticket join interrupted"))?;
            drop(delivery);
            yield terminal(native_outcome(result))?;
        };
        Ok(Response::new(Box::pin(frames)))
    }
}

struct Plan {
    ticket: DatabaseTicket,
    key: PublicKey,
    permission: Permission,
    metadata: Option<Doc>,
}

impl Plan {
    fn parse(claim: &JoinTicketClaim, producer: [u8; 16]) -> Result<Self, Status> {
        if claim.revision != REVISION {
            return Err(Status::unimplemented("unsupported service revision"));
        }
        if claim.producer.as_slice() != producer
            || claim.name.is_empty()
            || claim.addresses.is_empty()
        {
            return Err(invalid());
        }
        if claim.name.len() > 256
            || claim.addresses.len() > MAX_HINTS
            || claim
                .metadata_json
                .as_ref()
                .is_some_and(|bytes| bytes.len() > MAX_METADATA)
            || claim.encoded_len() > INPUT_BYTES - 8
        {
            return Err(Status::resource_exhausted(
                "ticket join claim limit reached",
            ));
        }
        let addresses = claim
            .addresses
            .iter()
            .map(|hint| {
                if hint.transport_type.is_empty() || hint.address.is_empty() {
                    return Err(invalid());
                }
                check_hint_size(&hint.transport_type, &hint.address)?;
                Ok(Address::new(&hint.transport_type, &hint.address))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let target = wire::id(&claim.target).map_err(|_| invalid())?;
        let key = canonical_key(&claim.public_key)?;
        let permission = match claim.permission {
            Some(WirePermission::Read(true)) => Permission::Read,
            Some(WirePermission::WritePriority(value)) => Permission::Write(value),
            Some(WirePermission::AdminPriority(value)) => Permission::Admin(value),
            _ => return Err(invalid()),
        };
        let metadata = claim
            .metadata_json
            .as_deref()
            .map(serde_json::from_slice)
            .transpose()
            .map_err(|_| invalid())?;
        Ok(Self {
            ticket: DatabaseTicket::with_addresses(target, addresses),
            key,
            permission,
            metadata,
        })
    }
}

fn canonical_key(text: &str) -> Result<PublicKey, Status> {
    PublicKey::from_prefixed_string(text)
        .ok()
        .filter(|key| key.to_prefixed_string() == text)
        .ok_or_else(invalid)
}

fn encode_address(address: &Address) -> TicketAddress {
    TicketAddress {
        transport_type: address.transport_type.clone(),
        address: address.address.clone(),
    }
}

fn check_hint_size(transport: &str, address: &str) -> Result<(), Status> {
    if transport.len().saturating_add(address.len()) > MAX_HINT_BYTES {
        return Err(Status::resource_exhausted(
            "ticket join address limit reached",
        ));
    }
    Ok(())
}

fn invalid() -> Status {
    Status::invalid_argument("invalid ticket join input")
}
fn denied() -> Status {
    Status::permission_denied("ticket join proof or permission denied")
}
fn unavailable() -> Status {
    Status::unavailable("ticket join unavailable")
}

async fn input_at(
    input: &mut Streaming<JoinTicketInput>,
    deadline: Instant,
) -> Result<Option<Input>, Status> {
    let timed_out = || Status::deadline_exceeded("ticket join proof timed out");
    if Instant::now() >= deadline {
        return Err(timed_out());
    }
    timeout_at(deadline, input.message())
        .await
        .map_err(|_| timed_out())??
        .map(|message| message.frame.ok_or_else(invalid))
        .transpose()
}

async fn check_admission(instance: &Instance, target: &ID, key: &PublicKey) -> Result<(), Status> {
    timeout(ADMISSION_TIMEOUT, admit_ticket_join(instance, target, key))
        .await
        .map_err(|_| unavailable())?
        .map_err(|_| denied())
}

fn field(bytes: &mut Vec<u8>, value: &[u8]) {
    bytes.extend_from_slice(&(value.len() as u32).to_be_bytes());
    bytes.extend_from_slice(value);
}

fn claim_transcript(challenge: &Challenge, claim: &JoinTicketClaim) -> Vec<u8> {
    let mut bytes = b"eidetica.service.v1/TicketJoins/Join/Claim\0".to_vec();
    bytes.extend_from_slice(&claim.revision.to_be_bytes());
    bytes.extend_from_slice(&challenge.producer);
    bytes.extend_from_slice(&challenge.nonce);
    field(&mut bytes, claim.public_key.as_bytes());
    field(&mut bytes, claim.target.as_bytes());
    bytes.extend_from_slice(&(claim.addresses.len() as u32).to_be_bytes());
    for hint in &claim.addresses {
        field(&mut bytes, hint.transport_type.as_bytes());
        field(&mut bytes, hint.address.as_bytes());
    }
    field(&mut bytes, claim.name.as_bytes());
    match claim.permission {
        Some(WirePermission::Read(true)) => bytes.push(1),
        Some(WirePermission::WritePriority(priority)) => {
            bytes.push(2);
            bytes.extend_from_slice(&priority.to_be_bytes());
        }
        Some(WirePermission::AdminPriority(priority)) => {
            bytes.push(3);
            bytes.extend_from_slice(&priority.to_be_bytes());
        }
        _ => unreachable!("validated claim permission"),
    }
    bytes.push(u8::from(claim.direct_membership));
    bytes.push(u8::from(claim.metadata_json.is_some()));
    if let Some(metadata) = &claim.metadata_json {
        field(&mut bytes, metadata);
    }
    bytes
}

fn final_transcript(challenge: &Challenge, auth_json: &[u8]) -> Vec<u8> {
    let mut bytes = b"eidetica.service.v1/TicketJoins/Join/Final\0".to_vec();
    bytes.extend_from_slice(&REVISION.to_be_bytes());
    bytes.extend_from_slice(&challenge.producer);
    bytes.extend_from_slice(&challenge.nonce);
    field(&mut bytes, auth_json);
    bytes
}

fn verify_final(
    challenge: &Challenge,
    proof: &JoinTicketFinal,
    key: &PublicKey,
    peer: &PublicKey,
    target: &ID,
    permission: Permission,
    direct_membership: bool,
) -> Result<SyncRequestAuth, Status> {
    key.verify(
        &final_transcript(challenge, &proof.auth_json),
        &proof.signature,
    )
    .map_err(|_| denied())?;
    let auth: SyncRequestAuth = serde_json::from_slice(&proof.auth_json).map_err(|_| denied())?;
    if auth.key != *key
        || auth.nonce.len() != CHALLENGE_SIZE
        || auth.requires_direct_key() != direct_membership
    {
        return Err(denied());
    }
    auth.verify_request(peer, target, &Cut::EMPTY, &[], None, Some(permission))
        .map_err(|_| denied())?;
    Ok(auth)
}

fn frame(frame: Frame) -> JoinTicketFrame {
    JoinTicketFrame { frame: Some(frame) }
}

fn terminal(outcome: ResultKind) -> Result<JoinTicketFrame, Status> {
    let frame = frame(Frame::Terminal(JoinTicketResult {
        outcome: Some(outcome),
    }));
    if frame.encoded_len() > OUTPUT_BYTES {
        // Never truncate or substitute a native outcome after dispatch.
        return Err(Status::resource_exhausted(
            "ticket join terminal result too large",
        ));
    }
    Ok(frame)
}

fn native_outcome(result: crate::Result<()>) -> ResultKind {
    let permission_denied = result.as_ref().is_err_and(|err| err.is_permission_denied());
    match result {
        Ok(()) => ResultKind::Complete(JoinTicketComplete {}),
        Err(crate::Error::Sync(error)) => match *error {
            SyncError::BootstrapPending {
                request_id,
                message,
            } => ResultKind::Pending(JoinTicketRequestStatus {
                request_id,
                message,
            }),
            SyncError::BootstrapRejected {
                request_id,
                message,
            } => ResultKind::Rejected(JoinTicketRequestStatus {
                request_id,
                message,
            }),
            SyncError::PermissionDenied(_)
            | SyncError::AuthenticationFailed(_)
            | SyncError::InsufficientPermission { .. } => {
                ResultKind::Failure(JoinTicketFailure::Denied.into())
            }
            _ => ResultKind::Failure(JoinTicketFailure::Unavailable.into()),
        },
        Err(_) if permission_denied => ResultKind::Failure(JoinTicketFailure::Denied.into()),
        Err(_) => ResultKind::Failure(JoinTicketFailure::Unavailable.into()),
    }
}

type Client = ticket_joins_client::TicketJoinsClient<Channel>;

pub(super) fn client(channel: Channel) -> Client {
    Client::new(channel)
        .max_encoding_message_size(INPUT_BYTES)
        .max_decoding_message_size(OUTPUT_BYTES)
}

fn make_claim(
    producer: [u8; 16],
    ticket: &DatabaseTicket,
    key: &PrivateKey,
    options: JoinTicketOptions<'_>,
) -> Result<JoinTicketClaim, JoinTicketError> {
    if ticket.addresses().len() > MAX_HINTS || options.name.len() > 256 {
        return Err(JoinTicketError::Limit);
    }
    let addresses = ticket
        .addresses()
        .iter()
        .map(|address| {
            check_hint_size(&address.transport_type, &address.address).map_err(status_error)?;
            Ok(encode_address(address))
        })
        .collect::<Result<_, JoinTicketError>>()?;
    let metadata_json = options
        .metadata
        .map(|doc| {
            let mut bytes = vec![0; MAX_METADATA];
            let mut buffer = Cursor::new(bytes.as_mut_slice());
            serde_json::to_writer(&mut buffer, doc).map_err(|err| {
                if err.io_error_kind() == Some(std::io::ErrorKind::WriteZero) {
                    JoinTicketError::Limit
                } else {
                    JoinTicketError::InvalidInput
                }
            })?;
            let size = buffer.position() as usize;
            bytes.truncate(size);
            Ok(bytes)
        })
        .transpose()?;
    let permission = match options.permission {
        Permission::Read => WirePermission::Read(true),
        Permission::Write(value) => WirePermission::WritePriority(value),
        Permission::Admin(value) => WirePermission::AdminPriority(value),
    };
    let claim = JoinTicketClaim {
        revision: REVISION,
        producer: producer.to_vec(),
        public_key: key.public_key().to_prefixed_string(),
        target: ticket.database_id().to_string(),
        addresses,
        name: options.name.into(),
        permission: Some(permission),
        direct_membership: options.direct_membership,
        metadata_json,
    };
    Plan::parse(&claim, producer).map_err(status_error)?;
    Ok(claim)
}

fn sign_final(
    key: &PrivateKey,
    challenge: &Challenge,
    auth: &SyncRequestAuth,
) -> Result<JoinTicketFinal, JoinTicketError> {
    let auth_json = serde_json::to_vec(auth).map_err(|_| JoinTicketError::InvalidInput)?;
    let signature = key
        .try_sign(&final_transcript(challenge, &auth_json))
        .map_err(|_| JoinTicketError::Incomplete)?;
    Ok(JoinTicketFinal {
        auth_json,
        signature,
    })
}

pub(super) async fn join(
    mut rpc: Client,
    producer: [u8; 16],
    ticket: &DatabaseTicket,
    key: &PrivateKey,
    options: JoinTicketOptions<'_>,
) -> Result<(), JoinTicketError> {
    let membership = options.direct_membership.then_some(options.permission);
    let claim = make_claim(producer, ticket, key, options)?;
    let (send, recv) = mpsc::channel(1);
    send.try_send(JoinTicketInput {
        frame: Some(Input::Claim(claim.clone())),
    })
    .map_err(|_| JoinTicketError::Incomplete)?;
    let (mut body, proof) = timeout(PRE_FINAL_TIMEOUT, async {
        let mut body = rpc
            .join(ReceiverStream::new(recv))
            .await
            .map_err(status_error)?
            .into_inner();
        let Some(Frame::Challenge(challenge)) = body
            .message()
            .await
            .map_err(status_error)?
            .and_then(|m| m.frame)
        else {
            return Err(JoinTicketError::Incomplete);
        };
        if challenge.producer.as_slice() != producer || challenge.nonce.len() != CHALLENGE_SIZE {
            return Err(JoinTicketError::InvalidInput);
        }
        let signature = key
            .try_sign(&claim_transcript(&challenge, &claim))
            .map_err(|_| JoinTicketError::Incomplete)?;
        send.send(JoinTicketInput {
            frame: Some(Input::Signature(signature)),
        })
        .await
        .map_err(|_| JoinTicketError::Incomplete)?;
        let Some(Frame::Route(route)) = body
            .message()
            .await
            .map_err(status_error)?
            .and_then(|m| m.frame)
        else {
            return Err(JoinTicketError::Incomplete);
        };
        if !route
            .address
            .is_some_and(|hint| claim.addresses.contains(&hint))
            || !route.tips.is_some_and(|tips| tips.tips.is_empty())
        {
            return Err(JoinTicketError::InvalidInput);
        }
        let peer = canonical_key(&route.peer).map_err(status_error)?;
        let auth = SyncRequestAuth::try_sign_access(
            key,
            &peer,
            ticket.database_id(),
            &Cut::EMPTY,
            SystemClock.now_millis(),
            membership,
        )
        .map_err(|_| JoinTicketError::Incomplete)?;
        Ok((body, sign_final(key, &challenge, &auth)?))
    })
    .await
    .map_err(|_| JoinTicketError::Incomplete)??;

    send.send(JoinTicketInput {
        frame: Some(Input::Proof(proof)),
    })
    .await
    .map_err(|_| JoinTicketError::Uncertain)?;
    drop(send);
    let Some(Frame::Terminal(result)) = body
        .message()
        .await
        .map_err(|_| JoinTicketError::Uncertain)?
        .and_then(|m| m.frame)
    else {
        return Err(JoinTicketError::Uncertain);
    };
    if !matches!(body.message().await, Ok(None)) {
        return Err(JoinTicketError::Uncertain);
    }
    match result.outcome {
        Some(ResultKind::Complete(_)) => Ok(()),
        Some(ResultKind::Pending(status)) => Err(JoinTicketError::BootstrapPending {
            request_id: status.request_id,
            message: status.message,
        }),
        Some(ResultKind::Rejected(status)) => Err(JoinTicketError::BootstrapRejected {
            request_id: status.request_id,
            message: status.message,
        }),
        Some(ResultKind::Failure(code)) => Err(match JoinTicketFailure::try_from(code) {
            Ok(JoinTicketFailure::Denied) => JoinTicketError::Denied,
            Ok(JoinTicketFailure::Unavailable) => JoinTicketError::Unavailable,
            Ok(JoinTicketFailure::InvalidInput) => JoinTicketError::InvalidInput,
            _ => JoinTicketError::Uncertain,
        }),
        None => Err(JoinTicketError::Uncertain),
    }
}

fn status_error(status: Status) -> JoinTicketError {
    match status.code() {
        tonic::Code::Unimplemented => JoinTicketError::Unsupported,
        tonic::Code::FailedPrecondition => JoinTicketError::SyncUnavailable,
        tonic::Code::ResourceExhausted | tonic::Code::OutOfRange => JoinTicketError::Limit,
        tonic::Code::PermissionDenied => JoinTicketError::Denied,
        tonic::Code::InvalidArgument => JoinTicketError::InvalidInput,
        tonic::Code::Unavailable => JoinTicketError::Unavailable,
        _ => JoinTicketError::Incomplete,
    }
}

/// Point-in-time local admission for a proven requesting key. The caller must
/// check before preparing a route and again immediately before native dispatch;
/// this does not reserve the tree or establish authority on the remote peer.
pub(super) async fn admit_ticket_join(
    instance: &Instance,
    target: &ID,
    requesting_key: &PublicKey,
) -> Result<(), ReadError> {
    let backend = instance
        .require_local_engine()
        .map_err(|_| ReadError::Denied)?;
    let root_present = match backend.get(target).await {
        Ok(entry) if entry.is_root() && entry.id() == *target => true,
        Err(crate::Error::Backend(error)) if matches!(error.as_ref(), BackendError::EntryNotFound { id } if id == target) => {
            false
        }
        _ => return Err(ReadError::Denied),
    };

    // Only exact absence plus an empty raw frontier is an absent tree under
    // healthy storage invariants. Verified emptiness cannot rule out orphans.
    let raw = backend
        .snapshot(target)
        .await
        .map_err(|_| ReadError::Denied)?;
    match (root_present, raw.is_empty()) {
        (false, true) => Ok(()),
        (true, false) => gate_tree_permission(
            instance,
            requesting_key,
            &SigKey::from_pubkey(requesting_key),
            target,
            Permission::Read,
            true,
        )
        .await
        .map_err(|_| ReadError::Denied),
        _ => Err(ReadError::Denied),
    }
}

#[cfg(test)]
mod tests;
