//! Bounded Database receive over the local socket. Bao verification and peer
//! selection belong to the existing Database path, not to the UDS framing.

use std::{ops::Range, pin::Pin, time::Duration};

use futures_util::Stream;
use tokio::{
    sync::mpsc,
    time::{Instant, timeout, timeout_at},
};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Code, Request, Status, Streaming};

use crate::{
    DatabaseKey, Error, ID, Instance,
    auth::{Permission, generate_challenge},
    backend::{BackendError, validate_blob_cid},
    blob::BlobFetchAttempt as Attempt,
    service::server::gate_tree_permission,
    sync::{PeerId, SyncError},
};

use super::{
    ReadError,
    delivery::Delivery,
    server::InputLease,
    wire::{
        self, fetch_blob_range_frame::Frame as Output, fetch_blob_range_input::Frame as Input,
        fetch_blob_range_result::Value, *,
    },
};

// Reserve framing overhead for the two nested protobuf length-delimited fields.
const MAX_RANGE_BYTES: usize = MESSAGE_BYTES - 16;
// The Database path may spend 120 seconds in the peer round, in addition to
// local authorization, lookup and provider preparation.
pub(super) const WORK_TIMEOUT: Duration = Duration::from_secs(130);
// Leave room for both proof leases, encoding/delivery, and clean trailers.
pub(super) const CALL_TIMEOUT: Duration = Duration::from_secs(150);

pub(super) struct FetchPlan {
    signer: Plan,
    cid: ID,
    range: Range<u64>,
    hints: Vec<PeerId>,
}

impl FetchPlan {
    pub fn parse(request: FetchBlobRangeRequest) -> Result<Self, ReadError> {
        if request.revision != REVISION {
            return Err(ReadError::Unsupported);
        }
        let cid = blob_cid(&request.cid)?;
        Ok(Self {
            signer: Plan::parse_signer(&request.database, &request.public_key, request.identity)?,
            cid,
            range: request.start..request.end,
            hints: parse_hints(&request.peer_hints)?,
        })
    }

    pub fn transcript(&self, challenge: &Challenge) -> Vec<u8> {
        let mut out = self
            .signer
            .signer_transcript(b"eidetica.service.v1/Reads/FetchBlobRange\0", challenge);
        field(&mut out, self.cid.to_string().as_bytes());
        out.extend_from_slice(&self.range.start.to_be_bytes());
        out.extend_from_slice(&self.range.end.to_be_bytes());
        if !self.hints.is_empty() {
            hint_fields(&mut out, &self.hints);
        }
        out
    }
}

pub(super) type BlobFrames =
    Pin<Box<dyn Stream<Item = Result<FetchBlobRangeFrame, Status>> + Send>>;

pub(super) fn serve(
    instance: Instance,
    producer: [u8; 16],
    query_lease: InputLease,
    mut input: Streaming<FetchBlobRangeInput>,
    delivery: Delivery,
) -> BlobFrames {
    Box::pin(async_stream::try_stream! {
        let Some(Input::Request(request)) = query_lease.message(&mut input).await?.and_then(|m| m.frame) else {
            Err(Status::invalid_argument("expected blob request"))?;
            return;
        };
        let plan = FetchPlan::parse(request).map_err(plan_status)?;
        let challenge = Challenge { producer: producer.to_vec(), nonce: generate_challenge() };
        let proof_lease = InputLease::new(query_lease.take()?);
        yield FetchBlobRangeFrame { frame: Some(Output::Challenge(challenge.clone())) };
        let Some(Input::Signature(signature)) = proof_lease.message(&mut input).await?.and_then(|m| m.frame) else {
            Err(Status::invalid_argument("expected blob proof"))?;
            return;
        };
        finish_proof(&proof_lease, &mut input, &plan.signer, &plan.transcript(&challenge), &signature).await?;
        drop(input);
        let permit = proof_lease.take()?;
        let value = timeout(WORK_TIMEOUT, fetch(&instance, plan)).await
            .map_err(|_| Status::deadline_exceeded("blob fetch exceeded work deadline"))??;
        delivery.arm(permit);
        yield FetchBlobRangeFrame { frame: Some(Output::Result(FetchBlobRangeResult { value: Some(value) })) };
    })
}

pub(super) async fn finish_proof<T>(
    proof_lease: &InputLease,
    input: &mut Streaming<T>,
    signer: &Plan,
    transcript: &[u8],
    signature: &[u8],
) -> Result<(), Status> {
    let verified = signer.key.verify(transcript, signature).is_ok();
    proof_lease.check_deadline()?;
    if !verified {
        return Err(Status::permission_denied("invalid signer proof"));
    }
    if proof_lease.message(input).await?.is_some() {
        return Err(Status::invalid_argument("request must end after proof"));
    }
    Ok(())
}

pub(super) async fn gate(instance: &Instance, signer: &Plan) -> Result<(), Status> {
    if &signer.database == instance.users_db_id() {
        return Err(Status::permission_denied("database Read required"));
    }
    gate_tree_permission(
        instance,
        &signer.key,
        &signer.identity,
        &signer.database,
        Permission::Read,
        true,
    )
    .await
    .map_err(|_| Status::permission_denied("database Read required"))
}

async fn fetch(instance: &Instance, plan: FetchPlan) -> Result<Value, Status> {
    gate(instance, &plan.signer).await?;
    match instance
        .fetch_blob_range_for_database_with_hints(
            &plan.signer.database,
            &plan.cid,
            plan.range,
            &plan.hints,
            |bytes| {
                if bytes.len() > MAX_RANGE_BYTES {
                    let blob = bytes.len();
                    let result = 1 + prost::length_delimiter_len(blob) + blob;
                    let encoded_bytes = 1 + prost::length_delimiter_len(result) + result;
                    return Err(BackendError::BlobResponseTooLarge {
                        size: blob,
                        encoded_bytes,
                    }
                    .into());
                }
                Ok(())
            },
        )
        .await
    {
        Ok(Some(data)) => Ok(Value::Data(data)),
        Ok(None) => Ok(Value::Absent(BlobAbsent {})),
        Err(Error::Sync(error)) => match *error {
            SyncError::BlobUnavailable { attempt, .. } => {
                Ok(Value::Unavailable(encode_attempt(attempt)))
            }
            SyncError::SyncNotEnabled => Err(Status::failed_precondition("sync not enabled")),
            _ => Err(Status::internal("blob fetch failed")),
        },
        Err(Error::Backend(error)) => match *error {
            BackendError::BlobResponseTooLarge { .. } => {
                Err(Status::resource_exhausted("blob response limit"))
            }
            BackendError::BlobStreamInvalid { .. } | BackendError::BlobFileMissing { .. } => {
                Err(Status::data_loss("blob verification failed"))
            }
            _ => Err(Status::internal("blob fetch failed")),
        },
        Err(_) => Err(Status::internal("blob fetch failed")),
    }
}

pub(super) async fn call(
    client: &super::ReadClient,
    key: &DatabaseKey,
    database: &ID,
    cid: &ID,
    range: Range<u64>,
    hints: &[PeerId],
) -> Result<Option<Vec<u8>>, ReadError> {
    let public = key.public_key();
    let query = FetchBlobRangeRequest {
        revision: REVISION,
        database: database.to_string(),
        public_key: public.to_prefixed_string(),
        identity: Some(wire::identity(key.identity(), &public)?),
        cid: cid.to_string(),
        start: range.start,
        end: range.end,
        peer_hints: encode_hints(hints)?,
    };
    let plan = FetchPlan::parse(query.clone()).map_err(local_error)?;
    let mut rpc = client.rpc.clone();
    let deadline = Instant::now() + CALL_TIMEOUT;
    let (send, recv) = mpsc::channel(1);
    send.try_send(FetchBlobRangeInput {
        frame: Some(Input::Request(query)),
    })
    .map_err(|_| ReadError::Incomplete)?;
    let mut request = Request::new(ReceiverStream::new(recv));
    request.set_timeout(CALL_TIMEOUT);
    let mut body = timeout_at(deadline, rpc.fetch_blob_range(request))
        .await
        .map_err(|_| ReadError::Incomplete)?
        .map_err(status_error)?
        .into_inner();
    let Some(Output::Challenge(challenge)) = receive(&mut body, deadline).await? else {
        return Err(ReadError::InvalidData("missing blob challenge"));
    };
    check_challenge(&challenge, client.producer)?;
    let proof = key.signing_key().sign(&plan.transcript(&challenge));
    timeout_at(
        deadline,
        send.send(FetchBlobRangeInput {
            frame: Some(Input::Signature(proof)),
        }),
    )
    .await
    .map_err(|_| ReadError::Incomplete)?
    .map_err(|_| ReadError::Incomplete)?;
    drop(send);
    let result = match receive(&mut body, deadline).await? {
        Some(Output::Result(result)) => result,
        None => return Err(ReadError::Incomplete),
        _ => return Err(ReadError::InvalidData("unexpected blob frame")),
    };
    match receive(&mut body, deadline).await {
        Ok(None) => result_bytes(plan, result),
        Ok(Some(_)) => Err(ReadError::InvalidData("frame after blob result")),
        Err(_) => Err(ReadError::Incomplete),
    }
}

async fn receive(
    body: &mut Streaming<FetchBlobRangeFrame>,
    deadline: Instant,
) -> Result<Option<Output>, ReadError> {
    timeout_at(deadline, body.message())
        .await
        .map_err(|_| ReadError::Incomplete)?
        .map_err(status_error)?
        .map(|m| m.frame.ok_or(ReadError::InvalidData("unknown blob frame")))
        .transpose()
}

pub(super) fn status_error(status: Status) -> ReadError {
    match status.code() {
        Code::PermissionDenied => ReadError::Denied,
        Code::InvalidArgument => ReadError::InvalidData("invalid blob request"),
        Code::ResourceExhausted => ReadError::Limit,
        Code::Unimplemented => ReadError::Unsupported,
        Code::FailedPrecondition => ReadError::BlobSyncDisabled,
        Code::DataLoss => ReadError::BlobInvalid,
        _ => ReadError::Incomplete,
    }
}

fn result_bytes(
    plan: FetchPlan,
    result: FetchBlobRangeResult,
) -> Result<Option<Vec<u8>>, ReadError> {
    match result.value {
        Some(Value::Data(bytes))
            if bytes.len() <= MAX_RANGE_BYTES
                && bytes.len() as u64 <= plan.range.end.saturating_sub(plan.range.start) =>
        {
            Ok(Some(bytes))
        }
        Some(Value::Absent(_)) => Ok(None),
        Some(Value::Unavailable(a)) => {
            // An incomplete scan may leave only absent answers even though
            // the round wasn't conclusive. Only an explicit Absent is None.
            let attempt = decode_attempt(a)?;
            Err(ReadError::BlobUnavailable {
                cid: plan.cid,
                attempt,
            })
        }
        _ => Err(ReadError::InvalidData("missing or invalid blob result")),
    }
}

pub(super) fn plan_status(error: ReadError) -> Status {
    match error {
        ReadError::Unsupported => Status::unimplemented("unsupported service revision"),
        ReadError::Denied => Status::permission_denied("invalid signer"),
        ReadError::Limit => Status::resource_exhausted("blob request limit"),
        _ => Status::invalid_argument("invalid blob request"),
    }
}

pub(super) fn local_error(error: ReadError) -> ReadError {
    match error {
        ReadError::Limit => ReadError::LocalLimit,
        e => e,
    }
}

pub(super) fn blob_cid(s: &str) -> Result<ID, ReadError> {
    let cid = ID::parse(s).map_err(|_| ReadError::InvalidData("invalid blob CID"))?;
    if validate_blob_cid(&cid).is_err() || cid.to_string() != s {
        return Err(ReadError::InvalidData("expected canonical raw BLAKE3 CID"));
    }
    Ok(cid)
}

pub(super) fn encode_hints(hints: &[PeerId]) -> Result<Vec<String>, ReadError> {
    if hints.len() > super::MAX_BLOB_PEER_HINTS {
        return Err(ReadError::LocalLimit);
    }
    Ok(hints
        .iter()
        .map(|p| p.public_key().to_prefixed_string())
        .collect())
}

pub(super) fn parse_hints(hints: &[String]) -> Result<Vec<PeerId>, ReadError> {
    if hints.len() > super::MAX_BLOB_PEER_HINTS {
        return Err(ReadError::Limit);
    }
    hints
        .iter()
        .map(|s| {
            let key = crate::auth::PublicKey::from_prefixed_string(s)
                .map_err(|_| ReadError::InvalidData("invalid peer hint"))?;
            if key.to_prefixed_string() != *s {
                return Err(ReadError::InvalidData("noncanonical peer hint"));
            }
            Ok(PeerId::new(key))
        })
        .collect()
}

pub(super) fn hint_fields(out: &mut Vec<u8>, hints: &[PeerId]) {
    out.extend_from_slice(&(hints.len() as u32).to_be_bytes());
    for hint in hints {
        field(out, hint.public_key().to_prefixed_string().as_bytes());
    }
}

pub(super) fn check_challenge(challenge: &Challenge, producer: [u8; 16]) -> Result<(), ReadError> {
    if challenge.producer.as_slice() != producer || challenge.nonce.len() != 32 {
        return Err(ReadError::InvalidData("unrecognized producer or challenge"));
    }
    Ok(())
}

pub(super) fn encode_attempt(a: Attempt) -> BlobFetchAttempt {
    BlobFetchAttempt {
        providers: a.providers,
        absent: a.absent,
        unreachable: a.unreachable,
        stalled: a.stalled,
        invalid: a.invalid,
        unsupported: a.unsupported,
        failed: a.failed,
    }
}

pub(super) fn decode_attempt(a: BlobFetchAttempt) -> Result<Attempt, ReadError> {
    let classified: u64 = [
        a.absent,
        a.unreachable,
        a.stalled,
        a.invalid,
        a.unsupported,
        a.failed,
    ]
    .into_iter()
    .map(u64::from)
    .sum();
    if u64::from(a.providers) != classified {
        return Err(ReadError::InvalidData("inconsistent blob attempt"));
    }
    Ok(Attempt {
        providers: a.providers,
        absent: a.absent,
        unreachable: a.unreachable,
        stalled: a.stalled,
        invalid: a.invalid,
        unsupported: a.unsupported,
        failed: a.failed,
    })
}
