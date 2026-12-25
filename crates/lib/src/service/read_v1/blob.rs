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
    sync::SyncError,
};

use super::{
    ReadError,
    client::framing::CheckedChannel,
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
const WORK_TIMEOUT: Duration = Duration::from_secs(130);
// Leave room for both proof leases, encoding/delivery, and clean trailers.
const CALL_TIMEOUT: Duration = Duration::from_secs(150);

pub(super) struct FetchPlan {
    signer: Plan,
    cid: ID,
    range: Range<u64>,
}

impl FetchPlan {
    pub fn parse(request: FetchBlobRangeRequest) -> Result<Self, ReadError> {
        if request.revision != REVISION {
            return Err(ReadError::Unsupported);
        }
        let cid =
            ID::parse(&request.cid).map_err(|_| ReadError::InvalidData("invalid blob CID"))?;
        if validate_blob_cid(&cid).is_err() || cid.to_string() != request.cid {
            return Err(ReadError::InvalidData("expected canonical raw BLAKE3 CID"));
        }
        Ok(Self {
            signer: Plan::parse_signer(&request.database, &request.public_key, request.identity)?,
            cid,
            range: request.start..request.end,
        })
    }

    pub fn transcript(&self, challenge: &Challenge) -> Vec<u8> {
        let mut out = self
            .signer
            .signer_transcript(b"eidetica.service.v1/Reads/FetchBlobRange\0", challenge);
        field(&mut out, self.cid.to_string().as_bytes());
        out.extend_from_slice(&self.range.start.to_be_bytes());
        out.extend_from_slice(&self.range.end.to_be_bytes());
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
        let plan = FetchPlan::parse(request).map_err(|e| match e {
            ReadError::Unsupported => Status::unimplemented("unsupported service revision"),
            ReadError::Denied => Status::permission_denied("invalid signer"),
            ReadError::Limit => Status::resource_exhausted("signer path limit"),
            _ => Status::invalid_argument("invalid blob request"),
        })?;
        let challenge = Challenge { producer: producer.to_vec(), nonce: generate_challenge() };
        let proof_lease = InputLease::new(query_lease.take()?);
        yield FetchBlobRangeFrame { frame: Some(Output::Challenge(challenge.clone())) };
        let Some(Input::Signature(signature)) = proof_lease.message(&mut input).await?.and_then(|m| m.frame) else {
            Err(Status::invalid_argument("expected blob proof"))?;
            return;
        };
        let verified = plan.signer.key.verify(&plan.transcript(&challenge), &signature).is_ok();
        proof_lease.check_deadline()?;
        if !verified {
            Err(Status::permission_denied("invalid signer proof"))?;
        }
        if proof_lease.message(&mut input).await?.is_some() {
            Err(Status::invalid_argument("request must end after proof"))?;
        }
        drop(input);
        let permit = proof_lease.take()?;
        let value = timeout(WORK_TIMEOUT, fetch(&instance, plan)).await
            .map_err(|_| Status::deadline_exceeded("blob fetch exceeded work deadline"))??;
        delivery.arm(permit);
        yield FetchBlobRangeFrame { frame: Some(Output::Result(FetchBlobRangeResult { value: Some(value) })) };
    })
}

async fn fetch(instance: &Instance, plan: FetchPlan) -> Result<Value, Status> {
    let Plan {
        database,
        key,
        identity,
    } = plan.signer;
    if &database == instance.users_db_id() {
        return Err(Status::permission_denied("database Read required"));
    }
    gate_tree_permission(instance, &key, &identity, &database, Permission::Read, true)
        .await
        .map_err(|_| Status::permission_denied("database Read required"))?;
    match instance
        .fetch_blob_range_for_database(&database, &plan.cid, plan.range, |bytes| {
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
        })
        .await
    {
        Ok(Some(data)) => Ok(Value::Data(data)),
        Ok(None) => Ok(Value::Absent(BlobAbsent {})),
        Err(Error::Sync(error)) => match *error {
            SyncError::BlobUnavailable { attempt, .. } => {
                Ok(Value::Unavailable(BlobFetchAttempt {
                    providers: attempt.providers,
                    absent: attempt.absent,
                    unreachable: attempt.unreachable,
                    stalled: attempt.stalled,
                    invalid: attempt.invalid,
                    unsupported: attempt.unsupported,
                    failed: attempt.failed,
                }))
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
    mut rpc: reads_client::ReadsClient<CheckedChannel>,
    producer: [u8; 16],
    key: &DatabaseKey,
    database: &ID,
    cid: &ID,
    range: Range<u64>,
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
    };
    let plan = FetchPlan::parse(query.clone()).map_err(|e| match e {
        ReadError::Limit => ReadError::LocalLimit,
        e => e,
    })?;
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
    if challenge.producer.as_slice() != producer || challenge.nonce.len() != 32 {
        return Err(ReadError::InvalidData("unrecognized producer or challenge"));
    }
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

fn status_error(status: Status) -> ReadError {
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
            let attempt = Attempt {
                providers: a.providers,
                absent: a.absent,
                unreachable: a.unreachable,
                stalled: a.stalled,
                invalid: a.invalid,
                unsupported: a.unsupported,
                failed: a.failed,
            };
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
            // A bounded provider scan can be incomplete even when every
            // provider actually queried answered absent. Only Absent is None.
            if u64::from(a.providers) != classified {
                return Err(ReadError::InvalidData("inconsistent blob attempt"));
            }
            Err(ReadError::BlobUnavailable {
                cid: plan.cid,
                attempt,
            })
        }
        _ => Err(ReadError::InvalidData("missing or invalid blob result")),
    }
}
