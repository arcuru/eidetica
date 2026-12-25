//! Advisory named-batch availability from the Database's existing peers.

use std::pin::Pin;

use futures_util::Stream;
use tokio::{
    sync::mpsc,
    time::{Instant, timeout, timeout_at},
};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Status, Streaming};

use crate::{
    DatabaseKey, ID, Instance,
    auth::generate_challenge,
    blob::MAX_BLOB_AVAILABILITY_BATCH,
    sync::{PeerId, Sync},
};

use super::{
    ReadClient, ReadError,
    blob::{self, CALL_TIMEOUT, WORK_TIMEOUT},
    delivery::Delivery,
    server::InputLease,
    wire::{
        self, database_blob_availability_frame::Frame as Output,
        database_blob_availability_input::Frame as Input, database_blob_availability_result::Value,
        *,
    },
};

pub(super) struct AvailabilityPlan {
    signer: Plan,
    cids: Vec<ID>,
    hints: Vec<PeerId>,
}

impl AvailabilityPlan {
    pub fn parse(request: DatabaseBlobAvailabilityRequest) -> Result<Self, ReadError> {
        if request.revision != REVISION {
            return Err(ReadError::Unsupported);
        }
        check_count(request.cids.len())?;
        Ok(Self {
            signer: Plan::parse_signer(&request.database, &request.public_key, request.identity)?,
            cids: request
                .cids
                .iter()
                .map(|s| blob::blob_cid(s))
                .collect::<Result<_, _>>()?,
            hints: blob::parse_hints(&request.peer_hints)?,
        })
    }

    pub fn transcript(&self, challenge: &Challenge) -> Vec<u8> {
        let mut out = self.signer.signer_transcript(
            b"eidetica.service.v1/Reads/DatabaseBlobAvailability\0",
            challenge,
        );
        out.extend_from_slice(&(self.cids.len() as u32).to_be_bytes());
        for cid in &self.cids {
            field(&mut out, cid.to_string().as_bytes());
        }
        blob::hint_fields(&mut out, &self.hints);
        out
    }
}

fn check_count(count: usize) -> Result<(), ReadError> {
    match count {
        0 => Err(ReadError::InvalidData("empty blob availability request")),
        1..=MAX_BLOB_AVAILABILITY_BATCH => Ok(()),
        _ => Err(ReadError::Limit),
    }
}

pub(super) type Frames =
    Pin<Box<dyn Stream<Item = Result<DatabaseBlobAvailabilityFrame, Status>> + Send>>;

pub(super) fn serve(
    instance: Instance,
    producer: [u8; 16],
    query_lease: InputLease,
    mut input: Streaming<DatabaseBlobAvailabilityInput>,
    delivery: Delivery,
) -> Frames {
    Box::pin(async_stream::try_stream! {
        let Some(Input::Request(request)) = query_lease.message(&mut input).await?.and_then(|m| m.frame) else {
            Err(Status::invalid_argument("expected availability request"))?;
            return;
        };
        let plan = AvailabilityPlan::parse(request).map_err(blob::plan_status)?;
        let challenge = Challenge { producer: producer.to_vec(), nonce: generate_challenge() };
        let proof_lease = InputLease::new(query_lease.take()?);
        yield DatabaseBlobAvailabilityFrame { frame: Some(Output::Challenge(challenge.clone())) };
        let Some(Input::Signature(signature)) = proof_lease.message(&mut input).await?.and_then(|m| m.frame) else {
            Err(Status::invalid_argument("expected availability proof"))?;
            return;
        };
        blob::finish_proof(&proof_lease, &mut input, &plan.signer, &plan.transcript(&challenge), &signature).await?;
        drop(input);
        let permit = proof_lease.take()?;
        let value = timeout(WORK_TIMEOUT, query(&instance, plan)).await
            .map_err(|_| Status::deadline_exceeded("blob availability exceeded work deadline"))??;
        delivery.arm(permit);
        yield DatabaseBlobAvailabilityFrame { frame: Some(Output::Result(DatabaseBlobAvailabilityResult { value: Some(value) })) };
    })
}

async fn query(instance: &Instance, plan: AvailabilityPlan) -> Result<Value, Status> {
    blob::gate(instance, &plan.signer).await?;
    let sync = instance
        .sync()
        .ok_or_else(|| Status::failed_precondition("sync not enabled"))?;
    Ok(
        match sync
            .database_blob_availability(&plan.signer.database, &plan.cids, &plan.hints)
            .await
            .map_err(|_| Status::internal("blob provider selection failed"))?
        {
            Ok(available) => Value::Answer(BlobAvailabilityAnswer { available }),
            Err((answered, failures)) => Value::Unavailable(BlobAvailabilityUnavailable {
                answered,
                failures: Some(blob::encode_attempt(failures)),
            }),
        },
    )
}

pub(super) async fn call(
    client: &ReadClient,
    key: &DatabaseKey,
    database: &ID,
    cids: &[ID],
    hints: &[PeerId],
) -> Result<Vec<bool>, ReadError> {
    check_count(cids.len()).map_err(blob::local_error)?;
    let public = key.public_key();
    let query = DatabaseBlobAvailabilityRequest {
        revision: REVISION,
        database: database.to_string(),
        public_key: public.to_prefixed_string(),
        identity: Some(wire::identity(key.identity(), &public)?),
        cids: cids.iter().map(ToString::to_string).collect(),
        peer_hints: blob::encode_hints(hints)?,
    };
    let plan = AvailabilityPlan::parse(query.clone()).map_err(blob::local_error)?;
    let deadline = Instant::now() + CALL_TIMEOUT;
    let (send, recv) = mpsc::channel(1);
    send.try_send(DatabaseBlobAvailabilityInput {
        frame: Some(Input::Request(query)),
    })
    .map_err(|_| ReadError::Incomplete)?;
    let mut request = Request::new(ReceiverStream::new(recv));
    request.set_timeout(CALL_TIMEOUT);
    let mut rpc = client.rpc.clone();
    let mut body = timeout_at(deadline, rpc.database_blob_availability(request))
        .await
        .map_err(|_| ReadError::Incomplete)?
        .map_err(blob::status_error)?
        .into_inner();
    let Some(Output::Challenge(challenge)) = receive(&mut body, deadline).await? else {
        return Err(ReadError::InvalidData("missing availability challenge"));
    };
    blob::check_challenge(&challenge, client.producer)?;
    let proof = key.signing_key().sign(&plan.transcript(&challenge));
    timeout_at(
        deadline,
        send.send(DatabaseBlobAvailabilityInput {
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
        _ => return Err(ReadError::InvalidData("unexpected availability frame")),
    };
    match receive(&mut body, deadline).await {
        Ok(None) => decode_result(result, plan.cids.len()),
        Ok(Some(_)) => Err(ReadError::InvalidData("frame after availability result")),
        Err(_) => Err(ReadError::Incomplete),
    }
}

async fn receive(
    body: &mut Streaming<DatabaseBlobAvailabilityFrame>,
    deadline: Instant,
) -> Result<Option<Output>, ReadError> {
    timeout_at(deadline, body.message())
        .await
        .map_err(|_| ReadError::Incomplete)?
        .map_err(blob::status_error)?
        .map(|m| {
            m.frame
                .ok_or(ReadError::InvalidData("unknown availability frame"))
        })
        .transpose()
}

fn decode_result(
    result: DatabaseBlobAvailabilityResult,
    count: usize,
) -> Result<Vec<bool>, ReadError> {
    match result.value {
        Some(Value::Answer(answer)) if answer.available.len() == count => Ok(answer.available),
        Some(Value::Unavailable(a)) => {
            let failures = blob::decode_attempt(a.failures.ok_or(ReadError::InvalidData(
                "missing availability failure counts",
            ))?)?;
            if failures.absent != 0
                || u64::from(a.answered) + u64::from(failures.providers)
                    > Sync::MAX_BLOB_PROVIDERS as u64
            {
                return Err(ReadError::InvalidData("inconsistent availability attempt"));
            }
            Err(ReadError::BlobAvailabilityUnavailable {
                answered: a.answered,
                failures,
            })
        }
        _ => Err(ReadError::InvalidData(
            "missing or invalid availability result",
        )),
    }
}
