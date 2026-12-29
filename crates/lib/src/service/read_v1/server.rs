use std::{
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use futures_util::Stream;
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    task::JoinHandle,
    time::{Instant, sleep_until, timeout_at},
};
use tonic::{Request, Response, Status, Streaming, body::Body, codegen::http, transport::Server};
use tower::util::MapRequestLayer;

use crate::{
    Error, ID, Instance,
    auth::generate_challenge,
    backend::BackendError,
    instance::InstanceError,
    service::server::BoundSocket,
    state::{StateAdmission, StateError, StateOperation, StateReader, bounded::CaptureLimits},
};

use super::{ReadError, client::framing::CheckedBody, wire::*};

#[cfg(test)]
mod tests;

const PROOF_TIMEOUT: Duration = Duration::from_secs(3);
const WORK_TIMEOUT: Duration = Duration::from_secs(30);
const CAPTURE_ENTRIES: usize = 2048;
const CAPTURE_BYTES: usize = 32 * 1024 * 1024;
const CAPTURE_DISCOVERED: usize = 8192;
// Counts main and Settings edges, including across committed delegation hops.
const CAPTURE_EDGES: usize = 8192;

/// Owner of a distinct, read-only Unix socket. Uses the same path, locking and
/// permission rules as the existing local service; does not open another backend.
pub struct ReadServer {
    socket: BoundSocket,
    service: ReadService,
}

impl ReadServer {
    /// Bind the protected Unix socket on a locally owned engine for Capture only.
    pub async fn bind(instance: Instance, path: impl Into<PathBuf>) -> crate::Result<Self> {
        instance.require_local_engine()?;
        Ok(Self {
            socket: BoundSocket::bind(path.into()).await?,
            service: ReadService {
                instance,
                producer: *uuid::Uuid::new_v4().as_bytes(),
                reads: Arc::new(Semaphore::new(ACTIVE_READS)),
                admission: None,
                point_reads: false,
            },
        })
    }

    /// Enable the bounded GetEntry and VerifyEntrySignature RPCs on this socket.
    /// Both operations still require current Read and a caller-held signer.
    pub fn with_point_reads(mut self) -> Self {
        self.service.point_reads = true;
        self
    }

    /// Supply the engine's independent, nonblocking read admission decision.
    pub fn with_state_admission(mut self, admission: Arc<StateAdmission>) -> Self {
        self.service.admission = Some(admission);
        self
    }

    /// Serve until the shutdown watch changes or is dropped.
    pub async fn run(
        self,
        mut shutdown: watch::Receiver<()>,
    ) -> Result<(), tonic::transport::Error> {
        let incoming = async_stream::stream! {
            loop {
                yield self.socket.listener.accept().await.map(|(socket, _)| socket);
            }
        };
        Server::builder()
            .max_concurrent_streams(16)
            .max_connection_age(Duration::from_secs(300))
            .max_connection_age_grace(PROOF_TIMEOUT)
            .layer(MapRequestLayer::new(|request: http::Request<Body>| {
                request.map(checked_request_body)
            }))
            .add_service(
                reads_server::ReadsServer::new(self.service)
                    .max_decoding_message_size(MESSAGE_BYTES)
                    .max_encoding_message_size(MESSAGE_BYTES),
            )
            .serve_with_incoming_shutdown(incoming, async move {
                let _ = shutdown.changed().await;
            })
            .await
    }
}

fn checked_request_body(body: Body) -> Body {
    Body::new(CheckedBody::request(body))
}

type ReadFrames = Pin<Box<dyn Stream<Item = Result<ReadFrame, Status>> + Send>>;
type EntryFrames = Pin<Box<dyn Stream<Item = Result<EntryFrame, Status>> + Send>>;

struct ReadService {
    instance: Instance,
    producer: [u8; 16],
    reads: Arc<Semaphore>,
    admission: Option<Arc<StateAdmission>>,
    point_reads: bool,
}

#[tonic::async_trait]
impl reads_server::Reads for ReadService {
    type ReadStream = ReadFrames;
    type GetEntryStream = EntryFrames;
    type VerifyEntrySignatureStream = EntryFrames;

    async fn get_capabilities(
        &self,
        _: Request<CapabilityRequest>,
    ) -> Result<Response<Capabilities>, Status> {
        Ok(Response::new(Capabilities {
            revision: REVISION,
            producer: self.producer.to_vec(),
            get_entry: self.point_reads,
            verify_entry_signature: self.point_reads,
        }))
    }

    async fn get_entry(
        &self,
        request: Request<Streaming<EntryInput>>,
    ) -> Result<Response<Self::GetEntryStream>, Status> {
        self.point(EntryOp::GetEntry, request.into_inner())
            .map(Response::new)
    }

    async fn verify_entry_signature(
        &self,
        request: Request<Streaming<EntryInput>>,
    ) -> Result<Response<Self::VerifyEntrySignatureStream>, Status> {
        self.point(EntryOp::VerifyEntrySignature, request.into_inner())
            .map(Response::new)
    }

    async fn read(
        &self,
        request: Request<Streaming<ReadInput>>,
    ) -> Result<Response<ReadFrames>, Status> {
        // Acquire before waiting on an untrusted request stream. Capability
        // reads bypass this pool and so can't queue behind bulk producers.
        let Ok(permit) = self.reads.clone().try_acquire_owned() else {
            // Domain outcomes require an End frame and OK trailers, even
            // when admission fails before we read or authenticate the query.
            let frames = futures_util::stream::iter([Ok(terminal(Outcome::Limit, None))]);
            return Ok(Response::new(Box::pin(frames)));
        };
        let mut input = request.into_inner();
        let instance = self.instance.clone();
        let admission = self.admission.clone();
        let producer = self.producer;
        let query_lease = InputLease::new(permit);
        let response = async_stream::try_stream! {
            let query = match query_lease.next_input(&mut input, |m| m.frame).await? {
                Some(read_input::Frame::Query(q)) => q,
                _ => Err(Status::invalid_argument("expected read query"))?,
            };
            let plan = match Plan::parse(query) {
                Ok(plan) => plan,
                Err(error) => { yield failure(error)?; return; }
            };
            let challenge = Challenge { producer: producer.to_vec(), nonce: generate_challenge() };
            let proof_lease = InputLease::new(query_lease.take()?);
            yield frame(read_frame::Frame::Challenge(challenge.clone()));
            let signature = match proof_lease.next_input(&mut input, |m| m.frame).await? {
                Some(read_input::Frame::Signature(signature)) => signature,
                _ => Err(Status::invalid_argument("expected proof"))?,
            };
            let verified = plan.key.verify(&plan.transcript(&challenge), &signature).is_ok();
            proof_lease.check_deadline()?;
            if !verified {
                yield failure(ReadError::Denied)?;
                return;
            }
            if proof_lease.next_input(&mut input, |m| m.frame).await?.is_some() {
                Err(Status::invalid_argument("request must end after proof"))?;
            }
            drop(input);
            // Once admitted, only the response stream owns the permit and
            // backend future. Dropping it cancels work and releases the slot.
            let _permit = proof_lease.take()?;
            let deadline = Instant::now() + WORK_TIMEOUT;
            let context = match capture(&instance, admission.as_deref(), producer, plan, deadline).await {
                Ok(context) => context,
                Err(error) => { yield failure(error)?; return; }
            };
            yield frame(read_frame::Frame::Start(context.clone()));
            if Instant::now() >= deadline {
                yield failure(ReadError::Limit)?;
                return;
            }
            yield terminal(Outcome::Complete, Some(context));
        };
        Ok(Response::new(Box::pin(response)))
    }
}

// Output flow control can stop polling the response while it owns a slot.
// Only permit expiry runs separately; request and backend work stay in the stream.
struct InputLease {
    permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>,
    deadline: Instant,
    timer: JoinHandle<()>,
}

impl InputLease {
    fn new(permit: OwnedSemaphorePermit) -> Self {
        let permit = Arc::new(Mutex::new(Some(permit)));
        let deadline = Instant::now() + PROOF_TIMEOUT;
        let weak = Arc::downgrade(&permit);
        let timer = tokio::spawn(async move {
            sleep_until(deadline).await;
            if let Some(permit) = weak.upgrade() {
                drop(permit.lock().unwrap().take());
            }
        });
        Self {
            permit,
            deadline,
            timer,
        }
    }

    fn check_deadline(&self) -> Result<(), Status> {
        if Instant::now() >= self.deadline {
            return Err(proof_timed_out());
        }
        Ok(())
    }

    async fn next_input<T, F>(
        &self,
        input: &mut Streaming<T>,
        frame: impl FnOnce(T) -> Option<F>,
    ) -> Result<Option<F>, Status> {
        self.check_deadline()?;
        let message = timeout_at(self.deadline, input.message()).await;
        self.check_deadline()?;
        message
            .map_err(|_| proof_timed_out())??
            .map(|m| frame(m).ok_or_else(|| Status::invalid_argument("unknown input frame")))
            .transpose()
    }

    fn take(self) -> Result<OwnedSemaphorePermit, Status> {
        let mut permit = self.permit.lock().unwrap();
        self.check_deadline()?;
        permit.take().ok_or_else(proof_timed_out)
    }
}

impl Drop for InputLease {
    fn drop(&mut self) {
        self.timer.abort();
        drop(self.permit.lock().unwrap().take());
    }
}

fn proof_timed_out() -> Status {
    Status::deadline_exceeded("read proof timed out")
}

impl ReadService {
    fn point(&self, op: EntryOp, mut input: Streaming<EntryInput>) -> Result<EntryFrames, Status> {
        use entry_input::Frame as Input;
        if !self.point_reads {
            return Err(Status::unimplemented("Entry point reads are disabled"));
        }
        let Ok(permit) = self.reads.clone().try_acquire_owned() else {
            return Ok(Box::pin(futures_util::stream::iter([entry_failure(
                ReadError::Limit,
            )])));
        };
        let instance = self.instance.clone();
        let admission = self.admission.clone();
        let producer = self.producer;
        let query_lease = InputLease::new(permit);
        Ok(Box::pin(async_stream::try_stream! {
            let query = match query_lease.next_input(&mut input, |m| m.frame).await? {
                Some(Input::Query(q)) => q,
                _ => Err(Status::invalid_argument("expected Entry query"))?,
            };
            let (plan, id) = match Plan::entry(query) {
                Ok(parsed) => parsed,
                Err(error) => { yield entry_failure(error)?; return; }
            };
            let challenge = Challenge { producer: producer.to_vec(), nonce: generate_challenge() };
            let proof_lease = InputLease::new(query_lease.take()?);
            yield EntryFrame { frame: Some(entry_frame::Frame::Challenge(challenge.clone())) };
            let signature = match proof_lease.next_input(&mut input, |m| m.frame).await? {
                Some(Input::Signature(signature)) => signature,
                _ => Err(Status::invalid_argument("expected Entry proof"))?,
            };
            let verified = plan.key.verify(&plan.entry_transcript(&challenge, op, &id), &signature).is_ok();
            proof_lease.check_deadline()?;
            if !verified {
                yield entry_failure(ReadError::Denied)?;
                return;
            }
            if proof_lease.next_input(&mut input, |m| m.frame).await?.is_some() {
                Err(Status::invalid_argument("request must end after proof"))?;
            }
            drop(input);
            let permit = proof_lease.take()?;
            let operation = match op {
                EntryOp::GetEntry => StateOperation::GetEntry { id: &id },
                EntryOp::VerifyEntrySignature => StateOperation::VerifyEntrySignature { id: &id },
            };
            if admission.is_some_and(|admit| !admit(&plan.database, operation)) {
                drop(permit);
                yield entry_failure(ReadError::Refused)?;
                return;
            }
            let deadline = Instant::now() + WORK_TIMEOUT;
            yield point_result(permit, deadline, evaluate_point(&instance, op, &plan, &id, deadline)).await?;
        }))
    }
}

pub(super) async fn point_result(
    _permit: tokio::sync::OwnedSemaphorePermit,
    deadline: Instant,
    work: impl Future<Output = crate::Result<entry_result::Outcome>>,
) -> Result<EntryFrame, Status> {
    // timeout_at bounds pending I/O but polls the inner future first. A ready
    // poll can overrun the deadline, even when returning a miss or an error.
    let result = tokio::time::timeout_at(deadline, work).await;
    if Instant::now() >= deadline {
        return entry_failure(ReadError::Limit);
    }
    match result {
        Ok(Ok(outcome)) => Ok(entry_terminal(outcome)),
        Ok(Err(error)) => entry_error(error),
        Err(_) => entry_failure(ReadError::Limit),
    }
}

async fn evaluate_point(
    instance: &Instance,
    op: EntryOp,
    plan: &Plan,
    id: &ID,
    deadline: Instant,
) -> crate::Result<entry_result::Outcome> {
    let limits = super::point::PointLimits {
        deadline,
        evidence_bytes: CAPTURE_BYTES,
        entry_bytes: ENTRY_BYTES,
    };
    let Plan {
        key,
        identity,
        database,
    } = plan;
    match op {
        EntryOp::GetEntry => {
            let entry = super::point::lookup(instance, key, identity, database, id, limits).await?;
            let bytes = entry.canonical_bytes()?;
            if bytes.len() > ENTRY_BYTES {
                return Err(StateError::Limit.into());
            }
            Ok(entry_result::Outcome::Data(bytes))
        }
        EntryOp::VerifyEntrySignature => {
            let valid = super::point::verify(instance, key, identity, database, id, limits).await?;
            Ok(entry_result::Outcome::SignatureValid(valid))
        }
    }
}

fn entry_terminal(outcome: entry_result::Outcome) -> EntryFrame {
    EntryFrame {
        frame: Some(entry_frame::Frame::Result(EntryResult {
            outcome: Some(outcome),
        })),
    }
}

fn entry_failure(error: ReadError) -> Result<EntryFrame, Status> {
    Ok(entry_terminal(entry_result::Outcome::Failure(
        failure_code(error)?.into(),
    )))
}

fn entry_error(error: Error) -> Result<EntryFrame, Status> {
    use BackendError::*;
    let cause = match error {
        Error::Backend(inner) => match *inner {
            EntryNotFound { .. } => {
                return Ok(entry_terminal(entry_result::Outcome::Miss(EntryMiss {})));
            }
            EntryTooLarge { .. } | StoreBoundaryTooLarge { .. } => ReadError::Limit,
            EntryOwnerLookupUnsupported
            | BoundedEntryReadUnsupported
            | BoundedStoreBoundaryUnsupported => ReadError::Unsupported,
            _ => engine_error(Error::Backend(inner)),
        },
        Error::Instance(inner) if matches!(*inner, InstanceError::EntryNotInDatabase { .. }) => {
            ReadError::InvalidBoundary
        }
        other => engine_error(other),
    };
    entry_failure(cause)
}

fn frame(frame: read_frame::Frame) -> ReadFrame {
    ReadFrame { frame: Some(frame) }
}

fn terminal(outcome: Outcome, context: Option<Context>) -> ReadFrame {
    frame(read_frame::Frame::End(End {
        outcome: outcome.into(),
        context,
    }))
}

fn failure(error: ReadError) -> Result<ReadFrame, Status> {
    Ok(terminal(failure_code(error)?, None))
}

fn failure_code(error: ReadError) -> Result<Outcome, Status> {
    let outcome = match error {
        ReadError::Refused => Outcome::Refused,
        ReadError::Denied => Outcome::Denied,
        ReadError::InvalidBoundary => Outcome::InvalidBoundary,
        ReadError::UnavailableHistory => Outcome::UnavailableHistory,
        ReadError::Unsupported => Outcome::Unsupported,
        ReadError::Limit => Outcome::Limit,
        ReadError::InvalidData(_) => return Err(Status::invalid_argument("invalid read data")),
        _ => return Err(Status::internal("read did not complete")),
    };
    Ok(outcome)
}

fn engine_error(error: crate::Error) -> ReadError {
    match error {
        crate::Error::State(StateError::Refused) => ReadError::Refused,
        crate::Error::State(StateError::Denied) => ReadError::Denied,
        crate::Error::State(StateError::InvalidBoundary) => ReadError::InvalidBoundary,
        crate::Error::State(StateError::UnavailableHistory) => ReadError::UnavailableHistory,
        crate::Error::State(StateError::UnsupportedProjection) => ReadError::Unsupported,
        crate::Error::State(StateError::Limit) => ReadError::Limit,
        err => {
            tracing::debug!(error = %err.module(), "v1 read engine failed");
            ReadError::Incomplete
        }
    }
}

async fn capture(
    instance: &Instance,
    admission: Option<&StateAdmission>,
    producer: [u8; 16],
    plan: Plan,
    deadline: Instant,
) -> Result<Context, ReadError> {
    // Native credential records cannot be reached through this endpoint.
    if &plan.database == instance.users_db_id() {
        return Err(ReadError::Denied);
    }
    let cut = StateReader::from_proven_signer(instance, plan.key.clone(), &plan.identity)
        .with_admission(admission)
        .capture_bounded(
            &plan.database,
            CaptureLimits {
                max_tips: MAX_TIPS,
                max_entries: CAPTURE_ENTRIES,
                max_bytes: CAPTURE_BYTES,
                max_discovered: CAPTURE_DISCOVERED,
                max_edges: CAPTURE_EDGES,
                deadline,
            },
        )
        .await
        .map_err(engine_error)?;
    Ok(plan.wire_context(producer, cut.snapshot()))
}
