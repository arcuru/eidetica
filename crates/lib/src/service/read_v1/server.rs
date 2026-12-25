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
    Instance,
    auth::generate_challenge,
    service::server::BoundSocket,
    state::{StateAdmission, StateError, StateReader, bounded::CaptureLimits},
};

use super::{ReadError, client::framing::CheckedBody, wanted::Method, wire::*};

#[cfg(test)]
mod tests;
mod wanted;
use wanted::WantedFrames;

const PROOF_TIMEOUT: Duration = Duration::from_secs(3);
const WORK_TIMEOUT: Duration = Duration::from_secs(30);
const CAPTURE_ENTRIES: usize = 2048;
const CAPTURE_BYTES: usize = 32 * 1024 * 1024;
const CAPTURE_DISCOVERED: usize = 8192;
// Counts main and Settings edges, including across committed delegation hops.
const CAPTURE_EDGES: usize = 8192;

/// Owner of a distinct Unix socket. Uses the same path, locking and
/// permission rules as the existing local service; does not open another backend.
pub struct ReadServer {
    socket: BoundSocket,
    service: ReadService,
}

impl ReadServer {
    /// Bind the protected Unix socket on a locally owned engine.
    pub async fn bind(instance: Instance, path: impl Into<PathBuf>) -> crate::Result<Self> {
        instance.require_local_engine()?;
        Ok(Self {
            socket: BoundSocket::bind(path.into()).await?,
            service: ReadService {
                instance,
                producer: *uuid::Uuid::new_v4().as_bytes(),
                reads: Arc::new(Semaphore::new(ACTIVE_READS)),
                admission: None,
                blob_status: false,
                wanted_blobs: false,
            },
        })
    }

    /// Supply the engine's independent, nonblocking Capture admission decision.
    pub fn with_state_admission(mut self, admission: Arc<StateAdmission>) -> Self {
        self.service.admission = Some(admission);
        self
    }

    /// Enable authenticated observation of explicitly named local blobs.
    /// Does not enable blob transfer, registration access or credential release.
    pub fn with_blob_status(mut self) -> Self {
        self.service.blob_status = true;
        self
    }

    /// Enable both login-scoped wanted-set operations. This permits durable
    /// registration changes, independently of named blob observation.
    pub fn with_wanted_blobs(mut self) -> Self {
        self.service.wanted_blobs = true;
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
type BlobStatusFrames = Pin<Box<dyn Stream<Item = Result<BlobStatusFrame, Status>> + Send>>;

struct ReadService {
    instance: Instance,
    producer: [u8; 16],
    reads: Arc<Semaphore>,
    admission: Option<Arc<StateAdmission>>,
    blob_status: bool,
    wanted_blobs: bool,
}

#[tonic::async_trait]
impl reads_server::Reads for ReadService {
    type ReadStream = ReadFrames;
    type BlobStatusStream = BlobStatusFrames;
    type WantedBlobsStream = WantedFrames;
    type SetWantedBlobsStream = WantedFrames;

    async fn wanted_blobs(
        &self,
        request: Request<Streaming<WantedInput>>,
    ) -> Result<Response<WantedFrames>, Status> {
        Ok(self.wanted_call(Method::Read, request.into_inner()))
    }

    async fn set_wanted_blobs(
        &self,
        request: Request<Streaming<WantedInput>>,
    ) -> Result<Response<WantedFrames>, Status> {
        Ok(self.wanted_call(Method::Replace, request.into_inner()))
    }

    async fn get_capabilities(
        &self,
        _: Request<CapabilityRequest>,
    ) -> Result<Response<Capabilities>, Status> {
        Ok(Response::new(Capabilities {
            revision: REVISION,
            producer: self.producer.to_vec(),
            blob_status: self.blob_status,
            wanted_blobs: self.wanted_blobs,
        }))
    }

    async fn blob_status(
        &self,
        request: Request<Streaming<BlobStatusInput>>,
    ) -> Result<Response<BlobStatusFrames>, Status> {
        use blob_status_end::Result as Terminal;
        use blob_status_input::Frame as Input;
        if !self.blob_status {
            return Ok(Response::new(Box::pin(futures_util::stream::iter([Ok(
                blob_status_failure(BlobStatusFailure::BlobStatusUnsupported),
            )]))));
        }
        let Ok(permit) = self.reads.clone().try_acquire_owned() else {
            return Ok(Response::new(Box::pin(futures_util::stream::iter([Ok(
                blob_status_failure(BlobStatusFailure::BlobStatusLimit),
            )]))));
        };
        let mut input = request.into_inner();
        let instance = self.instance.clone();
        let producer = self.producer;
        let query_lease = InputLease::new(permit);
        let response = async_stream::try_stream! {
            let query = match query_lease.next_input(&mut input, |m| m.frame).await? {
                Some(Input::Query(query)) => query,
                _ => Err(Status::invalid_argument("expected named blob status query"))?,
            };
            let (key, cids) = match query.parse() {
                Ok(parsed) => parsed,
                Err(error) => {
                    let failure = match error {
                        ReadError::Unsupported => Ok(BlobStatusFailure::BlobStatusUnsupported),
                        ReadError::Limit => Ok(BlobStatusFailure::BlobStatusLimit),
                        ReadError::Denied => Ok(BlobStatusFailure::BlobStatusDenied),
                        _ => Err(Status::invalid_argument("invalid blob status query")),
                    }?;
                    yield blob_status_failure(failure);
                    return;
                }
            };
            let challenge = Challenge { producer: producer.to_vec(), nonce: generate_challenge() };
            let proof_lease = InputLease::new(query_lease.take()?);
            yield BlobStatusFrame { frame: Some(blob_status_frame::Frame::Challenge(challenge.clone())) };
            let proof = match proof_lease.next_input(&mut input, |m| m.frame).await? {
                Some(Input::Signature(signature)) => signature,
                _ => Err(Status::invalid_argument("expected blob status proof"))?,
            };
            let verified = key.verify(&query.transcript(&challenge), &proof).is_ok();
            proof_lease.check_deadline()?;
            if !verified {
                yield blob_status_failure(BlobStatusFailure::BlobStatusDenied);
                return;
            }
            if proof_lease.next_input(&mut input, |m| m.frame).await?.is_some() {
                Err(Status::invalid_argument("request must end after proof"))?;
            }
            drop(input);
            // Nothing runs independently of the response body. Dropping it
            // abandons this read and returns the shared read slot.
            let _permit = proof_lease.take()?;
            let deadline = Instant::now() + WORK_TIMEOUT;
            let statuses = match timeout_at(deadline, instance.blob_status_local(&cids)).await {
                Ok(result) => result.map_err(|error| {
                    tracing::debug!(error = %error.module(), "v1 blob status observation failed");
                    Status::internal("blob status observation failed")
                })?,
                Err(_) => {
                    yield blob_status_failure(BlobStatusFailure::BlobStatusLimit);
                    return;
                }
            };
            yield blob_status_terminal(Terminal::Complete(BlobStatusRows {
                rows: statuses.into_iter().map(BlobStatusRow::from).collect(),
            }));
        };
        Ok(Response::new(Box::pin(response)))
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

    async fn next_input<T: Send + 'static, F>(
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

fn blob_status_terminal(result: blob_status_end::Result) -> BlobStatusFrame {
    BlobStatusFrame {
        frame: Some(blob_status_frame::Frame::End(BlobStatusEnd {
            result: Some(result),
        })),
    }
}

fn blob_status_failure(failure: BlobStatusFailure) -> BlobStatusFrame {
    blob_status_terminal(blob_status_end::Result::Failure(failure.into()))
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
    Ok(terminal(outcome, None))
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
