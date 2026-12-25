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
use tower::util::{MapRequestLayer, MapResponseLayer};

use crate::{
    Instance,
    auth::generate_challenge,
    service::server::BoundSocket,
    state::{StateAdmission, StateError, StateReader, bounded::CaptureLimits},
};

use super::{
    ReadError,
    client::framing::CheckedBody,
    delivery::{BlobWriter, Delivery, ReadSocket},
    wire::*,
};

#[cfg(test)]
mod tests;

pub(super) const PROOF_TIMEOUT: Duration = Duration::from_secs(3);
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
            },
        })
    }

    /// Supply the engine's independent, nonblocking Capture admission decision.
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
                yield self.socket.listener.accept().await.map(|(socket, _)| ReadSocket(socket));
            }
        };
        Server::builder()
            .max_concurrent_streams(16)
            .max_connection_age(Duration::from_secs(300))
            .max_connection_age_grace(PROOF_TIMEOUT)
            .layer(MapRequestLayer::new(|request: http::Request<Body>| {
                request.map(checked_request_body)
            }))
            .layer(MapResponseLayer::new(Delivery::wrap))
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

struct ReadService {
    instance: Instance,
    producer: [u8; 16],
    reads: Arc<Semaphore>,
    admission: Option<Arc<StateAdmission>>,
}

#[tonic::async_trait]
impl reads_server::Reads for ReadService {
    type ReadStream = ReadFrames;
    type FetchBlobRangeStream = super::blob::BlobFrames;
    type DatabaseBlobAvailabilityStream = super::availability::Frames;

    async fn get_capabilities(
        &self,
        _: Request<CapabilityRequest>,
    ) -> Result<Response<Capabilities>, Status> {
        Ok(Response::new(Capabilities {
            revision: REVISION,
            producer: self.producer.to_vec(),
            fetch_blob_range: true,
            fetch_blob_range_hints: true,
            database_blob_availability: true,
        }))
    }

    async fn database_blob_availability(
        &self,
        request: Request<Streaming<DatabaseBlobAvailabilityInput>>,
    ) -> Result<Response<Self::DatabaseBlobAvailabilityStream>, Status> {
        let Ok(permit) = self.reads.clone().try_acquire_owned() else {
            // Use trailers, not an initial status that bypasses framing checks.
            let frames = futures_util::stream::iter([Err(Status::resource_exhausted(
                "read admission limit",
            ))]);
            return Ok(Response::new(Box::pin(frames)));
        };
        let Some(BlobWriter(Some(socket))) = request.extensions().get::<BlobWriter>() else {
            return Err(Status::unavailable("blob delivery deadline unavailable"));
        };
        let delivery = Delivery::new(socket.clone());
        let mut response = Response::new(super::availability::serve(
            self.instance.clone(),
            self.producer,
            InputLease::new(permit),
            request.into_inner(),
            delivery.clone(),
        ));
        response.extensions_mut().insert(delivery);
        Ok(response)
    }

    async fn fetch_blob_range(
        &self,
        request: Request<Streaming<FetchBlobRangeInput>>,
    ) -> Result<Response<Self::FetchBlobRangeStream>, Status> {
        let Ok(permit) = self.reads.clone().try_acquire_owned() else {
            // Use trailers, not an initial status that bypasses framing checks.
            let frames = futures_util::stream::iter([Err(Status::resource_exhausted(
                "read admission limit",
            ))]);
            return Ok(Response::new(Box::pin(frames)));
        };
        let Some(BlobWriter(Some(socket))) = request.extensions().get::<BlobWriter>() else {
            return Err(Status::unavailable("blob delivery deadline unavailable"));
        };
        let delivery = Delivery::new(socket.clone());
        let mut response = Response::new(super::blob::serve(
            self.instance.clone(),
            self.producer,
            InputLease::new(permit),
            request.into_inner(),
            delivery.clone(),
        ));
        response.extensions_mut().insert(delivery);
        Ok(response)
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
            let query = match query_lease.next_input(&mut input).await? {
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
            let signature = match proof_lease.next_input(&mut input).await? {
                Some(read_input::Frame::Signature(signature)) => signature,
                _ => Err(Status::invalid_argument("expected proof"))?,
            };
            let verified = plan.key.verify(&plan.transcript(&challenge), &signature).is_ok();
            proof_lease.check_deadline()?;
            if !verified {
                yield failure(ReadError::Denied)?;
                return;
            }
            if proof_lease.next_input(&mut input).await?.is_some() {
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
pub(super) struct InputLease {
    permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>,
    deadline: Instant,
    timer: JoinHandle<()>,
}

impl InputLease {
    pub(super) fn new(permit: OwnedSemaphorePermit) -> Self {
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

    pub(super) fn check_deadline(&self) -> Result<(), Status> {
        if Instant::now() >= self.deadline {
            return Err(proof_timed_out());
        }
        Ok(())
    }

    pub(super) async fn message<T>(&self, input: &mut Streaming<T>) -> Result<Option<T>, Status> {
        self.check_deadline()?;
        let message = timeout_at(self.deadline, input.message()).await;
        self.check_deadline()?;
        message.map_err(|_| proof_timed_out())?
    }

    async fn next_input(
        &self,
        input: &mut Streaming<ReadInput>,
    ) -> Result<Option<read_input::Frame>, Status> {
        self.message(input)
            .await?
            .map(|m| {
                m.frame
                    .ok_or_else(|| Status::invalid_argument("unknown input frame"))
            })
            .transpose()
    }

    pub(super) fn take(self) -> Result<OwnedSemaphorePermit, Status> {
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
