use std::{
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use futures_util::{Stream, StreamExt};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    task::JoinHandle,
    time::{Instant, sleep_until, timeout_at},
};
use tonic::{Request, Response, Status, Streaming, body::Body, codegen::http, transport::Server};
use tower::util::MapRequestLayer;

use crate::{
    Database, Instance, Snapshot,
    auth::generate_challenge,
    service::server::BoundSocket,
    state::{
        ReadScope, StateAdmission, StateError, StateReader,
        bounded::{CaptureLimits, backend_failure},
    },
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
    instance: Instance,
    admission: Option<Arc<StateAdmission>>,
    #[cfg(test)]
    capture_gate: Option<CaptureGate>,
}

impl ReadServer {
    /// Bind the protected Unix socket on a locally owned engine.
    pub async fn bind(instance: Instance, path: impl Into<PathBuf>) -> crate::Result<Self> {
        instance.require_local_engine()?;
        Ok(Self {
            socket: BoundSocket::bind(path.into()).await?,
            instance,
            admission: None,
            #[cfg(test)]
            capture_gate: None,
        })
    }

    /// Supply the engine's independent, nonblocking Capture admission decision.
    pub fn with_state_admission(mut self, admission: Arc<StateAdmission>) -> Self {
        self.admission = Some(admission);
        self
    }

    #[cfg(test)]
    pub(super) fn with_capture_gate(mut self, gate: CaptureGate) -> Self {
        self.capture_gate = Some(gate);
        self
    }

    /// Serve until the shutdown watch changes or is dropped.
    pub async fn run(
        self,
        mut shutdown: watch::Receiver<()>,
    ) -> Result<(), tonic::transport::Error> {
        let service = ReadService {
            instance: self.instance,
            producer: *uuid::Uuid::new_v4().as_bytes(),
            reads: Arc::new(Semaphore::new(ACTIVE_READS)),
            watches: Arc::new(Semaphore::new(ACTIVE_WATCHES)),
            shutdown: shutdown.clone(),
            admission: self.admission,
            #[cfg(test)]
            capture_gate: self.capture_gate,
        };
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
                reads_server::ReadsServer::new(service)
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

#[cfg(test)]
pub(super) type CaptureGate =
    Arc<dyn Fn(&crate::ID) -> futures_util::future::BoxFuture<'static, ()> + Send + Sync>;

struct ReadService {
    instance: Instance,
    producer: [u8; 16],
    reads: Arc<Semaphore>,
    watches: Arc<Semaphore>,
    shutdown: watch::Receiver<()>,
    admission: Option<Arc<StateAdmission>>,
    #[cfg(test)]
    capture_gate: Option<CaptureGate>,
}

#[tonic::async_trait]
impl reads_server::Reads for ReadService {
    type ReadStream = ReadFrames;
    type WatchSnapshotStream = ReadFrames;

    async fn get_capabilities(
        &self,
        _: Request<CapabilityRequest>,
    ) -> Result<Response<Capabilities>, Status> {
        Ok(Response::new(Capabilities {
            revision: REVISION,
            producer: self.producer.to_vec(),
            snapshot_watches: true,
        }))
    }

    async fn read(
        &self,
        request: Request<Streaming<ReadInput>>,
    ) -> Result<Response<ReadFrames>, Status> {
        Ok(self.open(request, false))
    }

    async fn watch_snapshot(
        &self,
        request: Request<Streaming<ReadInput>>,
    ) -> Result<Response<ReadFrames>, Status> {
        Ok(self.open(request, true))
    }
}

impl ReadService {
    fn open(&self, request: Request<Streaming<ReadInput>>, watch: bool) -> Response<ReadFrames> {
        // Reserve before waiting on untrusted input, without letting quiet
        // watches occupy slots for finite reads (or vice versa).
        let slots = if watch { &self.watches } else { &self.reads };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            // Domain outcomes require an End frame and OK trailers, even
            // when admission fails before we read or authenticate the query.
            let frames = futures_util::stream::iter([Ok(terminal(Outcome::Limit, None))]);
            return Response::new(Box::pin(frames));
        };
        let mut input = request.into_inner();
        let instance = self.instance.clone();
        let admission = self.admission.clone();
        let producer = self.producer;
        let query_lease = InputLease::new(permit);
        #[cfg(test)]
        let capture_gate = self.capture_gate.clone();
        let response = async_stream::try_stream! {
            let query = match query_lease.next_input(&mut input).await? {
                Some(read_input::Frame::Query(q)) => q,
                _ => Err(Status::invalid_argument("expected read query"))?,
            };
            let plan = match Plan::parse(query) {
                Ok(plan) => plan,
                Err(error) => { yield failure(error)?; return; }
            };
            if watch != plan.watch.is_some() {
                yield failure(ReadError::Unsupported)?;
                return;
            }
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
            let verified = match capture(&instance, admission.as_deref(), &plan, deadline).await {
                Ok(cut) => cut,
                Err(error) => { yield failure(error)?; return; }
            };
            if let Some(scope) = plan.watch {
                let (registration, mut snapshots) = match register(&instance, &plan, scope, verified, deadline).await {
                    Ok(watch) => watch,
                    Err(error) => { yield failure(error)?; return; }
                };
                let initial = snapshots.next().await.ok_or(Status::internal("missing initial Snapshot"))?;
                yield frame(read_frame::Frame::Start(plan.wire_context(producer, &initial)));
                while let Some(latest) = snapshots.next().await {
                    if let Err(error) = check_watch_cut(&latest) {
                        drop(registration);
                        yield failure(error)?;
                        return;
                    }
                    yield frame(read_frame::Frame::Update(plan.wire_context(producer, &latest)));
                }
                return;
            }
            #[cfg(test)]
            if let Some(gate) = capture_gate {
                gate(&plan.database).await;
            }
            let context = plan.wire_context(producer, &verified);
            yield frame(read_frame::Frame::Start(context.clone()));
            if Instant::now() >= deadline {
                yield failure(ReadError::Limit)?;
                return;
            }
            yield terminal(Outcome::Complete, Some(context));
        };
        let response = Box::pin(response);
        if watch {
            let mut shutdown = self.shutdown.clone();
            return Response::new(Box::pin(async_stream::stream! {
                let mut response = response;
                loop {
                    tokio::select! {
                        biased;
                        // A signal or sender drop cancels proof, registration,
                        // and delivery, including a mailbox with no updates.
                        _ = shutdown.changed() => break,
                        next = response.next() => match next {
                            Some(frame) => yield frame,
                            None => return,
                        },
                    }
                }
                // Release the permit and any registration before reporting loss.
                drop(response);
                yield Err(Status::unavailable("read server shutting down"));
            }));
        }
        Response::new(response)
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

    async fn next_input(
        &self,
        input: &mut Streaming<ReadInput>,
    ) -> Result<Option<read_input::Frame>, Status> {
        self.check_deadline()?;
        let message = timeout_at(self.deadline, input.message()).await;
        self.check_deadline()?;
        message
            .map_err(|_| proof_timed_out())??
            .map(|m| {
                m.frame
                    .ok_or_else(|| Status::invalid_argument("unknown input frame"))
            })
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
    plan: &Plan,
    deadline: Instant,
) -> Result<Snapshot, ReadError> {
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
    Ok(cut.snapshot().clone())
}

async fn register(
    instance: &Instance,
    plan: &Plan,
    scope: ReadScope,
    verified: Snapshot,
    deadline: Instant,
) -> Result<
    (
        crate::instance::WriteCallback,
        crate::instance::SnapshotReceiver,
    ),
    ReadError,
> {
    timeout_at(deadline, async {
        let backend = instance.require_local_engine().map_err(engine_error)?;
        let lock = instance.tree_lock(&plan.database);
        let _guard = lock.lock().await;
        // Authorize outside the lock; never install against a different cut
        // or replenish the work budget by repeating authorization.
        let current = backend
            .verified_snapshot_bounded(&plan.database, MAX_TIPS)
            .await
            .map_err(|error| engine_error(backend_failure(error).into()))?;
        if current != verified {
            return Err(ReadError::Limit);
        }
        let db = Database::from_parts(
            plan.database.clone(),
            instance.downgrade(),
            instance.backend().clone(),
        );
        let (db, initial) = match scope {
            ReadScope::Verified => (db, verified),
            ReadScope::AllowUnverified => {
                let db = db.allow_unverified();
                let initial = backend
                    .non_failed_snapshot_bounded(&plan.database, MAX_TIPS)
                    .await
                    .map_err(|error| engine_error(backend_failure(error).into()))?;
                (db, initial)
            }
        };
        check_watch_cut(&initial)?;
        if Instant::now() >= deadline {
            return Err(ReadError::Limit);
        }
        Ok(instance.register_snapshot_watch(db, initial))
    })
    .await
    .map_err(|_| ReadError::Limit)?
}

fn check_watch_cut(snapshot: &Snapshot) -> Result<(), ReadError> {
    if snapshot.is_empty() {
        return Err(ReadError::UnavailableHistory);
    }
    if snapshot.len() > MAX_TIPS {
        return Err(ReadError::Limit);
    }
    Ok(())
}
