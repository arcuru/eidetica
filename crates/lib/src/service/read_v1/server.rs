use std::{
    io,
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
    Instance,
    auth::generate_challenge,
    service::server::BoundSocket,
    state::{ReadLimits, StateAdmission, StateError, StateOperation, StateReader},
};

use super::{ReadError, client::framing::CheckedBody, wire::*};

#[cfg(test)]
mod tests;

const PROOF_TIMEOUT: Duration = Duration::from_secs(3);
const WORK_TIMEOUT: Duration = Duration::from_secs(30);
const READ_ENTRIES: usize = 2048;
const READ_BYTES: usize = 32 * 1024 * 1024;
const READ_DISCOVERED: usize = 8192;
// Counts main and Settings edges, including across committed delegation hops.
const READ_EDGES: usize = 8192;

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

    /// Supply the engine's independent, nonblocking admission decision.
    /// State also checks it before each Data frame and successful completion.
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

struct ReadService {
    instance: Instance,
    producer: [u8; 16],
    reads: Arc<Semaphore>,
    admission: Option<Arc<StateAdmission>>,
}

#[tonic::async_trait]
impl reads_server::Reads for ReadService {
    type ReadStream = ReadFrames;

    async fn get_capabilities(
        &self,
        _: Request<CapabilityRequest>,
    ) -> Result<Response<Capabilities>, Status> {
        Ok(Response::new(Capabilities {
            revision: REVISION,
            producer: self.producer.to_vec(),
            chunk_bytes: CHUNK_BYTES as u32,
            object_bytes: OBJECT_BYTES as u32,
            state_v1: true,
        }))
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
            let mut body = std::pin::pin!(produce(&instance, admission.as_deref(), producer, plan));
            while let Some(item) = body.next().await {
                match item {
                    Ok(frame) => yield frame,
                    Err(error) => { yield failure(error)?; break; }
                }
            }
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
        ReadError::StoreNotFound => Outcome::StoreNotFound,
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
        crate::Error::State(StateError::StoreNotFound) => ReadError::StoreNotFound,
        crate::Error::State(StateError::UnsupportedProjection) => ReadError::Unsupported,
        crate::Error::State(StateError::Limit) => ReadError::Limit,
        err => {
            tracing::debug!(error = %err.module(), "v1 read engine failed");
            ReadError::Incomplete
        }
    }
}

fn produce<'a>(
    instance: &'a Instance,
    admission: Option<&'a StateAdmission>,
    producer: [u8; 16],
    plan: Plan,
) -> impl Stream<Item = Result<ReadFrame, ReadError>> + 'a {
    async_stream::try_stream! {
        // Native credential records cannot be reached through this endpoint.
        if &plan.database == instance.users_db_id() {
            Err(ReadError::Denied)?;
        }
        let limits = ReadLimits {
            max_tips: MAX_TIPS,
            max_entries: READ_ENTRIES,
            max_bytes: READ_BYTES,
            max_discovered: READ_DISCOVERED,
            max_edges: READ_EDGES,
            deadline: Instant::now() + WORK_TIMEOUT,
        };
        let reader = StateReader::from_proven_signer(instance, plan.key.clone(), &plan.identity)
            .with_admission(admission);
        let context = match &plan.operation {
            Operation::Capture => {
                let cut = reader.capture_bounded(&plan.database, limits).await.map_err(engine_error)?;
                let context = plan.wire_context(producer, cut.snapshot());
                yield frame(read_frame::Frame::Start(context.clone()));
                context
            }
            Operation::State { at, store } => {
                let projection = reader.read_doc_bounded(&plan.context(at), store, limits)
                    .await.map_err(engine_error)?;
                let body = encode_doc(&projection.value);
                drop(projection);
                check_deadline(limits.deadline)?;
                let body = body?;
                let context = plan.wire_context(producer, at);
                yield frame(read_frame::Frame::Start(context.clone()));
                // The independent admission policy can stop delivery after Start.
                let recheck = || {
                    if admission.is_some_and(|admit| !admit(&plan.database, StateOperation::ReadDoc { store })) {
                        return Err(ReadError::Refused);
                    }
                    check_deadline(limits.deadline)
                };
                for chunk in body.chunks(CHUNK_BYTES) {
                    recheck()?;
                    yield frame(read_frame::Frame::Data(chunk.to_vec()));
                }
                recheck()?;
                context
            }
        };
        check_deadline(limits.deadline)?;
        yield terminal(Outcome::Complete, Some(context));
    }
}

fn check_deadline(deadline: Instant) -> Result<(), ReadError> {
    if Instant::now() >= deadline {
        return Err(ReadError::Limit);
    }
    Ok(())
}

fn encode_doc(doc: &crate::crdt::Doc) -> Result<Vec<u8>, ReadError> {
    // Bound encoded output independently of the engine's input budget.
    #[derive(Default)]
    struct Output {
        bytes: Vec<u8>,
        overflow: bool,
    }
    impl io::Write for Output {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if buf.len() > OBJECT_BYTES - self.bytes.len() {
                self.overflow = true;
                return Err(io::Error::other("projection too large"));
            }
            self.bytes.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut writer = Output::default();
    serde_json::to_writer(&mut writer, doc).map_err(|_| {
        if writer.overflow {
            ReadError::Limit
        } else {
            ReadError::Incomplete
        }
    })?;
    Ok(writer.bytes)
}
