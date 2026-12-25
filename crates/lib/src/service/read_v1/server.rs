use std::{
    future::Future,
    io::{self, IoSlice},
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context as TaskContext, Poll},
    time::Duration,
};

use futures_util::Stream;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::UnixStream,
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    task::JoinHandle,
    time::{Instant, Sleep, sleep, sleep_until, timeout_at},
};
use tonic::{
    Request, Response, Status, Streaming,
    body::Body,
    codegen::http,
    transport::{Server, server::Connected},
};
use tower::util::MapRequestLayer;

use crate::{
    Instance,
    auth::generate_challenge,
    service::server::BoundSocket,
    state::{StateAdmission, StateError, StateReader, bounded::CaptureLimits},
};

use super::{
    CALL_SLACK, PROOF_TIMEOUT, ReadError,
    client::framing::CheckedBody,
    submit::{self, SubmitService},
    wire::*,
};

#[cfg(any(test, feature = "testing"))]
pub(crate) mod submit_fault;
#[cfg(test)]
mod tests;

const WORK_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECTION_LIFETIME: Duration = Duration::from_secs(303);
// Query, signature and half-close each have their own input wait.
pub(super) const READ_CALL_TIMEOUT: Duration = Duration::from_secs(
    3 * PROOF_TIMEOUT.as_secs() + WORK_TIMEOUT.as_secs() + CALL_SLACK.as_secs(),
);
const CAPTURE_ENTRIES: usize = 2048;
const CAPTURE_BYTES: usize = 32 * 1024 * 1024;
const CAPTURE_DISCOVERED: usize = 8192;
// Counts main and Settings edges, including across committed delegation hops.
const CAPTURE_EDGES: usize = 8192;

/// Owner of a distinct Unix socket, read-only by default. Uses the same path, locking and
/// permission rules as the existing local service; does not open another backend.
pub struct ReadServer {
    socket: BoundSocket,
    service: ReadService,
    pub(super) submissions: Option<SubmitService>,
}

impl ReadServer {
    /// Bind the protected Unix socket on a locally owned engine.
    pub async fn bind(instance: Instance, path: impl Into<PathBuf>) -> crate::Result<Self> {
        instance.require_local_engine()?;
        Ok(Self {
            socket: BoundSocket::bind(path.into()).await?,
            service: ReadService::new(instance, *uuid::Uuid::new_v4().as_bytes(), false),
            submissions: None,
        })
    }

    /// Supply the engine's independent, nonblocking Capture admission decision.
    pub fn with_state_admission(mut self, admission: Arc<StateAdmission>) -> Self {
        self.service.admission = Some(admission);
        self
    }

    /// Enable transport of signed Entries. The daemon verifies the Entry's
    /// own authority independently of the transport signer and Capture policy.
    pub fn with_signed_submission(mut self) -> Self {
        self.submissions = Some(SubmitService::new(
            self.service.instance.clone(),
            self.service.producer,
        ));
        self
    }

    /// Serve until the shutdown watch changes or is dropped. After a graceful
    /// transport shutdown, wait for any started Submit admissions and their hooks.
    pub async fn run(
        mut self,
        shutdown: watch::Receiver<()>,
    ) -> Result<(), tonic::transport::Error> {
        let slots = self.submissions.as_ref().map(SubmitService::slots);
        let writes = self.submissions.take().map(SubmitService::rpc);
        Self::serve(&self.socket, self.service, writes, shutdown).await?;
        if let Some(slots) = slots {
            SubmitService::drain(slots).await;
        }
        Ok(())
    }

    async fn serve<W: writes_server::Writes>(
        socket: &BoundSocket,
        mut service: ReadService,
        writes: Option<writes_server::WritesServer<W>>,
        mut shutdown: watch::Receiver<()>,
    ) -> Result<(), tonic::transport::Error> {
        service.submissions = writes.is_some();
        let drain = if service.submissions {
            submit::CALL_TIMEOUT
        } else {
            READ_CALL_TIMEOUT
        };
        let incoming = async_stream::stream! {
            loop {
                yield socket.listener.accept().await.map(|(socket, _)| Connection {
                    socket,
                    hard_stop: Box::pin(sleep(CONNECTION_LIFETIME)),
                });
            }
        };
        Server::builder()
            .max_concurrent_streams(16)
            // Tonic 0.14.9 skips GOAWAY if max_connection_age_grace is set.
            // Start draining one call budget before the independent socket cap.
            .max_connection_age(CONNECTION_LIFETIME - drain)
            .layer(MapRequestLayer::new(|request: http::Request<Body>| {
                request.map(checked_request_body)
            }))
            .add_optional_service(writes)
            .add_service(service.rpc())
            .serve_with_incoming_shutdown(incoming, async move {
                let _ = shutdown.changed().await;
            })
            .await
    }
}

fn checked_request_body(body: Body) -> Body {
    Body::new(CheckedBody::request(body))
}

struct Connection {
    socket: UnixStream,
    hard_stop: Pin<Box<Sleep>>,
}

impl Connection {
    fn check_deadline(&mut self, cx: &mut TaskContext<'_>) -> io::Result<()> {
        if self.hard_stop.as_mut().poll(cx).is_ready() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "v1 connection drain expired",
            ));
        }
        Ok(())
    }
}

impl Connected for Connection {
    type ConnectInfo = <UnixStream as Connected>::ConnectInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.socket.connect_info()
    }
}

impl AsyncRead for Connection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.check_deadline(cx)?;
        Pin::new(&mut self.socket).poll_read(cx, buf)
    }
}

impl AsyncWrite for Connection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.check_deadline(cx)?;
        Pin::new(&mut self.socket).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.check_deadline(cx)?;
        Pin::new(&mut self.socket).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.socket.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.check_deadline(cx)?;
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[tokio::test(start_paused = true)]
async fn v1_connection_hard_stop_interrupts_pending_io() {
    use tokio::io::AsyncReadExt;

    let (socket, _open_peer) = UnixStream::pair().unwrap();
    let lifetime = Duration::from_secs(1);
    let mut connection = Connection {
        socket,
        hard_stop: Box::pin(sleep(lifetime)),
    };
    let error = tokio::time::timeout(lifetime * 2, connection.read_u8())
        .await
        .expect("connection must wake pending IO at the hard stop")
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

type ReadFrames = Pin<Box<dyn Stream<Item = Result<ReadFrame, Status>> + Send>>;

pub(super) struct ReadService {
    instance: Instance,
    producer: [u8; 16],
    reads: Arc<Semaphore>,
    admission: Option<Arc<StateAdmission>>,
    submissions: bool,
}

impl ReadService {
    pub(super) fn new(instance: Instance, producer: [u8; 16], submissions: bool) -> Self {
        Self {
            instance,
            producer,
            reads: Arc::new(Semaphore::new(ACTIVE_READS)),
            admission: None,
            submissions,
        }
    }

    pub(super) fn rpc(self) -> reads_server::ReadsServer<Self> {
        reads_server::ReadsServer::new(self)
            .max_decoding_message_size(MESSAGE_BYTES)
            .max_encoding_message_size(MESSAGE_BYTES)
    }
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
            submit_entry_bytes: if self.submissions {
                SUBMIT_ENTRY_BYTES as u32
            } else {
                0
            },
            submit_chunk_bytes: if self.submissions {
                SUBMIT_CHUNK_BYTES as u32
            } else {
                0
            },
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
            let query = match next_read_input(&query_lease, &mut input).await? {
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
            let signature = match next_read_input(&proof_lease, &mut input).await? {
                Some(read_input::Frame::Signature(signature)) => signature,
                _ => Err(Status::invalid_argument("expected proof"))?,
            };
            let verified = plan.key.verify(&plan.transcript(&challenge), &signature).is_ok();
            proof_lease.check_deadline()?;
            if !verified {
                yield failure(ReadError::Denied)?;
                return;
            }
            if next_read_input(&proof_lease, &mut input).await?.is_some() {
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

    fn check_deadline(&self) -> Result<(), Status> {
        if Instant::now() >= self.deadline {
            return Err(proof_timed_out());
        }
        Ok(())
    }

    pub(super) async fn next_message<M>(
        &self,
        input: &mut Streaming<M>,
    ) -> Result<Option<M>, Status> {
        self.check_deadline()?;
        let message = timeout_at(self.deadline, input.message()).await;
        self.check_deadline()?;
        message.map_err(|_| proof_timed_out())?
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
    Status::deadline_exceeded("request proof timed out")
}

async fn next_read_input(
    lease: &InputLease,
    input: &mut Streaming<ReadInput>,
) -> Result<Option<read_input::Frame>, Status> {
    lease
        .next_message(input)
        .await?
        .map(|m| {
            m.frame
                .ok_or_else(|| Status::invalid_argument("unknown input frame"))
        })
        .transpose()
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
