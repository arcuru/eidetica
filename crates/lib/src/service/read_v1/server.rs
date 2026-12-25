use std::{
    io,
    path::PathBuf,
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
    time::Duration,
};

use futures_util::{Stream, StreamExt, task::AtomicWaker};
use prost::Message;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::UnixStream,
    sync::{Mutex, Semaphore, watch},
    time::{Instant, timeout_at},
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
    state::{ReadLimits, StateAdmission, StateError, StateOperation, StateReader},
};

use super::{ReadError, client::framing::CheckedBody, table_body::Disposition, wire::*};

mod table;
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadMode {
    CaptureOnly,
    CaptureAndState,
}

impl ReadServer {
    /// Bind the protected Unix socket for both Capture and State on a local engine.
    pub async fn bind(instance: Instance, path: impl Into<PathBuf>) -> crate::Result<Self> {
        Self::bind_mode(instance, path.into(), ReadMode::CaptureAndState).await
    }

    /// Bind a Capture-only socket that drains admitted RPCs on shutdown.
    pub async fn bind_capture_only(
        instance: Instance,
        path: impl Into<PathBuf>,
    ) -> crate::Result<Self> {
        Self::bind_mode(instance, path.into(), ReadMode::CaptureOnly).await
    }

    async fn bind_mode(instance: Instance, path: PathBuf, mode: ReadMode) -> crate::Result<Self> {
        instance.require_local_engine()?;
        Ok(Self {
            socket: BoundSocket::bind(path).await?,
            service: ReadService {
                instance,
                mode,
                producer: *uuid::Uuid::new_v4().as_bytes(),
                reads: Arc::new(Semaphore::new(ACTIVE_READS)),
                admission: None,
                work_timeout: WORK_TIMEOUT,
                delivery: Delivery::default(),
            },
        })
    }

    /// Supply the engine's independent, nonblocking admission decision.
    /// Store reads also check it before each Data frame and successful completion.
    pub fn with_state_admission(mut self, admission: Arc<StateAdmission>) -> Self {
        self.service.admission = Some(admission);
        self
    }

    #[cfg(test)]
    pub(super) fn test_read_budget(&mut self, work: Duration) -> Arc<Semaphore> {
        self.service.work_timeout = work;
        self.service.reads.clone()
    }

    /// Advertise and serve bounded Table pages and deltas on a Capture-and-State socket.
    ///
    /// Disabled by default and has no effect on a Capture-only socket. Enabling
    /// Table delivery does not change the signer or admission checks for reads.
    pub fn with_table_delivery(mut self) -> Self {
        self.service.delivery.table = self.service.mode == ReadMode::CaptureAndState;
        self
    }

    /// Advertise and serve exact-cut Store parent IDs on a Capture-and-State socket.
    /// Disabled by default and has no effect on a Capture-only socket.
    pub fn with_store_parents_delivery(mut self) -> Self {
        self.service.delivery.store_parents = self.service.mode == ReadMode::CaptureAndState;
        self
    }

    /// Advertise and serve exact-cut ordinary Store Docs on a Capture-and-State socket.
    /// Disabled by default and has no effect on a Capture-only socket.
    pub fn with_store_doc_delivery(mut self) -> Self {
        self.service.delivery.store_doc = self.service.mode == ReadMode::CaptureAndState;
        self
    }

    /// Serve until the shutdown watch changes or is dropped.
    pub async fn run(
        self,
        mut shutdown: watch::Receiver<()>,
    ) -> Result<(), tonic::transport::Error> {
        let mode = self.service.mode;
        let incoming = async_stream::stream! {
            loop {
                yield self.socket.listener.accept().await.map(|(socket, _)| socket);
            }
        };
        let connections = shutdown.clone();
        let stop = async move {
            let _ = shutdown.changed().await;
        };
        let server = Server::builder()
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
            );
        match mode {
            ReadMode::CaptureOnly => server.serve_with_incoming_shutdown(incoming, stop).await,
            ReadMode::CaptureAndState => {
                // A State stream can be backpressured beyond the work deadline.
                let incoming = incoming.map(|socket| {
                    socket.map(|socket| {
                        let mut stop = connections.clone();
                        Connection {
                            socket,
                            stop: Some(Box::pin(async move {
                                let _ = stop.changed().await;
                            })),
                        }
                    })
                });
                server.serve_with_incoming_shutdown(incoming, stop).await
            }
        }
    }
}

fn checked_request_body(body: Body) -> Body {
    Body::new(CheckedBody::request(body))
}

// Tonic's graceful shutdown waits for all streams, even if the peer has
// stopped granting HTTP/2 credit. Interrupt the underlying connection too.
struct Connection {
    socket: UnixStream,
    stop: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
}

impl Connection {
    fn check_shutdown(&mut self, cx: &mut TaskContext<'_>) -> io::Result<()> {
        if let Some(stop) = &mut self.stop
            && stop.as_mut().poll(cx).is_pending()
        {
            return Ok(());
        }
        self.stop = None;
        Err(io::ErrorKind::ConnectionAborted.into())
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
        self.check_shutdown(cx)?;
        Pin::new(&mut self.socket).poll_read(cx, buf)
    }
}

impl AsyncWrite for Connection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.check_shutdown(cx)?;
        Pin::new(&mut self.socket).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.check_shutdown(cx)?;
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

type ReadFrames = Pin<Box<dyn Stream<Item = Result<ReadFrame, Status>> + Send>>;

struct ReadService {
    instance: Instance,
    mode: ReadMode,
    producer: [u8; 16],
    reads: Arc<Semaphore>,
    admission: Option<Arc<StateAdmission>>,
    work_timeout: Duration,
    delivery: Delivery,
}

#[derive(Clone, Copy, Default)]
struct Delivery {
    table: bool,
    store_parents: bool,
    store_doc: bool,
}

#[tonic::async_trait]
impl reads_server::Reads for ReadService {
    type ReadStream = ReadFrames;

    async fn get_capabilities(
        &self,
        _: Request<CapabilityRequest>,
    ) -> Result<Response<Capabilities>, Status> {
        let state_v1 = self.mode == ReadMode::CaptureAndState;
        Ok(Response::new(Capabilities {
            revision: REVISION,
            producer: self.producer.to_vec(),
            chunk_bytes: if state_v1 { CHUNK_BYTES as u32 } else { 0 },
            object_bytes: if state_v1 { OBJECT_BYTES as u32 } else { 0 },
            state_v1,
            table_v1: self.delivery.table,
            store_parents_v1: self.delivery.store_parents,
            store_doc_v1: self.delivery.store_doc,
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
            let frames = futures_util::stream::iter([Ok(failure_frame(Outcome::Limit))]);
            return Ok(Response::new(Box::pin(frames)));
        };
        let mut input = request.into_inner();
        let instance = self.instance.clone();
        let admission = self.admission.clone();
        let producer = self.producer;
        let mode = self.mode;
        let work_timeout = self.work_timeout;
        let (budget, timer) = watch::channel(Budget::proof());
        let delivery = self.delivery;
        let response = async_stream::try_stream! {
            let _permit = permit;
            let query = match next_input(&mut input).await? {
                Some(read_input::Frame::Query(q)) => q,
                _ => Err(Status::invalid_argument("expected read query"))?,
            };
            let plan = match Plan::parse(query) {
                Ok(plan) => plan,
                Err(error) => { yield failure(error)?; return; }
            };
            if mode == ReadMode::CaptureOnly && !matches!(plan.operation, Operation::Capture) {
                yield failure(ReadError::Unsupported)?;
                return;
            }
            let challenge = Challenge { producer: producer.to_vec(), nonce: generate_challenge() };
            check_proof_deadline(&budget)?;
            budget.send_replace(Budget::proof());
            yield frame(read_frame::Frame::Challenge(challenge.clone()));
            let signature = match next_input(&mut input).await? {
                Some(read_input::Frame::Signature(signature)) => signature,
                _ => Err(Status::invalid_argument("expected proof"))?,
            };
            let verified = plan.key.verify(&plan.transcript(&challenge), &signature).is_ok();
            check_proof_deadline(&budget)?;
            if !verified {
                yield failure(ReadError::Denied)?;
                return;
            }
            // Signature and request EOF share the challenge deadline.
            if next_input(&mut input).await?.is_some() {
                Err(Status::invalid_argument("request must end after proof"))?;
            }
            check_proof_deadline(&budget)?;
            drop(input);
            let deadline = Instant::now() + work_timeout;
            budget.send_replace(Budget { deadline, phase: Phase::Work });
            let mut body = std::pin::pin!(produce(&instance, admission.as_deref(), producer, plan, &budget, delivery));
            while let Some(item) = body.next().await {
                match item {
                    Ok(frame) => yield frame,
                    Err(error) => { yield failure(error)?; break; }
                }
            }
        };
        Ok(Response::new(guard_delivery(Box::pin(response), timer)))
    }
}

#[derive(Clone, Copy)]
struct Budget {
    deadline: Instant,
    phase: Phase,
}

#[derive(Clone, Copy)]
enum Phase {
    Proof,
    Work,
    MaskedCut,
}

impl Budget {
    fn proof() -> Self {
        Self {
            deadline: Instant::now() + PROOF_TIMEOUT,
            phase: Phase::Proof,
        }
    }

    fn expired(self) -> Result<ReadFrame, Status> {
        match self.phase {
            Phase::Proof => Err(Status::deadline_exceeded("read proof timed out")),
            Phase::Work => failure(ReadError::Limit),
            Phase::MaskedCut => failure(ReadError::Denied),
        }
    }
}

// Keep production demand-driven: no queued Data or Complete can outlive an
// admission check. Hyper may stop polling entirely, so an independent timer
// can take and drop the generator (including permit, backend future and Doc).
// Only the response owns it strongly: reset cancels even an unpolled proof.
fn guard_delivery(body: ReadFrames, mut timer: watch::Receiver<Budget>) -> ReadFrames {
    let shared = Arc::new((Mutex::new(Some(body)), AtomicWaker::new()));
    let weak = Arc::downgrade(&shared);
    let current = timer.clone();
    tokio::spawn(async move {
        loop {
            let deadline = timer.borrow_and_update().deadline;
            match timeout_at(deadline, timer.changed()).await {
                Ok(Ok(())) => continue,
                Ok(Err(_)) => return,
                Err(_) => {}
            }
            let Some(shared) = weak.upgrade() else { return };
            // Wait asynchronously for an in-flight poll, which may also
            // advance the deadline from proof to work.
            let mut slot = shared.0.lock().await;
            let expired = Instant::now() >= timer.borrow().deadline;
            if expired {
                slot.take();
            }
            drop(slot);
            // Even a stale timer may have prevented a concurrent try_lock.
            shared.1.wake();
            if expired {
                return;
            }
        }
    });
    let mut done = false;
    Box::pin(futures_util::stream::poll_fn(move |cx| {
        if done {
            return Poll::Ready(None);
        }
        shared.1.register(cx.waker());
        let Ok(mut slot) = shared.0.try_lock() else {
            return Poll::Pending;
        };
        let budget = *current.borrow();
        let result = match slot.as_mut() {
            Some(body) if Instant::now() < budget.deadline => {
                let polled = body.as_mut().poll_next(cx);
                // A synchronous step can cross the deadline or change the mask.
                let latest = *current.borrow();
                if Instant::now() >= latest.deadline {
                    Poll::Ready(Some(latest.expired()))
                } else {
                    polled
                }
            }
            _ => Poll::Ready(Some(budget.expired())),
        };
        // Do not leave a terminal generator suspended at its final yield,
        // or emit a second End if trailers are backpressured.
        if matches!(
            &result,
            Poll::Ready(
                None | Some(Err(_))
                    | Some(Ok(ReadFrame {
                        frame: Some(read_frame::Frame::End(_))
                    }))
            )
        ) {
            done = true;
            slot.take();
        }
        result
    }))
}

fn check_proof_deadline(budget: &watch::Sender<Budget>) -> Result<(), Status> {
    if Instant::now() >= budget.borrow().deadline {
        return Err(Status::deadline_exceeded("read proof timed out"));
    }
    Ok(())
}

async fn next_input(input: &mut Streaming<ReadInput>) -> Result<Option<read_input::Frame>, Status> {
    input
        .message()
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

fn failure_frame(outcome: Outcome) -> ReadFrame {
    frame(read_frame::Frame::End(End {
        outcome: outcome.into(),
        context: None,
        table: None,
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
    Ok(failure_frame(outcome))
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

// Created only after the request's signer proof and half-close. Unbound
// operation adapters must not be selected by the RPC until their inputs are
// covered by that same proof.
struct ReadExecution<'a> {
    plan: &'a Plan,
    reader: StateReader<'a>,
    admission: Option<&'a StateAdmission>,
    limits: ReadLimits,
    watchdog: Option<&'a watch::Sender<Budget>>,
}

impl<'a> ReadExecution<'a> {
    fn new(
        instance: &'a Instance,
        admission: Option<&'a StateAdmission>,
        plan: &'a Plan,
        deadline: Instant,
        watchdog: Option<&'a watch::Sender<Budget>>,
    ) -> Result<Self, ReadError> {
        // Native credential records cannot be reached through this endpoint.
        if &plan.database == instance.users_db_id() {
            return Err(ReadError::Denied);
        }
        let reader = StateReader::from_proven_signer(instance, plan.key.clone(), &plan.identity)
            .with_admission(admission);
        let limits = ReadLimits {
            max_tips: MAX_TIPS,
            max_entries: READ_ENTRIES,
            max_bytes: READ_BYTES,
            max_discovered: READ_DISCOVERED,
            max_edges: READ_EDGES,
            deadline,
        };
        Ok(Self {
            plan,
            reader,
            admission,
            limits,
            watchdog,
        })
    }

    fn set_cut_mask(&self, hide: bool) {
        // Retain the last phase even if the watchdog drops the engine future.
        if let Some(watchdog) = self.watchdog {
            watchdog.send_modify(|budget| {
                budget.phase = if hide { Phase::MaskedCut } else { Phase::Work };
            });
        }
    }

    fn recheck_store(&self, store: &str) -> Result<(), ReadError> {
        if self
            .admission
            .is_some_and(|admit| !admit(&self.plan.database, StateOperation::ReadDoc { store }))
        {
            return Err(ReadError::Refused);
        }
        check_deadline(self.limits.deadline)
    }
}

fn produce<'a>(
    instance: &'a Instance,
    admission: Option<&'a StateAdmission>,
    producer: [u8; 16],
    plan: Plan,
    budget: &'a watch::Sender<Budget>,
    delivery: Delivery,
) -> impl Stream<Item = Result<ReadFrame, ReadError>> + 'a {
    async_stream::try_stream! {
        let deadline = budget.borrow().deadline;
        let execution = ReadExecution::new(instance, admission, &plan, deadline, Some(budget))?;
        let limits = execution.limits;
        let (context, body, store, table) = match &plan.operation {
            Operation::Capture => {
                let cut = execution.reader.capture_bounded(&plan.database, limits).await.map_err(engine_error)?;
                let context = plan.wire_context(producer, cut.snapshot());
                (context, Vec::new(), None, None)
            }
            Operation::State { at, store } => {
                let projection = execution.reader.read_doc_bounded_with_cut_mask(&plan.context(at), store, limits, |hide| {
                    execution.set_cut_mask(hide);
                })
                    .await.map_err(engine_error)?;
                let body = encode_json(&projection.value);
                drop(projection);
                check_deadline(limits.deadline)?;
                let context = plan.wire_context(producer, at);
                (context, body?, Some(store.as_str()), None)
            }
            Operation::Table(table) if delivery.table => {
                let TableCut { store, target, base } = &table.selection;
                let position = table.after.as_deref();
                let output = if let Some(base) = base {
                    execution.table_delta(base, target, store, table.budget, position).await?
                } else {
                    execution.table_page(target, store, table.budget, position).await?
                };
                let disposition = match output.completion.disposition {
                    Disposition::Exhausted => table_completion::Disposition::Exhausted(true),
                    Disposition::More(key) => table_completion::Disposition::More(key),
                };
                let completion = TableCompletion {
                    row_count: output.completion.rows as u32,
                    body_bytes: output.completion.bytes as u32,
                    disposition: Some(disposition),
                };
                let context = plan.wire_context(producer, target);
                (context, output.body, Some(store.as_str()), Some(completion))
            }
            Operation::Store { kind, at, store } => {
                let cut = plan.context(at);
                let body = match kind {
                    StoreKind::Parents if delivery.store_parents => {
                        let parents = execution.reader.read_store_parents_bounded(&cut, store, limits)
                            .await.map_err(engine_error)?;
                        encode_json(&snapshot(&parents).tips)?
                    }
                    StoreKind::Doc if delivery.store_doc => {
                        let doc = execution.reader.read_store_doc_bounded(&cut, store, limits)
                            .await.map_err(engine_error)?;
                        encode_json(&doc.value)?
                    }
                    _ => Err(ReadError::Unsupported)?,
                };
                (plan.wire_context(producer, at), body, Some(store.as_str()), None)
            }
            Operation::Table(_) => Err(ReadError::Unsupported)?,
        };
        let checked_store_frames = matches!(&plan.operation, Operation::Table(_) | Operation::Store { .. });
        let start = frame(read_frame::Frame::Start(context.clone()));
        let end = frame(read_frame::Frame::End(End {
            outcome: Outcome::Complete.into(),
            context: Some(context),
            table,
        }));
        if checked_store_frames {
            // Check the real echoed controls, including the completion key,
            // before sending any provisional output.
            check_message(&start)?;
            check_message(&end)?;
            execution.recheck_store(store.expect("operation has a Store"))?;
        }
        yield start;
        if let Some(store) = store {
            for chunk in body.chunks(CHUNK_BYTES) {
                let data = frame(read_frame::Frame::Data(chunk.to_vec()));
                if checked_store_frames {
                    check_message(&data)?;
                }
                execution.recheck_store(store)?;
                yield data;
            }
            execution.recheck_store(store)?;
        }
        check_deadline(limits.deadline)?;
        yield end;
    }
}

fn check_message(frame: &ReadFrame) -> Result<(), ReadError> {
    if frame.encoded_len() > MESSAGE_BYTES {
        return Err(ReadError::Limit);
    }
    Ok(())
}

fn check_deadline(deadline: Instant) -> Result<(), ReadError> {
    if Instant::now() >= deadline {
        return Err(ReadError::Limit);
    }
    Ok(())
}

fn encode_json(value: &impl serde::Serialize) -> Result<Vec<u8>, ReadError> {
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
    serde_json::to_writer(&mut writer, value).map_err(|_| {
        if writer.overflow {
            ReadError::Limit
        } else {
            ReadError::Incomplete
        }
    })?;
    Ok(writer.bytes)
}
