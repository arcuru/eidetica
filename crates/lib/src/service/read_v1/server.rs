use std::{
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context as TaskContext, Poll},
    time::Duration,
};

use futures_util::{
    Stream,
    future::{BoxFuture, Either},
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, watch},
    task::JoinHandle,
    time::{Instant, sleep_until, timeout_at},
};
use tonic::{Request, Response, Status, Streaming, body::Body, codegen::http, transport::Server};
use tower::{Service, layer::layer_fn};

use crate::{
    Instance,
    auth::generate_challenge,
    service::server::BoundSocket,
    state::{StateAdmission, StateError, StateReader, bounded::CaptureLimits},
};

use super::{
    ReadError,
    access_requests::{AccessRequests, INPUT_BYTES, OUTPUT_BYTES},
    client::framing::CheckedBody,
    local_admin::{LocalAdmin, REQUEST_BYTES, RESULT_BYTES},
    wire::*,
};

#[cfg(test)]
mod tests;

pub(super) const PROOF_TIMEOUT: Duration = Duration::from_secs(3);
const WORK_TIMEOUT: Duration = Duration::from_secs(30);
const ACTIVE_METADATA_CALLS: usize = 4;
const METADATA_PATH: &str = "/eidetica.service.v1.Reads/GetInstanceMetadata";
const CAPTURE_ENTRIES: usize = 2048;
const CAPTURE_BYTES: usize = 32 * 1024 * 1024;
const CAPTURE_DISCOVERED: usize = 8192;
// Counts main and Settings edges, including across committed delegation hops.
const CAPTURE_EDGES: usize = 8192;

/// Owner of a distinct v1 Unix socket. Uses the same path, locking and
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
                metadata_calls: None,
                list_local_accounts: false,
                list_pending_access_requests: false,
                #[cfg(test)]
                metadata_lookups: Default::default(),
            },
        })
    }

    /// Supply the engine's independent, nonblocking Capture admission decision.
    pub fn with_state_admission(mut self, admission: Arc<StateAdmission>) -> Self {
        self.service.admission = Some(admission);
        self
    }

    /// Expose the native public instance metadata getter before login.
    /// Disabled by default; does not change Capture admission or authorization.
    pub fn with_instance_metadata(mut self) -> Self {
        self.service.metadata_calls = Some(Arc::new(Semaphore::new(ACTIVE_METADATA_CALLS)));
        self
    }

    /// Allow callers with current `_users` Admin to list local login names.
    /// Disabled by default; does not enable credentials or change State access.
    pub fn with_list_local_accounts(mut self) -> Self {
        self.service.list_local_accounts = true;
        self
    }

    /// Let proven current target Admins list that target's pending access requests.
    /// Disabled by default; does not start Sync or enable grants or decisions.
    pub fn with_list_pending_access_requests(mut self) -> Self {
        self.service.list_pending_access_requests = true;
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
        let metadata_calls = self.service.metadata_calls.clone();
        let admin = LocalAdmin::new(
            self.service.instance.clone(),
            self.service.producer,
            self.service.list_local_accounts,
        );
        let access = AccessRequests::new(
            self.service.instance.clone(),
            self.service.producer,
            self.service.list_pending_access_requests,
        );
        Server::builder()
            .max_concurrent_streams(16)
            .max_connection_age(Duration::from_secs(300))
            .max_connection_age_grace(PROOF_TIMEOUT)
            .layer(layer_fn(move |inner| ReadRequests {
                inner,
                metadata_calls: metadata_calls.clone(),
            }))
            .add_service(
                reads_server::ReadsServer::new(self.service)
                    .max_decoding_message_size(MESSAGE_BYTES)
                    .max_encoding_message_size(MESSAGE_BYTES),
            )
            .add_service(
                local_admin_server::LocalAdminServer::new(admin)
                    .max_decoding_message_size(REQUEST_BYTES)
                    .max_encoding_message_size(RESULT_BYTES),
            )
            .add_service(
                access_requests_server::AccessRequestsServer::new(access)
                    .max_decoding_message_size(INPUT_BYTES)
                    .max_encoding_message_size(OUTPUT_BYTES),
            )
            .serve_with_incoming_shutdown(incoming, async move {
                let _ = shutdown.changed().await;
            })
            .await
    }
}

#[derive(Clone)]
struct ReadRequests<S> {
    inner: S,
    metadata_calls: Option<Arc<Semaphore>>,
}

#[derive(Clone, Copy)]
struct MetadataDeadline(Instant);

impl<S> Service<http::Request<Body>> for ReadRequests<S>
where
    S: Service<http::Request<Body>, Response = http::Response<Body>>,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Either<S::Future, BoxFuture<'static, Result<Self::Response, Self::Error>>>;

    fn poll_ready(&mut self, cx: &mut TaskContext<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: http::Request<Body>) -> Self::Future {
        if request.uri().path() != METADATA_PATH {
            return Either::Left(self.inner.call(request.map(checked_request_body)));
        }
        let permit =
            self.metadata_calls
                .as_ref()
                .ok_or_else(|| Status::unimplemented("instance metadata is disabled"))
                .and_then(|calls| {
                    calls.clone().try_acquire_owned().map_err(|_| {
                        Status::resource_exhausted("instance metadata call limit reached")
                    })
                });
        let permit = match permit {
            Ok(permit) => permit,
            Err(status) => return Either::Right(Box::pin(async move { Ok(status.into_http()) })),
        };
        // Tonic decodes and drains the request before invoking the handler.
        // Bound that work and the lookup with the same permit and deadline.
        let deadline = Instant::now() + METADATA_TIMEOUT;
        request.extensions_mut().insert(MetadataDeadline(deadline));
        let response = self
            .inner
            .call(request.map(|body| Body::new(CheckedBody::unary_request(body))));
        Either::Right(Box::pin(async move {
            let _permit = permit;
            match timeout_at(deadline, response).await {
                Ok(response) if Instant::now() < deadline => response,
                _ => Ok(Status::deadline_exceeded("instance metadata timed out").into_http()),
            }
        }))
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
    metadata_calls: Option<Arc<Semaphore>>,
    list_local_accounts: bool,
    list_pending_access_requests: bool,
    #[cfg(test)]
    metadata_lookups: Arc<std::sync::atomic::AtomicUsize>,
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
            instance_metadata: self.metadata_calls.is_some(),
            list_local_accounts: self.list_local_accounts,
            list_pending_access_requests: self.list_pending_access_requests,
        }))
    }

    async fn get_instance_metadata(
        &self,
        request: Request<InstanceMetadataRequest>,
    ) -> Result<Response<InstanceMetadataReply>, Status> {
        use instance_metadata_reply::Result as MetadataResult;

        let deadline = request
            .extensions()
            .get::<MetadataDeadline>()
            .ok_or_else(|| Status::internal("missing instance metadata admission"))?
            .0;
        let request = request.into_inner();
        if request.revision != REVISION {
            return Err(Status::unimplemented("unsupported service revision"));
        }
        if request.producer.as_slice() != self.producer {
            return Err(Status::failed_precondition(
                "unrecognized metadata producer",
            ));
        }
        // timeout_at polls the handler first, even when the timer is ready.
        if Instant::now() >= deadline {
            return Err(Status::deadline_exceeded("instance metadata timed out"));
        }
        let backend = self.instance.backend();
        #[cfg(test)]
        self.metadata_lookups
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let metadata = backend
            .get_instance_metadata()
            .await
            .map_err(|_| Status::internal("instance metadata lookup failed"))?;
        let result = match metadata {
            Some(value) => MetadataResult::Metadata(
                value
                    .try_into()
                    .map_err(|_| Status::internal("invalid native instance metadata"))?,
            ),
            None => MetadataResult::Absent(MetadataAbsent {}),
        };
        Ok(Response::new(InstanceMetadataReply {
            revision: REVISION,
            producer: self.producer.to_vec(),
            result: Some(result),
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
