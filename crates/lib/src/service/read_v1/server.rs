use std::{path::PathBuf, pin::Pin, sync::Arc, time::Duration};

use futures_util::{Stream, StreamExt};
use tokio::{
    sync::{Semaphore, watch},
    time::{Instant, timeout},
};
use tonic::{Request, Response, Status, Streaming, transport::Server};

use crate::{
    Instance,
    auth::generate_challenge,
    service::server::BoundSocket,
    state::{StateAdmission, StateError, StateReader, bounded::CaptureLimits},
};

use super::{
    ReadError,
    access_requests::{AccessRequests, INPUT_BYTES, OUTPUT_BYTES},
    drain::DrainIo,
    enrollment::{self, Enrollment},
    local_admin::{LocalAdmin, REQUEST_BYTES, RESULT_BYTES},
    ticket_join::{self, TicketJoins},
    ticket_locator::{self, TicketLocators},
    wire::*,
};

pub(super) const PROOF_TIMEOUT: Duration = Duration::from_secs(3);
const CONNECTION_AGE: Duration = Duration::from_secs(300);
const WORK_TIMEOUT: Duration = Duration::from_secs(30);
const ACTIVE_METADATA_CALLS: usize = 4;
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
                register_local_account: false,
                list_pending_access_requests: false,
                decide_access_requests: false,
                create_ticket: false,
                join_ticket: false,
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
        self.service.metadata_calls = Some(Semaphore::new(ACTIVE_METADATA_CALLS));
        self
    }

    /// Allow callers with current `_users` Admin to list local login names.
    /// Disabled by default; does not enable credentials or change State access.
    pub fn with_list_local_accounts(mut self) -> Self {
        self.service.list_local_accounts = true;
        self
    }

    /// Allow write-only enrollment of client-wrapped credentials by `_users`
    /// Admin(0). Disabled by default, independently of login name listing.
    pub fn with_register_local_account(mut self) -> Self {
        self.service.register_local_account = true;
        self
    }

    /// Let proven current target Admins list that target's pending access requests.
    /// Disabled by default; does not start Sync or enable grants or decisions.
    pub fn with_list_pending_access_requests(mut self) -> Self {
        self.service.list_pending_access_requests = true;
        self
    }

    /// Let proven current target Admins record explicit access decisions.
    /// Disabled by default, independently of listing. Does not start Sync or grant access.
    pub fn with_access_request_decisions(mut self) -> Self {
        self.service.decide_access_requests = true;
        self
    }

    /// Let proven current readers create a locator for a known database root.
    /// Disabled by default; does not start Sync, enable sharing or grant access.
    pub fn with_create_ticket(mut self) -> Self {
        self.service.create_ticket = true;
        self
    }

    /// Enable ticket join only on a local listener whose clients are trusted
    /// to direct daemon Sync handshakes. Disabled by default, independent of
    /// locator, login and credentials; does not start Sync.
    pub fn with_ticket_join(mut self) -> Self {
        self.service.join_ticket = true;
        self
    }

    /// Serve until the shutdown watch changes or is dropped.
    pub async fn run(self, shutdown: watch::Receiver<()>) -> Result<(), tonic::transport::Error> {
        self.run_with_connection_age(shutdown, CONNECTION_AGE, PROOF_TIMEOUT)
            .await
    }

    pub(super) async fn run_with_connection_age(
        self,
        mut shutdown: watch::Receiver<()>,
        connection_age: Duration,
        drain_grace: Duration,
    ) -> Result<(), tonic::transport::Error> {
        let incoming = async_stream::stream! {
            loop {
                yield self.socket.listener.accept().await.map(|(socket, _)| socket);
            }
        };
        let admin = LocalAdmin::new(
            self.service.instance.clone(),
            self.service.producer,
            self.service.list_local_accounts,
        );
        let enrollment = Enrollment::new(
            self.service.instance.clone(),
            self.service.producer,
            self.service.register_local_account,
        );
        let access = AccessRequests::new(
            self.service.instance.clone(),
            self.service.producer,
            self.service.list_pending_access_requests,
            self.service.decide_access_requests,
        );
        let locators = TicketLocators::new(
            self.service.instance.clone(),
            self.service.producer,
            self.service.create_ticket,
        );
        let joins = TicketJoins::new(
            self.service.instance.clone(),
            self.service.producer,
            self.service.join_ticket,
        );
        let join_enabled = self.service.join_ticket;
        let mut server = Server::builder()
            .max_concurrent_streams(16)
            .max_connection_age(connection_age);
        if !join_enabled {
            server = server.max_connection_age_grace(drain_grace);
        }
        let router = server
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
                enrollment_server::EnrollmentServer::new(enrollment)
                    .max_decoding_message_size(enrollment::INPUT_BYTES)
                    .max_encoding_message_size(enrollment::OUTPUT_BYTES),
            )
            .add_service(
                access_requests_server::AccessRequestsServer::new(access)
                    .max_decoding_message_size(INPUT_BYTES)
                    .max_encoding_message_size(OUTPUT_BYTES),
            )
            .add_service(
                ticket_locators_server::TicketLocatorsServer::new(locators)
                    .max_decoding_message_size(ticket_locator::INPUT_BYTES)
                    .max_encoding_message_size(ticket_locator::OUTPUT_BYTES),
            )
            .add_service(
                ticket_joins_server::TicketJoinsServer::new(joins)
                    .max_decoding_message_size(ticket_join::INPUT_BYTES)
                    .max_encoding_message_size(ticket_join::OUTPUT_BYTES),
            );
        let watchdog_shutdown = shutdown.clone();
        let shutdown = async move {
            let _ = shutdown.changed().await;
        };
        if join_enabled {
            // Tonic 0.14.9 sends GOAWAY at age only without its force-close
            // grace option. Supply our own connection-local force close.
            let guarded = incoming.map(move |socket| {
                DrainIo::new(
                    socket?,
                    connection_age,
                    drain_grace,
                    watchdog_shutdown.clone(),
                )
            });
            router.serve_with_incoming_shutdown(guarded, shutdown).await
        } else {
            router
                .serve_with_incoming_shutdown(incoming, shutdown)
                .await
        }
    }
}

type ReadFrames = Pin<Box<dyn Stream<Item = Result<ReadFrame, Status>> + Send>>;

struct ReadService {
    instance: Instance,
    producer: [u8; 16],
    reads: Arc<Semaphore>,
    admission: Option<Arc<StateAdmission>>,
    metadata_calls: Option<Semaphore>,
    list_local_accounts: bool,
    register_local_account: bool,
    list_pending_access_requests: bool,
    decide_access_requests: bool,
    create_ticket: bool,
    join_ticket: bool,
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
            register_local_account: self.register_local_account,
            list_pending_access_requests: self.list_pending_access_requests,
            decide_access_requests: self.decide_access_requests,
            create_ticket: self.create_ticket,
            join_ticket: self.join_ticket,
        }))
    }

    async fn get_instance_metadata(
        &self,
        request: Request<InstanceMetadataRequest>,
    ) -> Result<Response<InstanceMetadataReply>, Status> {
        use instance_metadata_reply::Result as MetadataResult;

        let request = request.into_inner();
        if request.revision != REVISION {
            return Err(Status::unimplemented("unsupported service revision"));
        }
        if request.producer.as_slice() != self.producer {
            return Err(Status::failed_precondition(
                "unrecognized metadata producer",
            ));
        }
        let calls = self
            .metadata_calls
            .as_ref()
            .ok_or_else(|| Status::unimplemented("instance metadata is disabled"))?;
        let _permit = calls
            .try_acquire()
            .map_err(|_| Status::resource_exhausted("instance metadata call limit reached"))?;
        let backend = self.instance.backend();
        let metadata = timeout(METADATA_TIMEOUT, backend.get_instance_metadata())
            .await
            .map_err(|_| Status::deadline_exceeded("instance metadata timed out"))?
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
        let response = async_stream::try_stream! {
            // This is the response body future, not a detached producer. A
            // reset/drop releases the permit and abandons the backend work.
            let _permit = permit;
            let query = match next_input(&mut input).await? {
                Some(read_input::Frame::Query(q)) => q,
                _ => Err(Status::invalid_argument("expected read query"))?,
            };
            let plan = match Plan::parse(query) {
                Ok(plan) => plan,
                Err(error) => { yield failure(error)?; return; }
            };
            let challenge = Challenge { producer: producer.to_vec(), nonce: generate_challenge() };
            yield frame(read_frame::Frame::Challenge(challenge.clone()));
            let signature = match next_input(&mut input).await? {
                Some(read_input::Frame::Signature(signature)) => signature,
                _ => Err(Status::invalid_argument("expected proof"))?,
            };
            if plan.key.verify(&plan.transcript(&challenge), &signature).is_err() {
                yield failure(ReadError::Denied)?;
                return;
            }
            if next_input(&mut input).await?.is_some() {
                Err(Status::invalid_argument("request must end after proof"))?;
            }
            drop(input);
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

async fn next_input(input: &mut Streaming<ReadInput>) -> Result<Option<read_input::Frame>, Status> {
    timeout(PROOF_TIMEOUT, input.message())
        .await
        .map_err(|_| Status::deadline_exceeded("read proof timed out"))??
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
