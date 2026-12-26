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
    instance::{SnapshotReceiver, WatchFailure, WriteCallback},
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
    snapshot_watches: bool,
    admission: Option<Arc<StateAdmission>>,
    #[cfg(test)]
    capture_gate: Option<CaptureGate>,
}

impl ReadServer {
    /// Bind a Capture-only Unix socket on a locally owned engine.
    pub async fn bind(instance: Instance, path: impl Into<PathBuf>) -> crate::Result<Self> {
        instance.require_local_engine()?;
        Ok(Self {
            socket: BoundSocket::bind(path.into()).await?,
            instance,
            snapshot_watches: false,
            admission: None,
            #[cfg(test)]
            capture_gate: None,
        })
    }

    /// Advertise and serve snapshot watches on this socket in addition to Capture.
    pub fn with_snapshot_watches(mut self) -> Self {
        self.snapshot_watches = true;
        self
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
    pub async fn run(self, shutdown: watch::Receiver<()>) -> Result<(), tonic::transport::Error> {
        let watches = WatchOwner::new();
        let service = ReadService {
            instance: self.instance,
            producer: *uuid::Uuid::new_v4().as_bytes(),
            reads: Arc::new(Semaphore::new(ACTIVE_READS)),
            watches: self.snapshot_watches.then(|| watches.0.clone()),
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
            .serve_with_incoming_shutdown(incoming, watches.until_shutdown(shutdown))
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

// The server owns watch resources even when HTTP/2 stops polling a response.
// The response's lease removes its slot on ordinary cancellation. Shutdown
// closes the whole registry without driving any response or spawning workers.
struct WatchOwner(Arc<WatchSlots>);

struct WatchSlots {
    permits: Arc<Semaphore>,
    active: Mutex<Option<[Option<WatchResources>; ACTIVE_WATCHES]>>,
}

struct WatchResources {
    registration: Option<WriteCallback>,
    _permit: OwnedSemaphorePermit,
}

struct WatchLease {
    slots: Arc<WatchSlots>,
    index: usize,
    failure: Mutex<Option<WatchFailure>>,
}

impl WatchOwner {
    fn new() -> Self {
        Self(Arc::new(WatchSlots {
            permits: Arc::new(Semaphore::new(ACTIVE_WATCHES)),
            active: Mutex::new(Some(std::array::from_fn(|_| None))),
        }))
    }

    async fn until_shutdown(self, mut shutdown: watch::Receiver<()>) {
        let _ = shutdown.changed().await;
        // Release resources before tonic starts draining connections.
        drop(self);
    }
}

impl Drop for WatchOwner {
    fn drop(&mut self) {
        let active = self
            .0
            .active
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        drop(active);
    }
}

impl WatchSlots {
    fn reserve(self: &Arc<Self>) -> Result<Option<Arc<WatchLease>>, Status> {
        let mut active = self.active.lock().unwrap_or_else(|p| p.into_inner());
        let active = active.as_mut().ok_or_else(shutting_down)?;
        let Ok(permit) = self.permits.clone().try_acquire_owned() else {
            return Ok(None);
        };
        let (index, slot) = active
            .iter_mut()
            .enumerate()
            .find(|(_, slot)| slot.is_none())
            .expect("each occupied watch slot holds one permit");
        *slot = Some(WatchResources {
            registration: None,
            _permit: permit,
        });
        Ok(Some(Arc::new(WatchLease {
            slots: self.clone(),
            index,
            failure: Mutex::new(None),
        })))
    }
}

impl WatchLease {
    fn install(
        self: &Arc<Self>,
        instance: &Instance,
        db: Database,
        initial: Snapshot,
    ) -> Option<SnapshotReceiver> {
        let mut active = self.slots.active.lock().unwrap_or_else(|p| p.into_inner());
        let slot = active.as_mut()?[self.index]
            .as_mut()
            .expect("live watch slot");
        // Serialize native installation with shutdown so no callback can be
        // installed after the owner drains the registry.
        let weak = Arc::downgrade(self);
        let (registration, snapshots) = instance.register_snapshot_watch(
            db,
            initial,
            MAX_TIPS,
            Box::new(move |reason| {
                if let Some(lease) = weak.upgrade() {
                    lease.release(Some(reason));
                }
            }),
        );
        slot.registration = Some(registration);
        Some(snapshots)
    }

    fn failure(&self) -> Option<WatchFailure> {
        *self.failure.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn release(&self, reason: Option<WatchFailure>) {
        // A stalled body can outlive its slot. Never clear a replacement
        // registration when the old body eventually drops.
        let mut failure = self.failure.lock().unwrap_or_else(|p| p.into_inner());
        if failure.is_some() {
            return;
        }
        *failure = reason;
        let mut active = self.slots.active.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(active) = active.as_mut() {
            active[self.index] = None;
        }
    }
}

impl Drop for WatchLease {
    fn drop(&mut self) {
        self.release(None);
    }
}

fn shutting_down() -> Status {
    Status::unavailable("read server shutting down")
}

struct ReadService {
    instance: Instance,
    producer: [u8; 16],
    reads: Arc<Semaphore>,
    watches: Option<Arc<WatchSlots>>,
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
            snapshot_watches: self.watches.is_some(),
        }))
    }

    async fn read(
        &self,
        request: Request<Streaming<ReadInput>>,
    ) -> Result<Response<ReadFrames>, Status> {
        self.open(request, false)
    }

    async fn watch_snapshot(
        &self,
        request: Request<Streaming<ReadInput>>,
    ) -> Result<Response<ReadFrames>, Status> {
        self.open(request, true)
    }
}

impl ReadService {
    fn open(
        &self,
        request: Request<Streaming<ReadInput>>,
        watch: bool,
    ) -> Result<Response<ReadFrames>, Status> {
        // Reserve before waiting on untrusted input, without letting quiet
        // watches occupy slots for finite reads (or vice versa).
        let reservation = if watch {
            let watches = self
                .watches
                .as_ref()
                .ok_or_else(|| Status::unimplemented("snapshot watches are disabled"))?;
            watches.reserve()?.map(|lease| (None, Some(lease)))
        } else {
            self.reads
                .clone()
                .try_acquire_owned()
                .ok()
                .map(|permit| (Some(permit), None))
        };
        let Some(permit) = reservation else {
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
            let (_permit, lease) = proof_lease.take()?;
            let deadline = Instant::now() + WORK_TIMEOUT;
            let verified = match capture(&instance, admission.as_deref(), &plan, deadline).await {
                Ok(cut) => cut,
                Err(error) => { yield failure(error)?; return; }
            };
            #[cfg(test)]
            if let Some(gate) = capture_gate {
                gate(&plan.database).await;
            }
            if let (Some(scope), Some(lease)) = (plan.watch, lease) {
                let mut snapshots = match register(&instance, &plan, scope, verified, deadline, &lease).await {
                    Ok(watch) => watch,
                    Err(error) => { yield failure(error)?; return; }
                };
                let initial = snapshots.next().await.ok_or(Status::internal("missing initial Snapshot"))?;
                yield frame(read_frame::Frame::Start(plan.wire_context(producer, &initial)));
                loop {
                    let next = snapshots.next().await;
                    if let Some(reason) = lease.failure() {
                        let error = match reason {
                            WatchFailure::Limit => ReadError::Limit,
                            WatchFailure::Empty => ReadError::UnavailableHistory,
                            WatchFailure::Interrupted => ReadError::Incomplete,
                        };
                        yield failure(error)?;
                        return;
                    }
                    let latest = next.ok_or(Status::internal("watch closed"))?;
                    yield frame(read_frame::Frame::Update(plan.wire_context(producer, &latest)));
                }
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
            return Ok(Response::new(Box::pin(async_stream::stream! {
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
                drop(response);
                yield Err(shutting_down());
            })));
        }
        Ok(Response::new(response))
    }
}

// Expire the entire reservation, including the watch registry slot, even
// when the peer stops reading between the challenge and proof.
type Reservation = (Option<OwnedSemaphorePermit>, Option<Arc<WatchLease>>);

// Output flow control can stop polling the response while it owns a slot.
// Only permit expiry runs separately; request and backend work stay in the stream.
struct InputLease {
    permit: Arc<Mutex<Option<Reservation>>>,
    deadline: Instant,
    timer: JoinHandle<()>,
}

impl InputLease {
    fn new(permit: Reservation) -> Self {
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

    fn take(self) -> Result<Reservation, Status> {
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
    lease: &Arc<WatchLease>,
) -> Result<SnapshotReceiver, ReadError> {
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
        lease
            .install(instance, db, initial)
            .ok_or(ReadError::Incomplete)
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

#[cfg(test)]
mod watch_tests {
    use tokio::time::timeout;

    use super::*;
    use crate::{
        Entry, Error, ID, NewAccount, PrivateKey,
        backend::{BackendError, VerificationStatus, database::InMemory},
        crdt::Doc,
        instance::WriteSource,
    };

    async fn watch_database() -> (Instance, Database) {
        let (instance, _) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("watch"))
                .await
                .unwrap();
        let db = Database::create(&instance, PrivateKey::generate(), Doc::new())
            .await
            .unwrap();
        (instance, db)
    }

    fn watch_child(root: &ID, parent: ID) -> Entry {
        Entry::builder(root.clone())
            .add_parent(parent)
            .set_height(1)
            .set_subtree_data("data", [1])
            .build()
            .unwrap()
    }

    #[tokio::test]
    async fn wrong_tree_entry_is_not_stored() {
        let (instance, db) = watch_database().await;
        let other = Database::create(&instance, PrivateKey::generate(), Doc::new())
            .await
            .unwrap();
        let root = db.root_id();
        let other_root = other.root_id();
        let wrong = watch_child(other_root, other_root.clone());
        let id = wrong.id();
        let backend = instance.require_local_engine().unwrap();

        let single = instance
            .put_entry(
                root,
                VerificationStatus::Unverified,
                wrong.clone(),
                WriteSource::Remote,
            )
            .await;
        let batch = instance.put_remote_entries(root, vec![wrong]).await;
        for error in [single.unwrap_err(), batch.unwrap_err()] {
            assert!(matches!(
                error,
                Error::Backend(e) if matches!(e.as_ref(), BackendError::EntryNotInTree {
                    entry_id, tree_id
                } if entry_id == &id && tree_id == root)
            ));
        }
        assert!(matches!(backend.get(&id).await, Err(e) if e.is_not_found()));
    }

    #[tokio::test]
    async fn structurally_invalid_entry_does_not_invalidate_healthy_streams() {
        let (instance, db) = watch_database().await;
        let root = db.root_id();
        let initial = db.snapshot().await.unwrap();
        let owner = WatchOwner::new();
        let verified = owner.0.reserve().unwrap().unwrap();
        let diagnostic = owner.0.reserve().unwrap().unwrap();
        let mut updates = verified
            .install(&instance, db.clone(), initial.clone())
            .unwrap();
        let mut diagnostic_updates = diagnostic
            .install(&instance, db.clone().allow_unverified(), initial.clone())
            .unwrap();
        assert_eq!(updates.next().await, Some(initial.clone()));
        assert_eq!(diagnostic_updates.next().await, Some(initial));

        let valid = watch_child(root, root.clone());
        // Build via deserialization to bypass EntryBuilder's validation.
        let mut raw = serde_json::to_value(&valid).unwrap();
        raw["tree"]["parents"] = serde_json::json!([]);
        let invalid: Entry = serde_json::from_value(raw).unwrap();
        assert!(invalid.validate().is_err());
        let invalid_id = invalid.id();
        instance
            .put_entry(
                root,
                VerificationStatus::Verified,
                invalid.clone(),
                WriteSource::Local,
            )
            .await
            .unwrap_err();
        instance
            .put_remote_entries(root, vec![valid.clone(), invalid])
            .await
            .unwrap_err();
        let backend = instance.require_local_engine().unwrap();
        for id in [&invalid_id, valid.id_ref()] {
            assert!(matches!(backend.get(id).await, Err(e) if e.is_not_found()));
        }
        assert_eq!(instance.write_callback_count(root), 2);

        let cut = Snapshot::new(vec![valid.id()]);
        instance
            .put_entry(
                root,
                VerificationStatus::Verified,
                valid,
                WriteSource::Local,
            )
            .await
            .unwrap();
        for stream in [&mut updates, &mut diagnostic_updates] {
            assert_eq!(
                timeout(Duration::from_secs(2), stream.next())
                    .await
                    .unwrap(),
                Some(cut.clone())
            );
        }
    }

    #[tokio::test]
    async fn stalled_watch_releases_only_failed_scope_and_survives_slot_reuse() {
        let (instance, db) = watch_database().await;
        let root = db.root_id();
        let initial = db.snapshot().await.unwrap();
        let owner = WatchOwner::new();
        let reserve = || owner.0.reserve().unwrap().unwrap();
        let stalled = reserve();
        let mut unread = stalled
            .install(&instance, db.clone(), initial.clone())
            .unwrap();
        let diagnostic = reserve();
        let mut updates = diagnostic
            .install(&instance, db.clone().allow_unverified(), initial.clone())
            .unwrap();
        assert_eq!(updates.next().await, Some(initial.clone()));

        let backend = instance.require_local_engine().unwrap();
        backend
            .as_any()
            .downcast_ref::<InMemory>()
            .unwrap()
            .fail_verified_read
            .store(true, std::sync::atomic::Ordering::Relaxed);
        let entry = watch_child(root, root.clone());
        let id = entry.id();
        instance
            .put_entry(
                root,
                VerificationStatus::Verified,
                entry,
                WriteSource::Local,
            )
            .await
            .unwrap();
        assert_eq!(instance.write_callback_count(root), 1);
        assert_eq!(owner.0.permits.available_permits(), ACTIVE_WATCHES - 1);
        assert!(matches!(stalled.failure(), Some(WatchFailure::Interrupted)));
        let cut = Snapshot::new(vec![id]);
        assert_eq!(
            timeout(Duration::from_secs(2), updates.next())
                .await
                .unwrap(),
            Some(cut.clone())
        );
        let replacement = reserve();
        let _live = replacement.install(&instance, db.clone(), cut).unwrap();
        assert_eq!(unread.next().await, Some(initial));
        assert!(unread.next().await.is_none());
        drop(stalled);
        assert_eq!(instance.write_callback_count(root), 2);

        // put succeeds, but a missing parent prevents promotion. No stream
        // may wait silently on a cut from before the partial commit.
        let orphan = watch_child(root, ID::from_bytes(b"missing"));
        let id = orphan.id();
        instance
            .put_entry(
                root,
                VerificationStatus::Verified,
                orphan,
                WriteSource::Local,
            )
            .await
            .unwrap_err();
        assert_eq!(
            backend.get_verification_status(&id).await.unwrap(),
            VerificationStatus::Unverified
        );
        assert_eq!(instance.write_callback_count(root), 0);
        assert_eq!(owner.0.permits.available_permits(), ACTIVE_WATCHES);
        assert!(matches!(
            diagnostic.failure(),
            Some(WatchFailure::Interrupted)
        ));
        assert!(matches!(
            replacement.failure(),
            Some(WatchFailure::Interrupted)
        ));
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn cancelled_write_orders_fresh_watch_after_sql_commit() {
        use crate::{
            auth::{KeyHint, SigKey},
            backend::database::SqlxBackend,
        };
        use futures_util::FutureExt;

        let dir = tempfile::tempdir().unwrap();
        let sql = SqlxBackend::open_sqlite(dir.path().join("watch.db"))
            .await
            .unwrap();
        let (instance, _) =
            Instance::create_backend(Box::new(sql), NewAccount::passwordless("watch"))
                .await
                .unwrap();
        let key = PrivateKey::generate();
        let public = key.public_key();
        let db = Database::create(&instance, key, Doc::new()).await.unwrap();
        let root = db.root_id();
        let initial = db.snapshot().await.unwrap();
        let entry = watch_child(root, root.clone());
        let expected = Snapshot::new(vec![entry.id()]);
        let backend = instance.require_local_engine().unwrap();
        let sql = backend.as_any().downcast_ref::<SqlxBackend>().unwrap();
        let (pause, ready) = tokio::sync::oneshot::channel();
        *sql.pause_put_commit.lock().unwrap() = Some(pause);
        let mut write = Box::pin(instance.put_entry(
            root,
            VerificationStatus::Unverified,
            entry,
            WriteSource::Remote,
        ));
        let deadline = Instant::now() + Duration::from_secs(10);
        let release = tokio::select! {
            result = &mut write => panic!("write ended before commit gate: {result:?}"),
            result = timeout_at(deadline, ready) => result.unwrap().unwrap(),
        };
        drop(write);

        // A second WAL connection could read the old cut while COMMIT is pending.
        // Registration must instead wait, even with no prior subscriptions.
        let owner = WatchOwner::new();
        let lease = owner.0.reserve().unwrap().unwrap();
        let scope = ReadScope::AllowUnverified;
        let plan = Plan {
            database: root.clone(),
            identity: SigKey::Direct {
                hint: KeyHint::from_pubkey(&public),
            },
            key: public,
            watch: Some(scope),
        };
        let mut registration =
            Box::pin(register(&instance, &plan, scope, initial, deadline, &lease));
        assert!(instance.tree_lock(root).try_lock().is_err());
        assert!(registration.as_mut().now_or_never().is_none());
        release.send(()).unwrap();
        let mut snapshots = registration.await.unwrap();
        assert_eq!(
            timeout_at(deadline, snapshots.next()).await.unwrap(),
            Some(expected)
        );
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn cancelled_write_publishes_to_existing_native_watch_and_sync() {
        use crate::backend::database::SqlxBackend;

        let dir = tempfile::tempdir().unwrap();
        let sql = SqlxBackend::open_sqlite(dir.path().join("watch.db"))
            .await
            .unwrap();
        let (instance, _) =
            Instance::create_backend(Box::new(sql), NewAccount::passwordless("watch"))
                .await
                .unwrap();
        let db = Database::create(&instance, PrivateKey::generate(), Doc::new())
            .await
            .unwrap();
        let root = db.root_id();
        let deadline = Instant::now() + Duration::from_secs(10);
        let (tx, mut updates) = tokio::sync::mpsc::unbounded_channel();
        let _watch = db
            .on_write(move |snapshot, _| {
                tx.send(snapshot.clone()).unwrap();
                async { Ok(()) }
            })
            .await
            .unwrap();
        assert_eq!(
            timeout_at(deadline, updates.recv()).await.unwrap(),
            Some(db.snapshot().await.unwrap())
        );
        let (tx, mut hooks) = tokio::sync::mpsc::unbounded_channel();
        instance.register_global_write_callback(move |source, db| {
            let lock = db.instance().unwrap().tree_lock(db.root_id());
            let tx = tx.clone();
            let root = db.root_id().clone();
            async move {
                drop(lock.lock().await);
                tx.send((source, root)).unwrap();
                Ok(())
            }
        });

        let entry = watch_child(root, root.clone());
        let expected = Snapshot::new(vec![entry.id()]);
        let backend = instance.require_local_engine().unwrap();
        let sql = backend.as_any().downcast_ref::<SqlxBackend>().unwrap();
        let (pause, ready) = tokio::sync::oneshot::channel();
        *sql.pause_put_commit.lock().unwrap() = Some(pause);
        let mut write = Box::pin(instance.put_entry(
            root,
            VerificationStatus::Verified,
            entry,
            WriteSource::Local,
        ));
        let release = tokio::select! {
            result = &mut write => panic!("write ended before commit gate: {result:?}"),
            result = timeout_at(deadline, ready) => result.unwrap().unwrap(),
        };
        drop(write);
        release.send(()).unwrap();
        // Don't issue another write or auto-verifying read to wake the watch.
        drop(
            timeout_at(deadline, instance.tree_lock(root).lock_owned())
                .await
                .unwrap(),
        );
        assert_eq!(backend.verified_snapshot(root).await.unwrap(), expected);
        assert_eq!(
            timeout_at(deadline, updates.recv()).await.unwrap(),
            Some(expected)
        );
        assert_eq!(
            timeout_at(deadline, hooks.recv()).await.unwrap(),
            Some((WriteSource::Local, root.clone()))
        );
    }

    #[tokio::test]
    async fn shutdown_releases_watch_resources_without_polling_consumer() {
        let (instance, db) = watch_database().await;
        let initial = db.snapshot().await.unwrap();
        for signal in [true, false] {
            let owner = WatchOwner::new();
            let slots = owner.0.clone();
            let lease = slots.reserve().unwrap().unwrap();
            let mut snapshots = lease
                .install(&instance, db.clone(), initial.clone())
                .unwrap();
            let mut consumer = Box::pin(async_stream::stream! {
                let _lease = lease;
                while let Some(snapshot) = snapshots.next().await {
                    yield snapshot;
                }
            });
            assert_eq!(consumer.next().await.as_ref(), Some(&initial));
            assert_eq!(instance.write_callback_count(db.root_id()), 1);
            assert_eq!(slots.permits.available_permits(), ACTIVE_WATCHES - 1);

            // Also hold a lease for a watch that has not yet installed a callback.
            let pending = slots.reserve().unwrap().unwrap();
            let (stop, shutdown) = watch::channel(());
            let cleanup = owner.until_shutdown(shutdown);
            if signal {
                stop.send(()).unwrap();
            } else {
                drop(stop);
            }
            timeout(Duration::from_secs(5), cleanup).await.unwrap();

            // The synthetic response is still suspended at its first yield.
            assert_eq!(instance.write_callback_count(db.root_id()), 0);
            assert_eq!(slots.permits.available_permits(), ACTIVE_WATCHES);
            assert!(slots.reserve().is_err());
            assert!(
                pending
                    .install(&instance, db.clone(), initial.clone())
                    .is_none()
            );
            drop(consumer);
        }
    }
}
