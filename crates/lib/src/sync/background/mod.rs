//! Background sync engine implementation.
//!
//! This module provides the BackgroundSync struct that handles all sync operations
//! in a single background thread, removing circular dependency issues and providing
//! automatic retry, periodic sync, and reconnection handling.

use std::{sync::Arc, time::Duration};

use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch},
    task::{JoinHandle, JoinSet},
    time::interval,
};
use tracing::{Instrument, debug, info, info_span, trace};

use super::{
    error::SyncError,
    handler::SyncHandlerImpl,
    operation::SyncOperation,
    ops::validate_incremental_response_tree,
    outbound,
    peer_manager::PeerManager,
    peer_state::PeerStates,
    peer_types::{Address, PeerId, PeerStatus},
    protocol::{SyncRequest, SyncRequestAuth, SyncResponse, SyncTreeRequest},
    queue::{Group, MAX_BATCH_BYTES, PendingId, SyncQueue},
    transport_manager::TransportManager,
    transports::SyncTransport,
};
use crate::{
    Database, Error, Instance, Result, WeakInstance,
    auth::crypto::PublicKey,
    backend::BackendError,
    entry::{Entry, ID},
    store::DocStore,
};

pub(crate) mod conn;

#[cfg(test)]
mod periodic_tests;

/// Commands that can be sent to the background sync engine
#[allow(clippy::large_enum_variant)]
pub enum SyncCommand {
    /// Trigger immediate sync with a peer
    SyncWithPeer { peer: PeerId },

    // Transport management
    /// Add a named transport to the transport manager
    AddTransport {
        name: String,
        transport: Box<dyn super::transports::SyncTransport>,
        response: oneshot::Sender<Result<()>>,
    },

    // Server management commands
    /// Start the sync server on specified or all transports
    StartServer {
        /// Transport name to start, or None for all transports
        name: Option<String>,
        response: oneshot::Sender<Result<()>>,
    },
    /// Stop the sync server on specified or all transports
    StopServer {
        /// Transport name to stop, or None for all transports
        name: Option<String>,
        response: oneshot::Sender<Result<()>>,
    },
    /// Get the server's listening address for a specific transport
    GetServerAddress {
        name: String,
        response: oneshot::Sender<Result<String>>,
    },
    /// Get all server addresses for running servers
    GetAllServerAddresses {
        response: oneshot::Sender<Result<Vec<(String, String)>>>,
    },

    // Peer connection
    /// Connect to a peer and perform handshake
    ConnectToPeer {
        /// Caller context for the engine-served dial; never transmitted.
        span: tracing::Span,
        address: Address,
        /// Closes when the race that started this dial no longer needs it:
        /// a usable route was selected elsewhere. The dial is abandoned
        /// rather than held to its attempt deadline (RFC 8305 section 5).
        cancel: tokio::sync::watch::Receiver<()>,
        response: oneshot::Sender<Result<PublicKey>>, // Returns peer pubkey
    },

    // Request/Response operations
    /// Send a sync request and get response
    SendRequest {
        /// Caller context for the engine-served request; never transmitted.
        span: tracing::Span,
        address: Address,
        request: Box<SyncRequest>,
        /// Expected Instance key for an incremental reverse send, never a user signer.
        recipient: Option<PublicKey>,
        response: oneshot::Sender<Result<SyncResponse>>,
    },

    /// Flush: process all queued entries and retry queue, then respond.
    Flush {
        response: oneshot::Sender<FlushReport>,
    },
}

/// Completed flush whose terminal discards are consumed only by the receiver.
/// Dropping an unread report returns its discards for a later flush.
pub struct FlushReport {
    queue: Arc<SyncQueue>,
    discarded: usize,
    retrying: usize,
}

impl FlushReport {
    /// Consume the report and acknowledge its terminal discard count.
    pub fn into_result(mut self) -> Result<()> {
        let discarded = std::mem::take(&mut self.discarded);
        let retrying = self.retrying;
        if discarded == 0 && retrying == 0 {
            Ok(())
        } else {
            Err(SyncError::Network(format!(
                "Flush incomplete: {discarded} discarded entries, {retrying} entries scheduled for retry"
            )).into())
        }
    }
}

impl Drop for FlushReport {
    fn drop(&mut self) {
        if self.discarded != 0 {
            self.queue.record_discarded(self.discarded);
        }
    }
}

// Manual Debug impl required because:
// - `Box<dyn SyncTransport>` doesn't implement Debug (trait object)
// - `oneshot::Sender` doesn't implement Debug (channel internals)
// - Transports may contain secrets (e.g., Iroh's cryptographic keys)
// This impl provides safe, useful debug output for logging.
impl std::fmt::Debug for SyncCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SyncWithPeer { peer } => {
                f.debug_struct("SyncWithPeer").field("peer", peer).finish()
            }
            Self::AddTransport {
                name, transport, ..
            } => f
                .debug_struct("AddTransport")
                .field("name", name)
                .field("transport_type", &transport.transport_type())
                .finish(),
            Self::StartServer { name, .. } => {
                f.debug_struct("StartServer").field("name", name).finish()
            }
            Self::StopServer { name, .. } => {
                f.debug_struct("StopServer").field("name", name).finish()
            }
            Self::GetServerAddress { name, .. } => f
                .debug_struct("GetServerAddress")
                .field("name", name)
                .finish(),
            Self::GetAllServerAddresses { .. } => write!(f, "GetAllServerAddresses"),
            Self::ConnectToPeer { address, .. } => f
                .debug_struct("ConnectToPeer")
                .field("address", address)
                .finish(),
            Self::SendRequest {
                address, request, ..
            } => f
                .debug_struct("SendRequest")
                .field("address", address)
                .field("request", request)
                .finish(),
            Self::Flush { .. } => write!(f, "Flush"),
        }
    }
}

struct SelectedRoute {
    transport: Arc<dyn SyncTransport>,
    address: Address,
    channel: Option<outbound::RecipientConnection>,
}

const MAX_BATCHES_PER_TICK: usize = 4;
const MAX_SEND_ATTEMPTS: u32 = 10;

/// Background sync engine that owns all sync state and handles operations
pub struct BackgroundSync {
    settings_cache: Arc<super::history::SettingsCache>,
    dial_budget: Arc<Semaphore>,

    // Core components - owns everything
    pub(super) transport_manager: TransportManager,
    instance: WeakInstance,
    pub(super) sync_tree_id: ID,

    // Queue for entries pending synchronization (shared with Sync frontend)
    queue: Arc<SyncQueue>,

    // Per-peer liveness state (shared with Sync frontend, written only here)
    peer_state: Arc<PeerStates>,

    // Retry queue for failed sends
    retry_queue: SyncQueue,

    // Communication
    command_rx: mpsc::Receiver<SyncCommand>,
}

/// How many peers may be synced at once, and so how many outbound connections a
/// periodic sync can hold open. Bounds a large peer set; well above the point
/// where the work stops being dominated by any single unreachable peer.
const MAX_CONCURRENT_PEER_SYNCS: usize = 16;
// Leave room for concurrent multi-address races without opening a socket for
// every address supplied by arbitrarily many foreground callers.
const MAX_CONCURRENT_DIALS: usize = 128;
const MAX_CONCURRENT_REQUESTS: usize = 16;

/// Drop inline sync work before the engine starts its joined cleanup.
async fn interrupted(shutdown: &mut watch::Receiver<()>, work: impl Future<Output = ()>) -> bool {
    tokio::select! {
        biased;
        _ = shutdown.changed() => true,
        () = work => false,
    }
}

impl BackgroundSync {
    /// Start the background sync engine and return its command sender and join handle.
    ///
    /// The engine starts with no transports registered. Use `AddTransport`
    /// commands to add transports after starting.
    pub fn start(
        instance: Instance,
        sync_tree_id: ID,
        queue: Arc<SyncQueue>,
        peer_state: Arc<PeerStates>,
        shutdown: watch::Receiver<()>,
    ) -> (mpsc::Sender<SyncCommand>, JoinHandle<Result<()>>) {
        let (tx, rx) = mpsc::channel(100);

        let background = Self {
            settings_cache: Arc::default(),
            dial_budget: Arc::new(Semaphore::new(MAX_CONCURRENT_DIALS)),
            transport_manager: TransportManager::new(),
            instance: instance.downgrade(),
            sync_tree_id,
            queue,
            peer_state,
            retry_queue: SyncQueue::new(),
            command_rx: rx,
        };

        (tx, tokio::spawn(background.run(shutdown)))
    }

    /// Upgrade the weak instance reference to a strong reference.
    pub(super) fn instance(&self) -> Result<Instance> {
        self.instance
            .upgrade()
            .ok_or_else(|| SyncError::InstanceDropped.into())
    }

    fn try_admit_dial(budget: &Arc<Semaphore>) -> Result<OwnedSemaphorePermit> {
        Arc::clone(budget)
            .try_acquire_owned()
            .map_err(|_| SyncError::RequestOverloaded.into())
    }

    /// Collect what a handshake needs so it can run off the command loop.
    ///
    /// Everything gathered here is either a cheap handle or local engine state
    /// (the listen addresses), so the borrow ends before the handshake starts.
    fn handshake_ctx(&self, address: &Address) -> Result<conn::HandshakeCtx> {
        let transport = self
            .transport_manager
            .handle_for_address(address)
            .ok_or_else(|| SyncError::NoTransportForAddress {
                address: address.clone(),
            })?;
        Ok(conn::HandshakeCtx {
            transport,
            instance: self.instance.clone(),
            sync_tree_id: self.sync_tree_id.clone(),
            listen_addresses: self
                .transport_manager
                .get_all_server_addresses()
                .into_iter()
                .map(|(transport_type, addr)| Address {
                    transport_type,
                    address: addr,
                })
                .collect(),
        })
    }

    /// Get the sync tree for accessing peer data
    pub(super) async fn get_sync_tree(&self) -> Result<Database> {
        // Load sync tree with the device key
        let instance = self.instance()?;
        let signing_key = instance.signing_key()?.clone();
        Ok(Database::open(&instance, &self.sync_tree_id)
            .await?
            .with_key(signing_key))
    }

    /// Get the minimum sync interval from all tracked databases
    /// Returns None if no databases are tracked or no intervals are set
    async fn get_min_sync_interval(&self) -> Option<u64> {
        let sync_tree = match self.get_sync_tree().await {
            Ok(tree) => tree,
            Err(_) => return None,
        };

        let txn = match sync_tree.new_transaction().await {
            Ok(txn) => txn,
            Err(_) => return None,
        };

        let user_mgr = super::account_sync_manager::AccountSyncManager::new(&txn);

        // Get all tracked database IDs from the DATABASE_USERS_SUBTREE
        let database_users = match txn
            .get_store::<DocStore>(super::account_sync_manager::DATABASE_USERS_SUBTREE)
            .await
        {
            Ok(store) => store,
            Err(_) => return None,
        };

        let all_dbs = match database_users.get_all().await {
            Ok(doc) => doc,
            Err(_) => return None,
        };

        // Find the minimum interval across all databases
        let mut min_interval: Option<u64> = None;
        for db_id_str in all_dbs.keys() {
            if let Ok(db_id) = ID::parse(db_id_str)
                && let Ok(Some(settings)) = user_mgr.get_combined_settings(&db_id).await
                && let Some(interval) = settings.interval_seconds
            {
                min_interval = Some(match min_interval {
                    Some(current_min) => current_min.min(interval),
                    None => interval,
                });
            }
        }

        min_interval
    }

    /// Main event loop that handles all sync operations
    async fn run(mut self, mut shutdown: watch::Receiver<()>) -> Result<()> {
        async move {
            info!("Starting background sync engine");

            // Get initial sync interval from settings (default to 300 seconds if none set)
            let mut current_interval_secs = self.get_min_sync_interval().await.unwrap_or(300);
            info!("Initial periodic sync interval: {} seconds", current_interval_secs);

            // Set up timers
            let mut periodic_sync = interval(Duration::from_secs(current_interval_secs));
            let mut queue_check = interval(Duration::from_secs(5)); // 5 seconds - batches local writes
            let mut retry_check = interval(Duration::from_secs(30)); // 30 seconds
            let mut connection_check = interval(Duration::from_secs(60)); // 1 minute
            let mut settings_check = interval(Duration::from_secs(60)); // Check for settings changes every minute

            // Skip initial tick to avoid immediate execution
            periodic_sync.tick().await;
            queue_check.tick().await;
            retry_check.tick().await;
            connection_check.tick().await;
            settings_check.tick().await;

            let mut dials = JoinSet::new();
            let mut requests = JoinSet::new();
            loop {
                tokio::select! {
                    _ = shutdown.changed() => break,

                    // Handle commands from frontend
                    command = self.command_rx.recv() => {
                        match command {
                            None => break,
                            Some(cmd @ (SyncCommand::Flush { .. } | SyncCommand::SyncWithPeer { .. })) => {
                                if interrupted(&mut shutdown, self.handle_command(cmd, &mut dials, &mut requests)).await {
                                    break;
                                }
                            }
                            // Leave transport lifecycle commands to finish rather than
                            // interrupting a listener halfway through start or stop.
                            Some(cmd) => self.handle_command(cmd, &mut dials, &mut requests).await,
                        }
                    }

                    Some(result) = dials.join_next(), if !dials.is_empty() => {
                        if let Err(e) = result {
                            tracing::error!("Background sync dial task failed: {e}");
                        }
                    }

                    Some(result) = requests.join_next(), if !requests.is_empty() => {
                        if let Err(e) = result {
                            tracing::error!("Background sync request task failed: {e}");
                        }
                    }

                    // Drain sync queue (batched entries)
                    _ = queue_check.tick() => {
                        if interrupted(&mut shutdown, self.process_queue()).await {
                            break;
                        }
                    }

                    // Periodic sync with all peers
                    _ = periodic_sync.tick() => {
                        if interrupted(&mut shutdown, self.periodic_sync_all_peers()).await {
                            break;
                        }
                    }

                    // Process retry queue
                    _ = retry_check.tick() => {
                        if interrupted(&mut shutdown, self.process_retry_queue()).await {
                            break;
                        }
                    }

                    // Check and reconnect disconnected peers
                    _ = connection_check.tick() => {
                        self.check_peer_connections().await;
                    }

                    // Check if sync interval settings have changed
                    _ = settings_check.tick() => {
                        if let Some(new_interval) = self.get_min_sync_interval().await
                            && new_interval != current_interval_secs {
                                info!("Sync interval changed from {} to {} seconds", current_interval_secs, new_interval);
                                current_interval_secs = new_interval;
                                // Recreate the periodic sync timer with new interval
                                periodic_sync = interval(Duration::from_secs(new_interval));
                                periodic_sync.tick().await; // Skip initial tick
                            }
                    }
                }
            }

            info!("Background sync engine shutting down");
            self.queue.close();
            drop(self.command_rx);
            dials.abort_all();
            requests.shutdown().await;
            dials.shutdown().await;
            self.transport_manager.stop_all_servers().await
        }
        .instrument(info_span!("background_sync"))
        .await
    }

    /// Handle a single command from the frontend
    async fn handle_command(
        &mut self,
        command: SyncCommand,
        dials: &mut JoinSet<()>,
        requests: &mut JoinSet<()>,
    ) {
        match command {
            SyncCommand::SyncWithPeer { peer } => {
                if let Err(e) = self.sync_with_peer(&peer).await {
                    // Log sync failure but don't crash the background engine
                    tracing::error!("Failed to sync with peer {peer}: {e}");
                }
            }

            SyncCommand::AddTransport {
                name,
                transport,
                response,
            } => {
                // Stop server on existing transport if running
                if let Some(old) = self.transport_manager.get_mut(&name)
                    && old.is_server_running()
                {
                    let _ = old.stop_server().await;
                }
                self.transport_manager.add(&name, Arc::from(transport));
                tracing::debug!("Added transport: {}", name);
                let _ = response.send(Ok(()));
            }

            SyncCommand::StartServer { name, response } => {
                let result = self.start_server(name.as_deref()).await;
                let _ = response.send(result);
            }

            SyncCommand::StopServer { name, response } => {
                let result = self.stop_server(name.as_deref()).await;
                let _ = response.send(result);
            }

            SyncCommand::GetServerAddress { name, response } => {
                let result = self.transport_manager.get_server_address(&name);
                let _ = response.send(result);
            }

            SyncCommand::GetAllServerAddresses { response } => {
                let addresses = self.transport_manager.get_all_server_addresses();
                let _ = response.send(Ok(addresses));
            }

            SyncCommand::ConnectToPeer {
                span,
                address,
                cancel,
                mut response,
            } => {
                if response.is_closed() || cancel.has_changed().is_err() {
                    return;
                }
                while let Some(result) = dials.try_join_next() {
                    if let Err(e) = result {
                        tracing::error!("Background sync dial task failed: {e}");
                    }
                }
                // Never wait for a slot on the command loop or spawn a waiter.
                let permit = match Self::try_admit_dial(&self.dial_budget) {
                    Ok(permit) => permit,
                    Err(error) => {
                        let _ = response.send(Err(error));
                        return;
                    }
                };

                // Served off the loop, for the same reason as SendRequest
                // below: a handshake is aimed at a peer this engine has never
                // reached, which is precisely the peer most likely not to be
                // there. Awaiting it inline hands the whole engine to a
                // stranger for a full connect deadline.
                match self.handshake_ctx(&address) {
                    Ok(ctx) => {
                        let attempt = conn::DialAttempt::shared(cancel);
                        #[cfg(any(test, feature = "testing"))]
                        crate::sync::dial_testing::record(&attempt);
                        let addr_info = address.clone();
                        dials.spawn(
                            async move {
                                let result = tokio::select! {
                                    // Check the race first: a dial whose race is
                                    // already over never starts, instead of
                                    // opening a connection it is about to drop.
                                    biased;
                                    () = attempt.abandoned() => {
                                        // Another address won the race: tear this
                                        // dial down instead of holding its socket,
                                        // buffers, and task to the deadline.
                                        debug!(
                                            address = ?addr_info,
                                            "Dial abandoned: another address won the race"
                                        );
                                        None
                                    }
                                    () = response.closed() => None,
                                    result = conn::run_handshake(ctx, address) => Some(result),
                                };
                                drop(permit);
                                if let Some(result) = result {
                                    let _ = response.send(result);
                                }
                            }
                            .instrument(span),
                        );
                    }
                    Err(e) => {
                        drop(permit);
                        let _ = response.send(Err(e));
                    }
                }
            }

            SyncCommand::SendRequest {
                span,
                address,
                request,
                recipient,
                mut response,
            } => {
                if response.is_closed() {
                    return;
                }
                while let Some(result) = requests.try_join_next() {
                    if let Err(e) = result {
                        tracing::error!("Background sync request task failed: {e}");
                    }
                }
                // Do not wait for capacity on the command loop: slow peers
                // must not prevent the engine from processing Shutdown.
                if requests.len() >= MAX_CONCURRENT_REQUESTS {
                    let _ = response.send(Err(SyncError::RequestOverloaded.into()));
                    return;
                }

                match self.transport_manager.handle_for_address(&address) {
                    Some(transport) => {
                        let instance = self.instance.clone();
                        let cache = self.settings_cache.clone();
                        let dial_budget = Arc::clone(&self.dial_budget);
                        requests.spawn(
                            async move {
                                debug!(address = ?address, "Sending sync request");
                                let send = async {
                                    match *request {
                                        SyncRequest::SendEntries(entries) => {
                                            let instance = instance
                                                .upgrade()
                                                .ok_or(SyncError::InstanceDropped)?;
                                            outbound::send_to_address(
                                                &instance,
                                                &cache,
                                                transport.as_ref(),
                                                &address,
                                                entries,
                                                recipient.as_ref(),
                                                || Self::try_admit_dial(&dial_budget),
                                            )
                                            .await
                                        }
                                        request => transport.send_request(&address, &request).await,
                                    }
                                };
                                tokio::select! {
                                    biased;
                                    () = response.closed() => {}
                                    result = send => {
                                        let _ = response.send(result);
                                    }
                                }
                            }
                            .instrument(span),
                        );
                    }
                    None => {
                        let _ =
                            response.send(Err(SyncError::NoTransportForAddress { address }.into()));
                    }
                }
            }

            SyncCommand::Flush { response } => {
                let _ = response.send(self.flush_queues().await);
            }
        }
    }

    /// Select among already-filtered outbound addresses. Protected sends keep
    /// the exact connection on which the expected recipient proved its key.
    async fn select_route(
        &self,
        addresses: &[Address],
        expected: &PublicKey,
        prove_recipient: bool,
        operation: &mut SyncOperation,
    ) -> Result<SelectedRoute> {
        let ((transport, channel), address, _) = super::route::race_routes(
            addresses,
            Some(expected),
            operation,
            |address| {
                let admitted = match Self::try_admit_dial(&self.dial_budget) {
                    Ok(permit) => Ok((permit, self.handshake_ctx(&address).ok()?)),
                    Err(error) => Err(error),
                };
                Some(async move {
                    let (_permit, ctx) = admitted?;
                    let transport = Arc::clone(&ctx.transport);
                    let (peer, channel) = if prove_recipient {
                        let instance = ctx.instance.upgrade().ok_or(SyncError::InstanceDropped)?;
                        let channel = outbound::connect_recipient(
                            transport.as_ref(),
                            &address,
                            instance.id(),
                            expected,
                        )
                        .await?;
                        (expected.clone(), Some(channel))
                    } else {
                        (conn::run_handshake(ctx, address).await?, None)
                    };
                    Ok(((transport, channel), peer))
                })
            },
            SyncError::InvalidAddress("No matching transport for any address".into()),
        )
        .await?;
        Ok(SelectedRoute {
            transport,
            address,
            channel,
        })
    }

    /// Attempt one batch. The queue owns deduplication and retry policy.
    #[tracing::instrument(skip_all, fields(peer = %peer, entry_count = entries.len()))]
    async fn send_to_peer(&self, peer: &PeerId, entries: Vec<Entry>) -> Result<()> {
        let mut operation = SyncOperation::new("send_entries");
        let span = operation.span();
        let result = async {
            // Get peer addresses from sync tree (extract and drop transaction before await)
            let addresses = {
                let sync_tree = self.get_sync_tree().await?;
                let txn = sync_tree.new_transaction().await?;
                PeerManager::new(&txn)
                    .outbound_addresses(peer.public_key())
                    .await?
            }; // Transaction is dropped here

            let instance = self.instance()?;
            let expected = peer.public_key();
            let proof = outbound::requires_recipient_proof(
                &instance,
                &self.settings_cache,
                &entries,
                Some(expected),
            )
            .await?;
            let route = self
                .select_route(&addresses, expected, proof, &mut operation)
                .await?;
            let count = entries.len();
            let response = outbound::send_entries(
                &instance,
                &self.settings_cache,
                route.transport.as_ref(),
                &route.address,
                entries,
                route.channel.as_ref(),
            )
            .await?;

            outbound::validate_send_entries_receipt(response, count)
        }
        .instrument(span)
        .await;
        operation.finish(&result);
        result
    }

    async fn process_queue(&self) {
        self.process_queue_round(&self.queue, None, MAX_BATCHES_PER_TICK)
            .await;
    }

    async fn process_retry_queue(&self) {
        let now_ms = self
            .instance()
            .map(|i| i.clock().now_millis())
            .unwrap_or(u64::MAX);
        self.process_queue_round(&self.retry_queue, Some(now_ms), MAX_BATCHES_PER_TICK)
            .await;
    }

    /// Give each group at most one turn, skipping groups still in backoff
    /// without using up a batch slot. Returns the number of IDs kept for retry;
    /// discarded IDs are accounted for separately, even across ticks.
    async fn process_queue_round(
        &self,
        source: &SyncQueue,
        now_ms: Option<u64>,
        max_batches: usize,
    ) -> usize {
        let mut batches = 0;
        let mut retrying = 0;
        for _ in 0..source.group_count() {
            if batches == max_batches {
                break;
            }
            let Some(batch) = source.front_batch(now_ms) else {
                break;
            };
            if batch.ids.is_empty() {
                source.advance(&[]);
                continue;
            }
            batches += 1;
            retrying += self.process_queue_batch(source, batch).await;
        }
        retrying
    }

    async fn process_queue_batch(&self, source: &SyncQueue, batch: Group) -> usize {
        let Group { peer, tree, ids } = batch;
        let backend = match self.instance().and_then(|i| i.require_local_engine()) {
            Ok(backend) => backend,
            Err(error) => {
                tracing::warn!(%peer, %tree, %error, "Cannot load sync batch");
                source.record_discarded(ids.len());
                source.advance(&ids);
                return 0;
            }
        };
        let mut entries = Vec::new();
        let mut sending = Vec::new();
        let mut remaining = MAX_BATCH_BYTES;
        let mut consumed = 0;
        for pending in &ids {
            let id = &pending.id;
            // A duplicate new offer must not bypass a pending retry's backoff.
            if pending.attempts == 0 && self.retry_queue.contains(&peer, &tree, id) {
                consumed += 1;
                continue;
            }
            let loaded = backend
                .get_bounded(id, remaining)
                .await
                .and_then(|(entry, _)| {
                    let size = entry.bounded_canonical_len(remaining).ok_or(
                        BackendError::EntryTooLarge {
                            max_bytes: remaining,
                        },
                    )?;
                    if entry.id_ref() != id || entry.root().unwrap_or_else(|| id.clone()) != tree {
                        return Err(SyncError::InvalidEntry(format!(
                            "queued entry {id} does not match its ID or database {tree}"
                        ))
                        .into());
                    }
                    Ok((entry, size))
                });
            match loaded {
                Ok((entry, size)) => {
                    entries.push(entry);
                    sending.push(pending);
                    remaining -= size;
                }
                Err(Error::Backend(error))
                    if !entries.is_empty()
                        && matches!(*error, BackendError::EntryTooLarge { .. }) =>
                {
                    // Leave this ID at the head of its group for a fresh budget.
                    break;
                }
                Err(error) => {
                    tracing::warn!(%peer, %tree, %id, %error, "Discarding queued sync entry");
                    source.record_discarded(1);
                }
            }
            consumed += 1;
        }

        let result = if entries.is_empty() {
            Ok(())
        } else {
            self.send_to_peer(&peer, entries).await
        };
        source.advance(&ids[..consumed]);
        let Err(error) = result else {
            return 0;
        };
        tracing::warn!(%peer, %tree, %error, "Queued sync send failed");
        let retryable = error.is_network_error()
            || matches!(&error, Error::Sync(e) if matches!(**e, SyncError::RequestOverloaded));
        let now_ms = self.instance().map(|i| i.clock().now_millis()).unwrap_or(0);
        let mut retrying = 0;
        for pending in sending {
            let attempts = pending.attempts + 1;
            if retryable && attempts < MAX_SEND_ATTEMPTS {
                let backoff_ms = 2u64.pow(attempts.min(6)) * 1000;
                if self.retry_queue.push(
                    &peer,
                    &tree,
                    PendingId {
                        id: pending.id.clone(),
                        attempts,
                        ready_at_ms: now_ms.saturating_add(backoff_ms),
                    },
                ) {
                    retrying += 1;
                }
            } else {
                source.record_discarded(1);
            }
        }
        retrying
    }

    async fn flush_queues(&self) -> FlushReport {
        // Snapshot both queues once. Try old failures first (ignoring backoff),
        // and never reattempt work rescheduled by this flush.
        let mut queued = self.queue.snapshot();
        let mut retries = self.retry_queue.snapshot();
        queued.remove_retried_from_snapshot(&mut retries);
        let mut retrying = 0usize;
        let mut discarded = 0usize;
        for source in [&retries, &queued] {
            while source.group_count() != 0 {
                retrying += self.process_queue_round(source, None, usize::MAX).await;
            }
            discarded = discarded.saturating_add(source.take_discarded());
        }
        discarded = discarded.saturating_add(self.retry_queue.take_discarded());
        FlushReport {
            queue: Arc::clone(&self.queue),
            discarded,
            retrying,
        }
    }

    /// Perform periodic sync with all active peers
    async fn periodic_sync_all_peers(&self) {
        // Periodic sync triggered

        // Get all peers from sync tree
        let peers = match self.get_sync_tree().await {
            Ok(sync_tree) => match sync_tree.new_transaction().await {
                Ok(txn) => match PeerManager::new(&txn).list_peers().await {
                    Ok(peers) => {
                        // Extract peer list and drop the operation before awaiting
                        peers
                    }
                    Err(_) => {
                        // Skip sync if we can't list peers
                        return;
                    }
                },
                Err(_) => {
                    // Skip sync if we can't create transaction
                    return;
                }
            },
            Err(_) => {
                // Skip sync if we can't get sync tree
                return;
            }
        };

        // Sync peers concurrently (the transaction is dropped, so no Send
        // issues). A round is I/O-bound and dominated by peers that are down:
        // done serially, one unreachable peer delays every peer behind it by a
        // full connect timeout, so the round degrades with the number of dead
        // peers rather than with the work there is to do. Concurrently, a round
        // costs about as long as its slowest peer.
        //
        // Bounded so a large peer set can't open an unbounded number of
        // connections at once. These futures are polled on this task rather
        // than spawned, so they need no `Send`/`'static` bounds.
        use futures_util::stream::StreamExt;
        futures_util::stream::iter(
            peers
                .into_iter()
                .filter(|p| p.status == PeerStatus::Active)
                .map(|peer_info| async move {
                    if let Err(e) = self.sync_with_peer(&peer_info.id).await {
                        // Log individual peer sync failure but continue with others
                        tracing::error!("Periodic sync failed with {}: {e}", peer_info.id);
                    }
                }),
        )
        .buffer_unordered(MAX_CONCURRENT_PEER_SYNCS)
        .collect::<()>()
        .await;
    }

    /// Sync with a specific peer (bidirectional)
    #[tracing::instrument(skip_all, fields(peer = %peer_id))]
    async fn sync_with_peer(&self, peer_id: &PeerId) -> Result<()> {
        let mut operation = SyncOperation::new("sync_peer");
        let span = operation.span();
        let result = async {
            info!(peer = %peer_id, "Starting peer synchronization");

            // Get peer addresses and tree list from sync tree (extract and
            // drop transaction before any network I/O).
            let (addresses, sync_trees) = {
                let sync_tree = self.get_sync_tree().await?;
                let txn = sync_tree.new_transaction().await?;
                let peer_manager = PeerManager::new(&txn);

                let addresses = peer_manager
                    .outbound_addresses(peer_id.public_key())
                    .await?;

                // Find all trees that sync with this peer from sync tree
                let sync_trees = peer_manager.get_peer_trees(peer_id.public_key()).await?;

                (addresses, sync_trees)
            }; // Transaction is dropped here

            if sync_trees.is_empty() {
                debug!(peer = %peer_id, "No trees configured for sync with peer");
                return Ok(()); // No trees to sync
            }

            // Race bounded handshakes to select one route. Other successful
            // handshakes may finish registration, but only the selected route
            // continues into the tree exchange.
            let address = self
                .select_route(&addresses, peer_id.public_key(), false, &mut operation)
                .await?
                .address;

            info!(peer = %peer_id, tree_count = sync_trees.len(), "Synchronizing trees with peer");

            let synced_any = self
                .sync_peer_trees(peer_id, &address, &sync_trees, &mut operation)
                .await;

            // A round that moved at least one tree is the peer answering, which
            // is the fact `SyncStatus.last_sync` reports. A round in which every
            // tree failed is not, even though the walk itself returns `Ok`.
            if synced_any && let Ok(instance) = self.instance() {
                self.peer_state
                    .record_success(peer_id, instance.clock().now_millis());
            }

            info!(peer = %peer_id, "Completed peer synchronization");
            Ok(())
        }
        .instrument(span)
        .await;
        operation.finish(&result);
        result
    }

    async fn sync_peer_trees(
        &self,
        peer_id: &PeerId,
        address: &Address,
        trees: &[ID],
        operation: &mut SyncOperation,
    ) -> bool {
        let mut synced_any = false;
        for (index, tree_id) in trees.iter().enumerate() {
            let result = self.sync_tree_with_peer(peer_id, tree_id, address).await;
            operation.tree_result(&result);
            let Err(e) = result else {
                synced_any = true;
                continue;
            };
            tracing::error!("Failed to sync tree {tree_id} with peer {peer_id}: {e}");

            // Stop paying per-tree deadlines once the peer stops answering.
            // A tree-local rejection (including an oversized response) does
            // not tell us anything about the remaining trees.
            if e.is_network_error() {
                debug!(
                    peer = %peer_id,
                    skipped = trees.len() - index - 1,
                    "Peer stopped answering; ending the tree walk"
                );
                break;
            }
        }
        synced_any
    }

    /// Sync a specific tree with a peer using smart duplicate prevention.
    ///
    /// This method implements Eidetica's core synchronization algorithm based on
    /// Merkle-CRDT tip comparison. It eliminates duplicate sends by understanding
    /// the semantic state of both peers' trees.
    ///
    /// # Algorithm
    ///
    /// 1. **Tip Exchange**: Get local tips and request peer's tips
    /// 2. **Gap Analysis**: Compare tips to identify missing entries on both sides
    /// 3. **Smart Transfer**: Only send/receive entries that are genuinely missing
    /// 4. **DAG Completion**: Include all necessary ancestor entries
    ///
    /// # Benefits
    ///
    /// - **No duplicates**: Tips comparison guarantees no redundant network transfers
    /// - **Complete data**: DAG traversal ensures all dependencies are satisfied
    /// - **Bidirectional**: Both peers sync simultaneously for efficiency
    /// - **Self-correcting**: Any missed entries are caught in subsequent syncs
    ///
    /// # Performance
    ///
    /// - **O(tip_count)** network requests for discovery
    /// - **O(missing_entries)** data transfer (optimal)
    /// - **Stateless**: No persistent tracking of individual sends needed
    async fn sync_tree_with_peer(
        &self,
        peer_id: &PeerId,
        tree_id: &ID,
        address: &Address,
    ) -> Result<()> {
        super::dependencies::acquire(
            &self.instance()?,
            &self.get_sync_tree().await?,
            tree_id,
            None,
            |tree, path, bounds| async move {
                self.sync_one_tree_with_peer(peer_id, &tree, address, &path, bounds.as_ref())
                    .await
            },
        )
        .await
    }

    async fn sync_one_tree_with_peer(
        &self,
        peer_id: &PeerId,
        tree_id: &ID,
        address: &Address,
        dependency_path: &[ID],
        bounds: Option<&super::protocol::SyncBounds>,
    ) -> Result<crate::database::VerifyReport> {
        async move {
            trace!(peer = %peer_id, tree = %tree_id, "Starting unified tree synchronization");

            // Get our tips for this tree (empty if tree doesn't exist)
            let instance = self.instance()?;
            let our_tips = instance
                .require_local_engine()?
                .verified_snapshot(tree_id)
                .await
                .map_err(|e| SyncError::BackendError(format!("Failed to get local tips: {e}")))?;

            // Get our device public key for automatic peer tracking
            let our_device_pubkey = Some(instance.id());

            debug!(peer = %peer_id, tree = %tree_id, our_tips = our_tips.len(), "Sending sync tree request");

            // Send unified sync request, signed so the peer can authorize the pull
            let auth = SyncRequestAuth::try_sign_bounded(
                instance.signing_key()?,
                peer_id.public_key(),
                tree_id,
                &our_tips,
                dependency_path,
                bounds,
                instance.clock().now_millis(),
            )?;
            let request = SyncRequest::SyncTree(SyncTreeRequest {
                tree_id: tree_id.clone(),
                our_tips,
                peer_pubkey: our_device_pubkey,
                requesting_key: None,
                requesting_key_name: None,
                requested_permission: None,
                metadata: None,
                auth: Some(auth),
                dependency_path: dependency_path.to_vec(),
                bounds: bounds.cloned(),
            });

            let response = self.transport_manager.send_request(address, &request).await?;

            let report = match response {
                SyncResponse::Bootstrap(bootstrap_response) => {
                    info!(peer = %peer_id, tree = %tree_id, entry_count = bootstrap_response.all_entries.len() + 1, "Received bootstrap response");
                    self.handle_bootstrap_response(tree_id, bootstrap_response).await?
                }
                SyncResponse::Incremental(incremental_response) => {
                    validate_incremental_response_tree(tree_id, &incremental_response)?;
                    debug!(peer = %peer_id, tree = %tree_id,
                           their_tips = incremental_response.their_tips.len(),
                           missing_count = incremental_response.missing_entries.len(),
                           "Received incremental sync response");
                    self.handle_incremental_response(incremental_response).await?
                }
                SyncResponse::Error(msg) => {
                    return Err(SyncError::SyncProtocolError(format!("Sync error: {msg}")).into());
                }
                _ => {
                    return Err(SyncError::UnexpectedResponse {
                        expected: "Bootstrap or Incremental",
                        actual: format!("{response:?}"),
                    }.into());
                }
            };

            // Ingest verifies nonempty batches. No-op exchanges must also
            // discover and settle locally present but Unverified proofs.
            let mut retry = Database::open(&instance, tree_id).await?.verify().await?;
            retry.verified += report.verified;
            retry.failed += report.failed;
            trace!(peer = %peer_id, tree = %tree_id, "Completed unified tree synchronization");
            Ok(retry)
        }
        .instrument(info_span!("sync_tree", peer = %peer_id, tree = %tree_id))
        .await
    }

    /// Check peer connections and attempt reconnection
    async fn check_peer_connections(&mut self) {
        // For now, this is a placeholder
        // In the future, we could implement connection health checks
        // and automatic reconnection logic here
    }

    /// Start the sync server on specified or all transports
    async fn start_server(&mut self, name: Option<&str>) -> Result<()> {
        // Create a sync handler with instance access and sync tree ID
        let handler = Arc::new(SyncHandlerImpl::new(
            self.instance()?,
            self.sync_tree_id.clone(),
        ));

        match name {
            Some(name) => {
                // Start server on specific transport
                self.transport_manager.start_server(name, handler).await?;
                tracing::info!("Sync server started for transport {name}");
            }
            None => {
                // Start servers on all transports
                self.transport_manager.start_all_servers(handler).await?;
                tracing::info!("Sync servers started for all transports");
            }
        }

        Ok(())
    }

    /// Stop the sync server on specified or all transports
    async fn stop_server(&mut self, name: Option<&str>) -> Result<()> {
        match name {
            Some(name) => {
                self.transport_manager.stop_server(name).await?;
                tracing::info!("Sync server stopped for transport {name}");
            }
            None => {
                self.transport_manager.stop_all_servers().await?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::periodic_tests::LocalPeer;
    use super::*;
    use crate::{
        NewAccount,
        auth::{
            AuthKey, Permission,
            crypto::{PrivateKey, create_challenge_response},
        },
        backend::database::InMemory,
        crdt::Doc,
        sync::{
            Sync,
            error::TimeoutPhase,
            handler::SyncHandler,
            protocol::{HandshakeResponse, PROTOCOL_VERSION},
            transports::AuthenticatedSyncConnection,
        },
    };
    use std::{net::TcpListener, sync::Mutex};
    use tokio::time::timeout;

    const LIFECYCLE_TIMEOUT: Duration = Duration::from_secs(5);

    const SEND_DEADLINE: Duration = Duration::from_secs(30);

    struct StalledTransport {
        started: mpsc::UnboundedSender<oneshot::Receiver<()>>,
        key: PrivateKey,
        listener: Mutex<Option<TcpListener>>,
    }
    type StartedRequests = mpsc::UnboundedReceiver<oneshot::Receiver<()>>;

    impl StalledTransport {
        async fn stall<T>(&self) -> Result<T> {
            let (_in_flight, dropped) = oneshot::channel();
            self.started.send(dropped).unwrap();
            tokio::time::sleep(SEND_DEADLINE).await;
            Err(SyncError::Network("test send deadline elapsed".into()).into())
        }
    }

    #[async_trait::async_trait]
    impl SyncTransport for StalledTransport {
        fn transport_type(&self) -> &'static str {
            "lifecycle-test"
        }

        fn can_handle_address(&self, address: &Address) -> bool {
            address.transport_type == self.transport_type()
        }

        async fn send_request(
            &self,
            address: &Address,
            request: &SyncRequest,
        ) -> Result<SyncResponse> {
            match request {
                SyncRequest::Handshake(request) if address.address != "stalled-dial" => {
                    return Ok(SyncResponse::Handshake(HandshakeResponse {
                        device_id: self.key.public_key(),
                        public_key: self.key.public_key(),
                        display_name: None,
                        protocol_version: PROTOCOL_VERSION,
                        challenge_response: create_challenge_response(
                            &request.challenge,
                            &self.key,
                        ),
                        new_challenge: Vec::new(),
                        available_trees: Vec::new(),
                    }));
                }
                SyncRequest::Handshake(_)
                | SyncRequest::SendEntries(_)
                | SyncRequest::SyncTree(_) => {}
                other => panic!("unexpected lifecycle request: {other:?}"),
            }
            self.stall().await
        }

        async fn connect_authenticated(
            &self,
            _: &Address,
            _: &PublicKey,
        ) -> Result<Option<Box<dyn AuthenticatedSyncConnection>>> {
            self.stall().await
        }

        async fn start_server(&self, _: Arc<dyn SyncHandler>) -> Result<()> {
            *self.listener.lock().unwrap() = Some(TcpListener::bind("127.0.0.1:0").unwrap());
            Ok(())
        }

        async fn stop_server(&self) -> Result<()> {
            assert!(self.listener.lock().unwrap().take().is_some());
            Ok(())
        }

        fn is_server_running(&self) -> bool {
            self.listener.lock().unwrap().is_some()
        }

        fn get_server_address(&self) -> Result<String> {
            Ok(self
                .listener
                .lock()
                .unwrap()
                .as_ref()
                .ok_or(SyncError::ServerNotRunning)?
                .local_addr()
                .unwrap()
                .to_string())
        }
    }

    async fn start_stalled_engine() -> Result<(Instance, Sync, PublicKey, StartedRequests)> {
        let (instance, _) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
                .await?;
        let sync = Sync::new(instance.clone()).await?;
        let (started, requests) = mpsc::unbounded_channel();
        let key = PrivateKey::generate();
        let peer = key.public_key();
        sync.add_transport(
            "stalled",
            Box::new(StalledTransport {
                started,
                key,
                listener: Mutex::new(None),
            }),
        )
        .await?;
        sync.register_peer(&peer, None).await?;
        sync.add_peer_address(&peer, Address::new("lifecycle-test", "stalled"))
            .await?;
        Ok((instance, sync, peer, requests))
    }

    async fn reverse_send(sync: &Sync) -> oneshot::Receiver<Result<SyncResponse>> {
        let (response, receiver) = oneshot::channel();
        timeout(
            LIFECYCLE_TIMEOUT,
            sync.background_tx
                .get()
                .unwrap()
                .send(SyncCommand::SendRequest {
                    span: tracing::Span::none(),
                    address: Address::new("lifecycle-test", "stalled"),
                    request: Box::new(SyncRequest::SendEntries(Vec::new())),
                    recipient: None,
                    response,
                }),
        )
        .await
        .expect("engine stopped receiving commands")
        .unwrap();
        receiver
    }

    async fn entered(started: &mut StartedRequests) -> oneshot::Receiver<()> {
        timeout(LIFECYCLE_TIMEOUT, started.recv())
            .await
            .expect("sync request did not reach transport")
            .unwrap()
    }

    async fn stalled_dial(
        sync: &Sync,
    ) -> (watch::Sender<()>, oneshot::Receiver<Result<PublicKey>>) {
        let (race, cancel) = watch::channel(());
        let (response, caller) = oneshot::channel();
        timeout(
            LIFECYCLE_TIMEOUT,
            sync.background_tx
                .get()
                .unwrap()
                .send(SyncCommand::ConnectToPeer {
                    span: tracing::Span::none(),
                    address: Address::new("lifecycle-test", "stalled-dial"),
                    cancel,
                    response,
                }),
        )
        .await
        .expect("engine stopped receiving commands")
        .unwrap();
        (race, caller)
    }

    async fn dial_stopped(transport: oneshot::Receiver<()>) {
        assert!(
            timeout(LIFECYCLE_TIMEOUT, transport)
                .await
                .expect("dial did not release its transport I/O")
                .is_err()
        );
    }

    #[tokio::test]
    async fn foreground_and_background_dials_share_capacity() -> Result<()> {
        let mut local = LocalPeer::new().await?;
        let engine = &mut local.engine;
        let (started, mut entered_transport) = mpsc::unbounded_channel();
        let key = PrivateKey::generate();
        let peer = key.public_key();
        engine.transport_manager.add(
            "stalled",
            Arc::new(StalledTransport {
                started,
                key,
                listener: Mutex::new(None),
            }),
        );
        let stalled = Address::new("lifecycle-test", "stalled-dial");
        let healthy = [Address::new("lifecycle-test", "healthy")];
        let mut dials = JoinSet::new();
        let mut requests = JoinSet::new();
        let mut active = Vec::new();
        for _ in 0..127 {
            let (race, cancel) = watch::channel(());
            let (response, caller) = oneshot::channel();
            engine
                .handle_command(
                    SyncCommand::ConnectToPeer {
                        span: tracing::Span::none(),
                        address: stalled.clone(),
                        cancel,
                        response,
                    },
                    &mut dials,
                    &mut requests,
                )
                .await;
            active.push((race, caller, entered(&mut entered_transport).await));
        }

        let proof_transport = {
            let mut proof_operation = SyncOperation::new("proof");
            let addresses = [stalled];
            let proof = engine.select_route(&addresses, &peer, true, &mut proof_operation);
            tokio::pin!(proof);
            let transport = tokio::select! {
                _ = &mut proof => panic!("recipient proof did not stall"),
                transport = entered(&mut entered_transport) => transport,
            };
            let mut operation = SyncOperation::new("periodic");
            let result = timeout(
                LIFECYCLE_TIMEOUT,
                engine.select_route(&healthy, &peer, false, &mut operation),
            )
            .await
            .expect("saturated route waited for capacity");
            assert!(
                matches!(result, Err(Error::Sync(e)) if matches!(*e, SyncError::RequestOverloaded)),
                "background route bypassed the shared dial budget"
            );
            transport
        };
        dial_stopped(proof_transport).await;

        let mut operation = SyncOperation::new("periodic");
        let route = timeout(
            LIFECYCLE_TIMEOUT,
            engine.select_route(&healthy, &peer, false, &mut operation),
        )
        .await
        .expect("route did not recover after proof cancellation")?;
        assert_eq!(route.address, healthy[0]);
        dials.shutdown().await;
        Ok(())
    }

    async fn dispatch_send(
        engine: &mut BackgroundSync,
        dials: &mut JoinSet<()>,
        requests: &mut JoinSet<()>,
        address: Address,
        entries: Vec<Entry>,
        recipient: Option<PublicKey>,
    ) -> oneshot::Receiver<Result<SyncResponse>> {
        let (response, caller) = oneshot::channel();
        engine
            .handle_command(
                SyncCommand::SendRequest {
                    span: tracing::Span::none(),
                    address,
                    request: Box::new(SyncRequest::SendEntries(entries)),
                    recipient,
                    response,
                },
                dials,
                requests,
            )
            .await;
        caller
    }

    #[tokio::test]
    async fn direct_and_reverse_sends_share_route_dial_capacity() -> Result<()> {
        let mut local = LocalPeer::new().await?;
        let engine = &mut local.engine;
        let (started, mut entered_transport) = mpsc::unbounded_channel();
        let key = PrivateKey::generate();
        let peer = key.public_key();
        engine.transport_manager.add(
            "stalled",
            Arc::new(StalledTransport {
                started,
                key,
                listener: Mutex::new(None),
            }),
        );

        let instance = engine.instance()?;
        let db = Database::create(&instance, instance.signing_key()?.clone(), Doc::new()).await?;
        let tx = db.new_transaction().await?;
        tx.get_settings()?
            .set_auth_key(&peer, AuthKey::active(None, Permission::Read))
            .await?;
        tx.commit().await?;
        let protected = db.get_all_entries().await?;
        assert!(!protected.is_empty());

        // Leave just one slot to exercise contention without stalling 127 tasks.
        let _reserved = engine
            .dial_budget
            .clone()
            .try_acquire_many_owned(u32::try_from(MAX_CONCURRENT_DIALS - 1).unwrap())
            .unwrap();
        let stalled = Address::new("lifecycle-test", "stalled-dial");
        let healthy = [Address::new("lifecycle-test", "healthy")];
        let mut dials = JoinSet::new();
        let mut requests = JoinSet::new();
        let (_race, cancel) = watch::channel(());
        let (response, dial_caller) = oneshot::channel();
        engine
            .handle_command(
                SyncCommand::ConnectToPeer {
                    span: tracing::Span::none(),
                    address: stalled.clone(),
                    cancel,
                    response,
                },
                &mut dials,
                &mut requests,
            )
            .await;
        let dial = entered(&mut entered_transport).await;
        for (entries, recipient) in [(Vec::new(), None), (protected.clone(), Some(peer.clone()))] {
            let caller = dispatch_send(
                engine,
                &mut dials,
                &mut requests,
                stalled.clone(),
                entries,
                recipient,
            )
            .await;
            tokio::select! {
                result = timeout(LIFECYCLE_TIMEOUT, caller) => assert!(
                    matches!(result.unwrap().unwrap(), Err(Error::Sync(e)) if matches!(*e, SyncError::RequestOverloaded))
                ),
                _ = entered(&mut entered_transport) => panic!("saturated send reached transport"),
            }
        }
        drop(dial_caller);
        dial_stopped(dial).await;

        let mut operation = SyncOperation::new("periodic");
        for (entries, recipient) in [(Vec::new(), None), (protected, Some(peer.clone()))] {
            let caller = dispatch_send(
                engine,
                &mut dials,
                &mut requests,
                stalled.clone(),
                entries,
                recipient,
            )
            .await;
            let transport = entered(&mut entered_transport).await;
            let result = timeout(
                LIFECYCLE_TIMEOUT,
                engine.select_route(&healthy, &peer, false, &mut operation),
            )
            .await
            .expect("saturated route waited for capacity");
            assert!(
                matches!(result, Err(Error::Sync(e)) if matches!(*e, SyncError::RequestOverloaded)),
                "background route bypassed the send's dial permit"
            );
            drop(caller);
            dial_stopped(transport).await;
            assert_eq!(engine.dial_budget.available_permits(), 1);
        }

        // This address completes its handshake but stalls the entry transfer.
        let caller = dispatch_send(
            engine,
            &mut dials,
            &mut requests,
            healthy[0].clone(),
            Vec::new(),
            None,
        )
        .await;
        let transfer = entered(&mut entered_transport).await;
        let route = timeout(
            LIFECYCLE_TIMEOUT,
            engine.select_route(&healthy, &peer, false, &mut operation),
        )
        .await
        .expect("route did not complete while the entry transfer was in flight")?;
        assert_eq!(route.address, healthy[0]);
        drop(caller);
        dial_stopped(transfer).await;
        requests.shutdown().await;
        Ok(())
    }

    #[tokio::test]
    async fn shutdown_joins_and_cancels_bounded_foreground_dials() -> Result<()> {
        let (_instance, sync, peer, mut started) = start_stalled_engine().await?;
        let mut active = Vec::new();
        for _ in 0..128 {
            let (race, caller) = stalled_dial(&sync).await;
            active.push((race, caller, entered(&mut started).await));
        }

        assert!(
            timeout(LIFECYCLE_TIMEOUT, sync.get_all_server_addresses())
                .await
                .expect("saturated dials blocked the engine")?
                .is_empty()
        );
        let address = Address::new("lifecycle-test", "stalled");
        let extra = timeout(LIFECYCLE_TIMEOUT, sync.connect_to_peer(&address))
            .await
            .expect("saturated engine did not answer the dial");
        assert!(
            matches!(&extra, Err(Error::Sync(e)) if matches!(**e, SyncError::RequestOverloaded)),
            "expected dial overload, got {extra:?}"
        );

        let (race, caller, transport) = active.pop().unwrap();
        drop(caller);
        dial_stopped(transport).await;
        drop(race);

        // The first handshake takes the released slot and must free it on
        // completion for the next one, with all other dials still stalled.
        for _ in 0..2 {
            assert_eq!(
                timeout(LIFECYCLE_TIMEOUT, sync.connect_to_peer(&address))
                    .await
                    .expect("dial did not complete after capacity recovered")?,
                peer
            );
        }
        let (race, caller) = stalled_dial(&sync).await;
        active.push((race, caller, entered(&mut started).await));

        let (race, caller, transport) = active.pop().unwrap();
        drop(race);
        dial_stopped(transport).await;
        assert!(
            timeout(LIFECYCLE_TIMEOUT, caller)
                .await
                .expect("abandoned dial did not close its response")
                .is_err()
        );
        let (race, caller) = stalled_dial(&sync).await;
        active.push((race, caller, entered(&mut started).await));

        timeout(LIFECYCLE_TIMEOUT, sync.clone().shutdown())
            .await
            .expect("shutdown did not join the engine")?;
        for (_race, mut caller, mut transport) in active {
            assert_eq!(
                caller.try_recv().unwrap_err(),
                oneshot::error::TryRecvError::Closed
            );
            assert_eq!(
                transport.try_recv().unwrap_err(),
                oneshot::error::TryRecvError::Closed
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn shutdown_joins_and_cancels_bounded_reverse_sends() -> Result<()> {
        let (_instance, sync, peer, mut started) = start_stalled_engine().await?;
        let address = Address::new("lifecycle-test", "stalled");
        let mut active = Vec::new();
        for _ in 0..16 {
            active.push((reverse_send(&sync).await, entered(&mut started).await));
        }
        let direct = timeout(LIFECYCLE_TIMEOUT, sync.send_entries([], &address))
            .await
            .expect("saturated engine did not answer the direct send");
        assert!(
            matches!(&direct, Err(Error::Sync(e)) if matches!(**e, SyncError::RequestOverloaded)),
            "expected overload, got {direct:?}"
        );
        let tree = timeout(
            LIFECYCLE_TIMEOUT,
            sync.sync_tree_with_peer(&peer, &ID::from_bytes(b"overload test")),
        )
        .await
        .expect("saturated engine did not answer the tree request");
        assert!(
            matches!(&tree, Err(Error::Sync(e)) if matches!(**e, SyncError::RequestOverloaded)),
            "expected overload, got {tree:?}"
        );
        assert_eq!(
            started.try_recv().unwrap_err(),
            mpsc::error::TryRecvError::Empty
        );

        let (caller, transport) = active.pop().unwrap();
        drop(caller);
        assert!(
            timeout(LIFECYCLE_TIMEOUT, transport)
                .await
                .expect("caller drop did not cancel transport I/O")
                .is_err()
        );
        active.push((reverse_send(&sync).await, entered(&mut started).await));

        timeout(LIFECYCLE_TIMEOUT, sync.clone().shutdown())
            .await
            .expect("Shutdown did not join the engine")?;
        assert!(sync.background_tx.get().unwrap().sender.is_closed());
        assert_eq!(
            started.try_recv().unwrap_err(),
            mpsc::error::TryRecvError::Disconnected
        );
        let closed = timeout(LIFECYCLE_TIMEOUT, sync.send_entries([], &address))
            .await
            .expect("closed engine did not answer");
        assert!(
            matches!(&closed, Err(Error::Sync(e)) if matches!(**e, SyncError::CommandSendError(_))),
            "expected closed command channel, got {closed:?}"
        );
        for (mut caller, mut transport) in active {
            assert_eq!(
                caller.try_recv().unwrap_err(),
                oneshot::error::TryRecvError::Closed
            );
            assert_eq!(
                transport.try_recv().unwrap_err(),
                oneshot::error::TryRecvError::Closed
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn dropping_last_command_sender_exits_engine_and_cancels_reverse_send() -> Result<()> {
        let (_instance, sync, _, mut started) = start_stalled_engine().await?;
        let mut caller = reverse_send(&sync).await;
        let mut transport = entered(&mut started).await;
        let join = sync
            .background_tx
            .get()
            .unwrap()
            .join
            .lock()
            .await
            .take()
            .unwrap();
        drop(sync);

        timeout(LIFECYCLE_TIMEOUT, join)
            .await
            .expect("closed command channel did not stop the engine")
            .expect("engine panicked")?;
        assert_eq!(
            caller.try_recv().unwrap_err(),
            oneshot::error::TryRecvError::Closed
        );
        assert_eq!(
            transport.try_recv().unwrap_err(),
            oneshot::error::TryRecvError::Closed
        );
        Ok(())
    }

    async fn enqueue_public_entry(instance: &Instance, sync: &Sync, peer: PublicKey) -> Result<()> {
        let db = Database::create(instance, instance.signing_key()?.clone(), Doc::new()).await?;
        let tx = db.new_transaction().await?;
        tx.get_settings()?
            .set_global_auth_key(AuthKey::active(None, Permission::Read))
            .await?;
        tx.commit().await?;
        sync.queue.enqueue(
            &PeerId::new(peer),
            db.root_id().clone(),
            db.root_id().clone(),
        )?;
        Ok(())
    }

    #[tokio::test]
    async fn shutdown_interrupts_queued_send_after_flush_waiter_drops() -> Result<()> {
        let (instance, sync, peer, mut started) = start_stalled_engine().await?;
        sync.accept_connections_on("stalled").await?;
        let listener = sync.get_server_address_for("stalled").await?;
        enqueue_public_entry(&instance, &sync, peer).await?;
        let transport = {
            let flush = sync.flush();
            tokio::pin!(flush);
            tokio::select! {
                result = &mut flush => panic!("flush finished before stalling: {result:?}"),
                transport = entered(&mut started) => transport,
            }
        }; // Drop the flush waiter, not the engine's queued send.
        assert!(
            sync.queue.is_empty(),
            "flush must have taken the queue snapshot"
        );
        assert_shutdown_cancels(&sync, transport, &listener).await
    }

    #[tokio::test]
    async fn shutdown_interrupts_periodic_queue_send() -> Result<()> {
        let (instance, sync, peer, mut started) = start_stalled_engine().await?;
        sync.accept_connections_on("stalled").await?;
        let listener = sync.get_server_address_for("stalled").await?;
        enqueue_public_entry(&instance, &sync, peer).await?;
        let transport = timeout(Duration::from_secs(15), started.recv())
            .await
            .expect("queue timer did not reach the transport")
            .unwrap();
        assert_shutdown_cancels(&sync, transport, &listener).await
    }

    async fn assert_shutdown_cancels(
        sync: &Sync,
        mut transport: oneshot::Receiver<()>,
        listener: &str,
    ) -> Result<()> {
        assert_eq!(
            transport.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        );
        assert!(
            TcpListener::bind(listener).is_err(),
            "listener was not running"
        );
        timeout(LIFECYCLE_TIMEOUT, sync.clone().shutdown())
            .await
            .expect("shutdown did not interrupt inline network work before the send deadline")?;
        assert_eq!(
            transport.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        );
        TcpListener::bind(listener).expect("shutdown did not release the listener");
        assert!(sync.background_tx.get().unwrap().sender.is_closed());
        Ok(())
    }

    /// The rule the tree walk applies to a failed tree: end the peer's round, or
    /// carry on to the trees behind it.
    fn ends_the_walk(err: SyncError) -> bool {
        Error::from(err).is_network_error()
    }

    /// The peer itself stopped answering, so every remaining tree would pay a
    /// full deadline to establish what this one just established.
    #[test]
    fn a_peer_that_stopped_answering_ends_the_walk() {
        assert!(ends_the_walk(SyncError::ConnectionFailed {
            address: "peer:8080".to_string(),
            reason: "connection refused".to_string(),
        }));
        assert!(ends_the_walk(SyncError::Timeout {
            address: "peer:8080".to_string(),
            phase: TimeoutPhase::Connect,
            elapsed: Duration::from_secs(10),
        }));
        assert!(ends_the_walk(SyncError::Network(
            "connection reset by peer".to_string()
        )));
    }

    /// A peer that connected and then went quiet is still a peer that stopped
    /// answering. The phase says whether it proved itself reachable, which is
    /// worth reporting, but it does not make the remaining trees worth
    /// attempting this round.
    #[test]
    fn a_peer_that_went_quiet_after_connecting_also_ends_the_walk() {
        assert!(ends_the_walk(SyncError::Timeout {
            address: "peer:8080".to_string(),
            phase: TimeoutPhase::Request,
            elapsed: Duration::from_secs(30),
        }));
    }

    /// The peer answered in every one of these: the failure is about the one
    /// tree, so the trees behind it are still worth attempting. Ending the walk
    /// on these would let a single misconfigured tree stall every tree
    /// registered behind it against a peer that is perfectly healthy.
    #[test]
    fn a_failure_about_one_tree_does_not_end_the_walk() {
        assert!(!ends_the_walk(SyncError::PermissionDenied(
            "key has no write access".to_string()
        )));
        assert!(!ends_the_walk(SyncError::AuthenticationFailed(
            "signature did not verify".to_string()
        )));
        assert!(!ends_the_walk(SyncError::UnexpectedResponse {
            expected: "SyncResponse",
            actual: "Error".to_string(),
        }));
        assert!(!ends_the_walk(SyncError::SyncProtocolError(
            "malformed tip set".to_string()
        )));
    }
}
