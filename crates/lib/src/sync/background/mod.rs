//! Background sync engine implementation.
//!
//! This module provides the BackgroundSync struct that handles all sync operations
//! in a single background thread, removing circular dependency issues and providing
//! automatic retry, periodic sync, and reconnection handling.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use tokio::{
    sync::{mpsc, oneshot},
    task::{JoinHandle, JoinSet},
    time::interval,
};
use tracing::{Instrument, debug, info, info_span, trace};

use super::{
    error::SyncError,
    handler::SyncHandlerImpl,
    operation::SyncOperation,
    outbound,
    peer_manager::PeerManager,
    peer_state::PeerStates,
    peer_types::{Address, PeerId, PeerStatus},
    protocol::{SyncRequest, SyncRequestAuth, SyncResponse, SyncTreeRequest},
    queue::SyncQueue,
    transport_manager::TransportManager,
    transports::SyncTransport,
};
use crate::{
    Database, Error, Instance, Result, WeakInstance,
    auth::crypto::PublicKey,
    entry::{Entry, ID},
    store::DocStore,
};

pub(crate) mod conn;

#[cfg(test)]
mod periodic_tests;

/// Commands that can be sent to the background sync engine
#[allow(clippy::large_enum_variant)]
pub enum SyncCommand {
    /// Send entries to a specific peer
    SendEntries { peer: PeerId, entries: Vec<Entry> },
    /// Trigger immediate sync with a peer
    SyncWithPeer { peer: PeerId },
    /// Shutdown the background engine
    Shutdown,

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
        response: oneshot::Sender<Result<()>>,
    },
}

// Manual Debug impl required because:
// - `Box<dyn SyncTransport>` doesn't implement Debug (trait object)
// - `oneshot::Sender` doesn't implement Debug (channel internals)
// - Transports may contain secrets (e.g., Iroh's cryptographic keys)
// This impl provides safe, useful debug output for logging.
impl std::fmt::Debug for SyncCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SendEntries { peer, entries } => f
                .debug_struct("SendEntries")
                .field("peer", peer)
                .field("entries_count", &entries.len())
                .finish(),
            Self::SyncWithPeer { peer } => {
                f.debug_struct("SyncWithPeer").field("peer", peer).finish()
            }
            Self::Shutdown => write!(f, "Shutdown"),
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

/// Entry in the retry queue for failed sends
#[derive(Debug, Clone)]
struct RetryEntry {
    peer: PeerId,
    entries: Vec<Entry>,
    attempts: u32,
    /// Timestamp of last attempt in milliseconds since Unix epoch
    last_attempt_ms: u64,
}

/// Background sync engine that owns all sync state and handles operations
pub struct BackgroundSync {
    settings_cache: Arc<super::history::SettingsCache>,

    // Core components - owns everything
    pub(super) transport_manager: TransportManager,
    instance: WeakInstance,
    pub(super) sync_tree_id: ID,

    // Queue for entries pending synchronization (shared with Sync frontend)
    queue: Arc<SyncQueue>,

    // Per-peer liveness state (shared with Sync frontend, written only here)
    peer_state: Arc<PeerStates>,

    // Retry queue for failed sends
    retry_queue: Vec<RetryEntry>,

    // Communication
    command_rx: mpsc::Receiver<SyncCommand>,
}

/// How many peers may be synced at once, and so how many outbound connections a
/// periodic sync can hold open. Bounds a large peer set; well above the point
/// where the work stops being dominated by any single unreachable peer.
const MAX_CONCURRENT_PEER_SYNCS: usize = 16;
const MAX_CONCURRENT_REQUESTS: usize = 16;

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
    ) -> (mpsc::Sender<SyncCommand>, JoinHandle<Result<()>>) {
        let (tx, rx) = mpsc::channel(100);

        let background = Self {
            settings_cache: Arc::default(),
            transport_manager: TransportManager::new(),
            instance: instance.downgrade(),
            sync_tree_id,
            queue,
            peer_state,
            retry_queue: Vec::new(),
            command_rx: rx,
        };

        (tx, tokio::spawn(background.run()))
    }

    /// Upgrade the weak instance reference to a strong reference.
    pub(super) fn instance(&self) -> Result<Instance> {
        self.instance
            .upgrade()
            .ok_or_else(|| SyncError::InstanceDropped.into())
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
    async fn run(mut self) -> Result<()> {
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
                    // Handle commands from frontend
                    command = self.command_rx.recv() => {
                        match command {
                            None | Some(SyncCommand::Shutdown) => break,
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
                        self.process_queue().await;
                    }

                    // Periodic sync with all peers
                    _ = periodic_sync.tick() => {
                        self.periodic_sync_all_peers().await;
                    }

                    // Process retry queue
                    _ = retry_check.tick() => {
                        self.process_retry_queue().await;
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
            SyncCommand::SendEntries { peer, entries } => {
                if let Err(e) = self.send_to_peer(&peer, entries.clone()).await {
                    let now_ms = self.instance().map(|i| i.clock().now_millis()).unwrap_or(0);
                    self.add_to_retry_queue(peer, entries, e, now_ms);
                }
            }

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
                response,
            } => {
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
                                tokio::select! {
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
                                    }
                                    result = conn::run_handshake(ctx, address) => {
                                        let _ = response.send(result);
                                    }
                                }
                            }
                            .instrument(span),
                        );
                    }
                    Err(e) => {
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
                    let _ = response.send(Err(SyncError::CommandSendError(
                        "Too many in-flight sync requests".into(),
                    )
                    .into()));
                    return;
                }

                match self.transport_manager.handle_for_address(&address) {
                    Some(transport) => {
                        let instance = self.instance.clone();
                        let cache = self.settings_cache.clone();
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
                // Process retry queue first (old failures), then main queue (new entries)
                // This avoids double-trying entries that fail in process_queue
                let retry_failures = self.flush_retry_queue().await;
                let queue_failures = self.process_queue().await;

                // Report error if any failures occurred
                let result = match (retry_failures, queue_failures) {
                    (0, 0) => Ok(()),
                    (r, q) => Err(SyncError::Network(format!(
                        "Flush had failures: {r} from retry queue, {q} from new entries"
                    ))
                    .into()),
                };
                let _ = response.send(result);
            }

            SyncCommand::Shutdown => unreachable!("handled by the command loop"),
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
                let ctx = self.handshake_ctx(&address).ok()?;
                let transport = Arc::clone(&ctx.transport);
                Some(async move {
                    let (peer, channel) = if prove_recipient {
                        let channel =
                            outbound::connect_recipient(transport.as_ref(), &address, expected)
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

    /// Send specific entries to a peer without duplicate filtering.
    ///
    /// This method performs direct entry transmission and is used by:
    /// - `SendEntries` commands from the frontend (caller handles filtering)
    /// - `sync_tree_with_peer()` after smart duplicate prevention analysis
    ///
    /// # Design Note
    ///
    /// This method does NOT perform duplicate prevention - that responsibility
    /// lies with the caller. The background sync's smart duplicate prevention
    /// happens in `sync_tree_with_peer()` via tip comparison, while direct
    /// `SendEntries` commands trust the caller to send appropriate entries.
    ///
    /// # Error Handling
    ///
    /// Failed sends are automatically added to the retry queue with exponential backoff.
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
            let response = outbound::send_entries(
                &instance,
                &self.settings_cache,
                route.transport.as_ref(),
                &route.address,
                entries,
                route.channel.as_ref(),
            )
            .await?;

            match response {
                SyncResponse::Ack | SyncResponse::Count(_) => Ok(()),
                SyncResponse::Error(msg) => Err(SyncError::SyncProtocolError(format!(
                    "Peer {peer} returned error: {msg}"
                ))
                .into()),
                _ => Err(SyncError::UnexpectedResponse {
                    expected: "Ack or Count",
                    actual: format!("{response:?}"),
                }
                .into()),
            }
        }
        .instrument(span)
        .await;
        operation.finish(&result);
        result
    }

    /// Add failed send to retry queue
    fn add_to_retry_queue(&mut self, peer: PeerId, entries: Vec<Entry>, error: Error, now_ms: u64) {
        // Log send failure and add to retry queue
        tracing::warn!("Failed to send to {peer}: {error}. Adding to retry queue.");
        self.retry_queue.push(RetryEntry {
            peer,
            entries,
            attempts: 1,
            last_attempt_ms: now_ms,
        });
    }

    /// Process entries from the sync queue, batching by peer and database.
    ///
    /// Drains the queue and sends entries to each peer. Failed sends
    /// are added to the retry queue with exponential backoff.
    /// Returns the number of failed batches.
    async fn process_queue(&mut self) -> usize {
        let batches = self.queue.drain();
        if batches.is_empty() {
            return 0;
        }

        let instance = match self.instance() {
            Ok(i) => i,
            Err(e) => {
                tracing::warn!("Failed to get instance for queue processing: {e}");
                return batches.len(); // All batches failed
            }
        };

        let mut failures = 0;
        for (peer, entry_ids) in batches {
            // Fetch entries from backend
            let mut by_tree: BTreeMap<ID, Vec<Entry>> = BTreeMap::new();
            for (entry_id, _tree_id) in &entry_ids {
                match instance.backend().get(entry_id).await {
                    Ok(entry) => by_tree
                        .entry(entry.root().unwrap_or_else(|| entry.id()))
                        .or_default()
                        .push(entry),
                    Err(e) => {
                        tracing::warn!("Failed to fetch entry {entry_id} for peer {peer}: {e}");
                    }
                }
            }

            // A refused private tree must not hold up a public tree queued
            // for the same peer. Derive the root from the entry, not the queue hint.
            for entries in by_tree.into_values() {
                if let Err(e) = self.send_to_peer(&peer, entries.clone()).await {
                    let now_ms = instance.clock().now_millis();
                    self.add_to_retry_queue(peer.clone(), entries, e, now_ms);
                    failures += 1;
                }
            }
        }
        failures
    }

    /// Process retry queue with exponential backoff
    async fn process_retry_queue(&mut self) {
        let now_ms = self.instance().map(|i| i.clock().now_millis()).unwrap_or(0);
        let mut still_failed = Vec::new();

        // Take the retry queue to avoid borrowing issues
        let retry_queue = std::mem::take(&mut self.retry_queue);

        // Process entries that are ready for retry
        for mut entry in retry_queue {
            // Backoff in milliseconds: 2^attempts * 1000ms, max 64 seconds
            let backoff_ms = 2u64.pow(entry.attempts.min(6)) * 1000;
            let elapsed_ms = now_ms.saturating_sub(entry.last_attempt_ms);

            if elapsed_ms >= backoff_ms {
                // Try sending again
                if let Err(_e) = self.send_to_peer(&entry.peer, entry.entries.clone()).await {
                    entry.attempts += 1;
                    entry.last_attempt_ms = now_ms;

                    if entry.attempts < 10 {
                        // Max 10 attempts
                        still_failed.push(entry);
                    } else {
                        // Max retries exceeded - give up on this batch
                        tracing::error!("Giving up on sending to {} after 10 attempts", entry.peer);
                    }
                } else {
                    // Successfully retried after failure
                }
            } else {
                // Not ready for retry yet
                still_failed.push(entry);
            }
        }

        self.retry_queue = still_failed;
    }

    /// Flush retry queue immediately, ignoring backoff timers.
    /// Returns the number of entries that still failed after retry.
    async fn flush_retry_queue(&mut self) -> usize {
        let mut still_failed = Vec::new();
        let now_ms = self.instance().map(|i| i.clock().now_millis()).unwrap_or(0);

        // Take the retry queue to process
        let retry_queue = std::mem::take(&mut self.retry_queue);

        // Try sending each entry immediately (ignore backoff)
        for mut retry_entry in retry_queue {
            if let Err(_e) = self
                .send_to_peer(&retry_entry.peer, retry_entry.entries.clone())
                .await
            {
                retry_entry.attempts += 1;
                retry_entry.last_attempt_ms = now_ms;

                if retry_entry.attempts < 10 {
                    still_failed.push(retry_entry);
                } else {
                    tracing::error!(
                        "Giving up on sending to {} after 10 attempts",
                        retry_entry.peer
                    );
                }
            }
        }

        let failed_count = still_failed.len();
        self.retry_queue = still_failed;
        failed_count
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

            let tree_count = sync_trees.len();
            let mut synced_any = false;
            for (index, tree_id) in sync_trees.iter().enumerate() {
                let result = self.sync_tree_with_peer(peer_id, tree_id, &address).await;
                operation.tree_result(&result);
                let Err(e) = result else {
                    synced_any = true;
                    continue;
                };

                tracing::error!("Failed to sync tree {tree_id} with peer {peer_id}: {e}");

                // A failure that is about the peer rather than about this tree
                // ends the walk. Every remaining tree would fail the same way,
                // each paying a full deadline to establish what this one just
                // established, so a peer that is down costs one round trip
                // rather than one per tree registered against it.
                //
                // Any other failure is about this tree alone: the peer answered,
                // so the trees behind it are still worth attempting. Keeping
                // that distinction is what lets the walk stop early without a
                // single broken tree stalling every tree behind it.
                if e.is_network_error() {
                    debug!(
                        peer = %peer_id,
                        skipped = tree_count - index - 1,
                        "Peer stopped answering; ending the tree walk"
                    );
                    break;
                }
            }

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
                    self.handle_bootstrap_response(bootstrap_response).await?
                }
                SyncResponse::Incremental(incremental_response) => {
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
                tracing::info!("All sync servers stopped");
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        NewAccount,
        backend::database::InMemory,
        sync::{Sync, error::TimeoutPhase, handler::SyncHandler},
    };
    use tokio::time::timeout;

    const LIFECYCLE_TIMEOUT: Duration = Duration::from_secs(5);

    struct StalledTransport(mpsc::UnboundedSender<oneshot::Receiver<()>>);
    type StartedRequests = mpsc::UnboundedReceiver<oneshot::Receiver<()>>;

    #[async_trait::async_trait]
    impl SyncTransport for StalledTransport {
        fn transport_type(&self) -> &'static str {
            "lifecycle-test"
        }

        fn can_handle_address(&self, address: &Address) -> bool {
            address.transport_type == self.transport_type()
        }

        async fn send_request(&self, _: &Address, request: &SyncRequest) -> Result<SyncResponse> {
            assert!(matches!(request, SyncRequest::SendEntries(_)));
            let (_in_flight, dropped) = oneshot::channel();
            self.0.send(dropped).unwrap();
            std::future::pending().await
        }

        async fn start_server(&self, _: Arc<dyn SyncHandler>) -> Result<()> {
            unreachable!()
        }

        async fn stop_server(&self) -> Result<()> {
            unreachable!()
        }

        fn is_server_running(&self) -> bool {
            false
        }

        fn get_server_address(&self) -> Result<String> {
            Err(SyncError::ServerNotRunning.into())
        }
    }

    async fn start_stalled_engine() -> Result<(Instance, Sync, StartedRequests)> {
        let (instance, _) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
                .await?;
        let sync = Sync::new(instance.clone()).await?;
        let (started, requests) = mpsc::unbounded_channel();
        sync.add_transport("stalled", Box::new(StalledTransport(started)))
            .await?;
        Ok((instance, sync, requests))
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
            .expect("reverse send did not reach transport")
            .unwrap()
    }

    #[tokio::test]
    async fn shutdown_joins_and_cancels_bounded_reverse_sends() -> Result<()> {
        let (_instance, sync, mut started) = start_stalled_engine().await?;
        let mut active = Vec::new();
        for _ in 0..MAX_CONCURRENT_REQUESTS {
            active.push((reverse_send(&sync).await, entered(&mut started).await));
        }
        let overflow = timeout(LIFECYCLE_TIMEOUT, reverse_send(&sync).await)
            .await
            .expect("saturated engine did not answer")
            .unwrap();
        assert!(
            matches!(overflow, Err(Error::Sync(e)) if matches!(*e, SyncError::CommandSendError(_)))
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
        let (_instance, sync, mut started) = start_stalled_engine().await?;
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
