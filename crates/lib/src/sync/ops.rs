//! Core sync operations for the sync system.

use std::time::Duration;

use tokio::{
    sync::oneshot,
    time::{Instant, sleep_until},
};
use tracing::{Instrument, debug, info, warn};

use super::{
    Address, DatabaseTicket, PeerId, Sync, SyncError,
    account_sync_manager::AccountSyncManager,
    background::SyncCommand,
    operation::SyncOperation,
    peer_manager::{BlobProvider, BlobProviders, PeerManager},
    peer_types,
    protocol::{self, SyncRequest, SyncRequestAuth, SyncResponse, SyncTreeRequest},
};
use crate::{
    Database, Entry, Result,
    auth::Permission,
    auth::crypto::{PrivateKey, PublicKey},
    crdt::Doc,
    entry::ID,
};

use super::utils::collect_ancestors_to_send;

#[cfg(all(unix, feature = "service-read-v1"))]
type BlobAvailability = std::result::Result<Vec<bool>, (u32, crate::blob::BlobFetchAttempt)>;

impl Sync {
    // === Core Sync Methods ===

    /// Synchronize a specific tree with a peer using bidirectional sync.
    ///
    /// This is the main synchronization method that implements tip exchange
    /// and bidirectional entry transfer to keep trees in sync between peers.
    /// It performs both pull (fetch missing entries) and push (send our entries).
    ///
    /// # Arguments
    /// * `peer_pubkey` - The public key of the peer to sync with
    /// * `tree_id` - The ID of the tree to synchronize
    ///
    /// # Returns
    /// A Result indicating success or failure of the sync operation.
    pub async fn sync_tree_with_peer(&self, peer_pubkey: &PublicKey, tree_id: &ID) -> Result<()> {
        self.sync_tree_with_peer_as(peer_pubkey, tree_id, None)
            .await
    }

    /// Synchronize a tree with a peer, signing the request with `signing_key`.
    ///
    /// The peer authorizes the pull against the key that signed it, so this must
    /// be a key with read access on `tree_id`. `None` uses this instance's device
    /// key, which is right when the device itself holds the access (directly or
    /// through a delegated tree). A database that instead granted a *user* key —
    /// the usual outcome of bootstrapping with one — needs that key here.
    #[tracing::instrument(skip_all, fields(peer = %peer_pubkey, tree = %tree_id))]
    pub async fn sync_tree_with_peer_as(
        &self,
        peer_pubkey: &PublicKey,
        tree_id: &ID,
        signing_key: Option<&PrivateKey>,
    ) -> Result<()> {
        let mut operation = SyncOperation::new("sync_tree");
        let span = operation.span();

        let result = self
            .sync_tree_with_peer_as_in_operation(peer_pubkey, tree_id, signing_key, &mut operation)
            .instrument(span)
            .await;
        operation.finish(&result);
        result
    }

    /// Continue a caller-owned diagnostic operation through route selection.
    pub(super) async fn sync_tree_with_peer_as_in_operation(
        &self,
        peer_pubkey: &PublicKey,
        tree_id: &ID,
        signing_key: Option<&PrivateKey>,
        operation: &mut SyncOperation,
    ) -> Result<()> {
        let addresses = self.peer_addresses(peer_pubkey).await?;
        self.with_selected_address(&addresses, peer_pubkey, operation, |address| async move {
            self.sync_tree_with_peer_at(&address, peer_pubkey, tree_id, signing_key, None)
                .await
        })
        .await
    }

    /// Pull a selected historical snapshot and its required delegated proofs.
    ///
    /// Later removal does not erase historical read entitlement. The peer
    /// proves authority locally and never sends newer descendants or siblings.
    /// This is a pull only; independently authorized full replicas still use
    /// [`Self::sync_tree_with_peer_as`]. Partial progress is returned through
    /// [`SyncError::PartialSync`], and received Unverified data stays available
    /// through the existing [`Database::allow_unverified`] opt-in.
    pub async fn sync_tree_snapshot_with_peer_as(
        &self,
        peer_pubkey: &PublicKey,
        tree_id: &ID,
        snapshot: &crate::Snapshot,
        signing_key: Option<&PrivateKey>,
    ) -> Result<()> {
        let mut operation = SyncOperation::new("sync_snapshot");
        let span = operation.span();
        let result = async {
            let addresses = self.peer_addresses(peer_pubkey).await?;
            self.with_selected_address(
                &addresses,
                peer_pubkey,
                &mut operation,
                |address| async move {
                    self.sync_tree_with_peer_at(
                        &address,
                        peer_pubkey,
                        tree_id,
                        signing_key,
                        Some(snapshot.clone()),
                    )
                    .await
                },
            )
            .await
        }
        .instrument(span)
        .await;
        operation.finish(&result);
        result
    }

    /// One address's attempt at [`Self::sync_tree_with_peer_as`].
    #[tracing::instrument(name = "sync_tree", skip_all, fields(peer = %peer_pubkey, tree = %tree_id, address = ?address), err)]
    async fn sync_tree_with_peer_at(
        &self,
        address: &Address,
        peer_pubkey: &PublicKey,
        tree_id: &ID,
        signing_key: Option<&PrivateKey>,
        snapshot: Option<crate::Snapshot>,
    ) -> Result<()> {
        // Persist the parent's same-peer relationship before discovery so each
        // dependency edge can inherit it atomically as it is recorded.
        self.add_tree_sync(peer_pubkey, tree_id).await?;
        super::dependencies::acquire(
            &self.instance()?,
            &self.sync_tree,
            tree_id,
            snapshot,
            |tree, path, bounds| async move {
                self.sync_one_tree_with_peer_at(
                    address,
                    peer_pubkey,
                    &tree,
                    signing_key,
                    &path,
                    bounds.as_ref(),
                )
                .await
            },
        )
        .await?;
        debug!("Completed tree synchronization");
        Ok(())
    }

    async fn sync_one_tree_with_peer_at(
        &self,
        address: &Address,
        peer_pubkey: &PublicKey,
        tree_id: &ID,
        signing_key: Option<&PrivateKey>,
        dependency_path: &[ID],
        bounds: Option<&protocol::SyncBounds>,
    ) -> Result<crate::database::VerifyReport> {
        // Get our current tips for this tree (empty if tree doesn't exist)
        let our_tips = self.tree_pull_tips(tree_id).await?;

        // Get our device public key for automatic peer tracking
        let our_device_pubkey = self.get_device_pubkey().ok();

        // Send unified sync request, signed so the peer can authorize the pull
        let instance = self.instance()?;
        let auth = SyncRequestAuth::try_sign_bounded(
            signing_key.unwrap_or(instance.signing_key()?),
            peer_pubkey,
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

        // Send request via background sync command
        let (tx, rx) = oneshot::channel();
        self.background_tx
            .get()
            .ok_or(SyncError::NoTransportEnabled)?
            .send(SyncCommand::SendRequest {
                span: tracing::Span::current(),
                address: address.clone(),
                request: Box::new(request),
                response: tx,
            })
            .await
            .map_err(|e| SyncError::CommandSendError(e.to_string()))?;

        let response = rx
            .await
            .map_err(|e| SyncError::Network(format!("Response channel error: {e}")))??;

        let report = match response {
            SyncResponse::Bootstrap(bootstrap_response) => {
                self.handle_bootstrap_response(bootstrap_response).await?
            }
            SyncResponse::Incremental(incremental_response) if bounds.is_some() => {
                // A bounded pull cannot push unrelated/newer local tips back
                // through the full-replica bidirectional path.
                self.store_received_entries(
                    &incremental_response.tree_id,
                    incremental_response.missing_entries,
                )
                .await?
            }
            SyncResponse::Incremental(incremental_response) => {
                self.handle_incremental_response(incremental_response, address)
                    .await?
            }
            SyncResponse::Error(msg) => {
                return Err(SyncError::SyncProtocolError(format!("Sync error: {msg}")).into());
            }
            _ => {
                return Err(SyncError::UnexpectedResponse {
                    expected: "Bootstrap or Incremental",
                    actual: format!("{response:?}"),
                }
                .into());
            }
        };
        // Empty exchanges still verify present Unverified history. Retain the
        // ingest-time invalid-proof verdict instead of laundering the next
        // no-op verification into a successful empty report.
        let mut retry = Database::open(&instance, tree_id).await?.verify().await?;
        retry.verified += report.verified;
        retry.failed += report.failed;
        Ok(retry)
    }

    /// Handle bootstrap response by storing root and all entries
    pub(super) async fn handle_bootstrap_response(
        &self,
        response: protocol::BootstrapResponse,
    ) -> Result<crate::database::VerifyReport> {
        tracing::info!(tree_id = %response.tree_id, "Processing bootstrap response");

        // Integrity check: the root entry's content must hash to the declared
        // tree_id. Rejects peers serving substituted content. A mismatch here
        // also covers the cross-algorithm bootstrap case (e.g. a SHA-256 tree
        // advertised to a BLAKE3-default node) — those are unsupported until
        // the backend gains multi-CID-per-entry storage, so failing loudly is
        // better than silently re-keying the DAG under the wrong algorithm.
        let derived = response.root_entry.id();
        if derived != response.tree_id {
            return Err(SyncError::InvalidEntry(format!(
                "root entry content hashes to {} but bootstrap response declares tree_id {}",
                derived, response.tree_id
            ))
            .into());
        }

        // Combine root entry with all other entries into a single batch
        let mut all_entries = Vec::with_capacity(1 + response.all_entries.len());
        all_entries.push(response.root_entry);
        all_entries.extend(response.all_entries);

        // Store all entries and fire callbacks once
        let report = self
            .store_received_entries(&response.tree_id, all_entries)
            .await?;

        tracing::info!(tree_id = %response.tree_id, "Bootstrap completed successfully");
        Ok(report)
    }

    /// Handle incremental response by storing missing entries and sending back what server is missing
    pub(super) async fn handle_incremental_response(
        &self,
        response: protocol::IncrementalResponse,
        peer_address: &peer_types::Address,
    ) -> Result<crate::database::VerifyReport> {
        tracing::debug!(tree_id = %response.tree_id, "Processing incremental response");

        // Step 1: Store missing entries
        let report = self
            .store_received_entries(&response.tree_id, response.missing_entries)
            .await?;

        // Step 2: Check if server is missing entries from us
        let backend = self.backend()?;
        let our_snapshot = backend
            .local_engine()
            .expect("sync requires local backend")
            .verified_snapshot(&response.tree_id)
            .await?;
        let their_tips = &response.their_tips;

        // Find tips they don't have
        let missing_tip_ids: Vec<_> = our_snapshot
            .tips()
            .iter()
            .filter(|tip_id| !their_tips.contains(tip_id))
            .cloned()
            .collect();

        if !missing_tip_ids.is_empty() {
            tracing::debug!(
                tree_id = %response.tree_id,
                missing_tips = missing_tip_ids.len(),
                "Server is missing some of our entries, sending them back"
            );

            // Collect entries server is missing
            let engine = self
                .backend()?
                .local_engine()
                .expect("sync requires local backend");
            let entries_for_server =
                collect_ancestors_to_send(engine.as_ref(), &missing_tip_ids, their_tips).await?;

            if !entries_for_server.is_empty() {
                // Send these entries back to server
                self.send_missing_entries_to_peer(
                    peer_address,
                    &response.tree_id,
                    entries_for_server,
                )
                .await?;
            }
        }

        tracing::debug!(tree_id = %response.tree_id, "Incremental sync completed");
        Ok(report)
    }

    /// Send entries that the server is missing back to complete bidirectional sync
    async fn send_missing_entries_to_peer(
        &self,
        peer_address: &peer_types::Address,
        tree_id: &ID,
        entries: Vec<Entry>,
    ) -> Result<()> {
        if entries.is_empty() {
            return Ok(());
        }

        tracing::debug!(
            tree_id = %tree_id,
            entry_count = entries.len(),
            "Sending missing entries back to peer for bidirectional sync"
        );

        let request = protocol::SyncRequest::SendEntries(entries);

        // Send via command channel
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.background_tx
            .get()
            .ok_or(SyncError::NoTransportEnabled)?
            .send(SyncCommand::SendRequest {
                span: tracing::Span::current(),
                address: peer_address.clone(),
                request: Box::new(request),
                response: tx,
            })
            .await
            .map_err(|e| SyncError::CommandSendError(e.to_string()))?;

        // Wait for acknowledgment
        let response = rx
            .await
            .map_err(|e| SyncError::Network(format!("Response channel error: {e}")))??;

        match response {
            protocol::SyncResponse::Ack | protocol::SyncResponse::Count(_) => {
                tracing::debug!(tree_id = %tree_id, "Server acknowledged receipt of missing entries");
                Ok(())
            }
            protocol::SyncResponse::Error(e) => {
                Err(SyncError::Network(format!("Server error receiving entries: {e}")).into())
            }
            _ => Err(SyncError::UnexpectedResponse {
                expected: "Ack or Count",
                actual: format!("{response:?}"),
            }
            .into()),
        }
    }

    /// Validate and store received entries from a peer, firing remote write callbacks.
    pub(super) async fn store_received_entries(
        &self,
        tree_id: &ID,
        entries: Vec<Entry>,
    ) -> Result<crate::database::VerifyReport> {
        // These entries arrive without per-entry declared IDs — they were batched
        // under a single tree_id by the sender. Content is stored under whatever
        // ID our local `entry.id()` derives, so substitution attacks on individual
        // entries would fail DAG connectivity checks via parent pointers rather
        // than a per-entry hash check here. Root-level integrity is verified by
        // the bootstrap handler against the declared tree_id.
        //
        // Store entries and fire callbacks via Instance::put_remote_entries.
        // Stored Unverified: these arrived from a peer and have not been
        // verified by this node.
        let instance = self.instance()?;
        instance
            .put_remote_entries(tree_id, entries)
            .await
            .map_err(|e| SyncError::BackendError(format!("Failed to store entries: {e}")).into())
    }

    /// Send a batch of entries to a sync peer (async version).
    ///
    /// # Arguments
    /// * `entries` - Locally held, Verified entries to send. The entire batch
    ///   is rechecked immediately before transport submission.
    /// * `address` - The address of the peer to send to
    ///
    /// # Returns
    /// A Result indicating whether the entries were successfully acknowledged.
    pub async fn send_entries(
        &self,
        entries: impl AsRef<[Entry]>,
        address: &Address,
    ) -> Result<()> {
        let entries_vec = entries.as_ref().to_vec();
        let request = SyncRequest::SendEntries(entries_vec);
        let response = self.send_request(&request, address).await?;

        match response {
            SyncResponse::Ack | SyncResponse::Count(_) => Ok(()),
            SyncResponse::Error(msg) => Err(SyncError::SyncProtocolError(format!(
                "Peer {} returned error: {}",
                address.address, msg
            ))
            .into()),
            _ => Err(SyncError::UnexpectedResponse {
                expected: "Ack or Count",
                actual: format!("{response:?}"),
            }
            .into()),
        }
    }

    /// Send specific entries to a peer via the background sync engine.
    ///
    /// This method queues entries for direct transmission without duplicate filtering.
    /// The caller is responsible for determining which entries should be sent.
    ///
    /// # Duplicate Prevention Architecture
    ///
    /// Eidetica uses **smart duplicate prevention** in the background sync engine:
    /// - **Database sync** (`SyncWithPeer` command): Uses tip comparison for semantic filtering
    /// - **Direct send** (this method): Trusts caller to provide appropriate entries
    ///
    /// For automatic duplicate prevention, use tree-based sync relationships instead
    /// of calling this method directly.
    ///
    /// # Arguments
    /// * `peer_id` - The peer ID to send to
    /// * `entries` - The specific locally Verified entries to send. Queueing is
    ///   not acknowledgment: the send/retry path rechecks local verification.
    ///
    /// # Returns
    /// A Result indicating whether the command was successfully queued for background processing.
    pub async fn send_entries_to_peer(&self, peer_id: &PeerId, entries: Vec<Entry>) -> Result<()> {
        self.background_tx
            .get()
            .ok_or(SyncError::NoTransportEnabled)?
            .send(SyncCommand::SendEntries {
                peer: peer_id.clone(),
                entries,
            })
            .await
            .map_err(|e| SyncError::CommandSendError(e.to_string()))?;
        Ok(())
    }

    /// Queue an entry for sync to a peer (non-blocking, for use in callbacks).
    ///
    /// This method is designed for use in write callbacks where async operations
    /// are not possible. It uses try_send to avoid blocking, and logs errors
    /// rather than failing the callback.
    ///
    /// # Arguments
    /// * `peer_pubkey` - The public key of the peer to sync with
    /// * `entry_id` - The ID of the entry to queue
    /// * `tree_id` - The tree ID where the entry belongs
    ///
    /// # Returns
    /// Ok(()) if the entry was successfully queued.
    /// Only returns Err if transport is not enabled.
    pub fn queue_entry_for_sync(
        &self,
        peer_id: &PeerId,
        entry_id: &ID,
        tree_id: &ID,
    ) -> Result<()> {
        // Ensure background sync is running
        if self.background_tx.get().is_none() {
            return Err(SyncError::NoTransportEnabled.into());
        }

        // Add to queue - BackgroundSync will process and send
        self.queue
            .enqueue(peer_id, entry_id.clone(), tree_id.clone());

        Ok(())
    }

    /// Handle local write events for automatic sync.
    ///
    /// This method is called by the Instance write callback system when entries
    /// are committed locally. It looks up the combined sync settings for the database
    /// and queues the entry for sync with all configured peers if sync is enabled.
    ///
    /// This is the core method that implements automatic sync-on-commit behavior.
    ///
    /// # Arguments
    /// * `database` - The database where entries were committed. Its application
    ///   visibility is not used to choose outgoing entries.
    ///
    /// # Returns
    /// Ok(()) on success, or an error if settings lookup fails
    pub(crate) async fn on_local_write(&self, database: &Database) -> Result<()> {
        // Early return if background sync not running
        if self.background_tx.get().is_none() {
            return Ok(());
        }

        // Look up combined settings for this database
        let tx = self.sync_tree.new_transaction().await?;
        let user_mgr = AccountSyncManager::new(&tx);
        let peer_mgr = PeerManager::new(&tx);

        let combined_settings = match peer_mgr
            .inherited_settings(database.root_id(), &user_mgr)
            .await?
        {
            Some(settings) => settings,
            None => {
                // No settings configured for this database - no sync needed
                debug!(database_id = %database.root_id(), "No sync settings for database, skipping");
                return Ok(());
            }
        };

        // Check if sync is enabled and sync_on_commit is true
        if !combined_settings.sync_enabled || !combined_settings.sync_on_commit {
            debug!(
                database_id = %database.root_id(),
                sync_enabled = combined_settings.sync_enabled,
                sync_on_commit = combined_settings.sync_on_commit,
                "Sync not enabled for database"
            );
            return Ok(());
        }

        // Get list of peers for this database
        let peers = peer_mgr.get_tree_peers(database.root_id()).await?;

        if peers.is_empty() {
            debug!(database_id = %database.root_id(), "No peers configured for database");
            return Ok(());
        }

        // Sync owns its checkpoints, not the application's delivered events.
        // Read after taking the cursor lock so concurrent hook tasks cannot
        // regress a checkpoint by processing an older event after a newer one.
        let tree_id = database.root_id();
        let mut cursors = self.write_cursors.lock().await;
        let latest = self
            .instance()?
            .require_local_engine()?
            .verified_snapshot(tree_id)
            .await?;
        for peer in peers {
            let cursor = cursors.entry((peer.clone(), tree_id.clone())).or_default();
            let new_ids = database.ids_added(cursor, &latest).await?;
            for entry_id in new_ids {
                self.queue_entry_for_sync(&peer, &entry_id, tree_id)?;
            }
            // Queued, not acknowledged. Send failures use the retry queue; a
            // process restart recovers with periodic Verified DAG comparison.
            *cursor = latest.clone();
        }

        Ok(())
    }

    /// Initialize combined settings for all users.
    ///
    /// This is called during Sync initialization. For new sync trees (just created),
    /// it scans native local login records to register existing users. For existing
    /// sync trees (loaded), it updates combined settings for already-tracked users.
    pub(super) async fn initialize_account_settings(&self) -> Result<()> {
        self.reconcile_account_settings().await
    }

    /// Reconcile native installation logins at startup. Subsequent supported
    /// preference writes call `sync_account` for their exact login directly.
    /// Activation tokens suppress unchanged combined-setting writes.
    pub(crate) async fn reconcile_account_settings(&self) -> Result<()> {
        let instance = self.instance.upgrade().ok_or(SyncError::InstanceDropped)?;
        for (login_id, account_info) in crate::account::local_logins::records(&instance).await? {
            self.sync_account(&login_id, &account_info.account_id)
                .await?;
        }
        Ok(())
    }

    /// Send a sync request to a peer and get a response (async version).
    ///
    /// # Arguments
    /// * `request` - The sync request to send
    /// * `address` - The address of the peer
    ///
    /// # Returns
    /// The sync response from the peer.
    pub(super) async fn send_request(
        &self,
        request: &SyncRequest,
        address: &Address,
    ) -> Result<SyncResponse> {
        let (tx, rx) = oneshot::channel();

        self.background_tx
            .get()
            .ok_or(SyncError::NoTransportEnabled)?
            .send(SyncCommand::SendRequest {
                span: tracing::Span::current(),
                address: address.clone(),
                request: Box::new(request.clone()),
                response: tx,
            })
            .await
            .map_err(|e| SyncError::CommandSendError(e.to_string()))?;

        rx.await
            .map_err(|e| SyncError::Network(format!("Response channel error: {e}")))?
    }

    /// Most providers asked for one blob in one fetch round.
    pub(crate) const MAX_BLOB_PROVIDERS: usize = 16;

    /// Most usable addresses attempted for one provider in a blob read.
    const MAX_BLOB_ADDRESSES: usize = 16;

    /// Candidate work is bounded independently of usable network attempts.
    const MAX_BLOB_SCAN_ENTRIES: usize = Self::MAX_BLOB_PROVIDERS * Self::MAX_BLOB_ADDRESSES;

    /// Longest built-in connect + request envelope (Iroh: 30s + 30s).
    const BLOB_COMMAND_BUDGET: Duration = Duration::from_secs(60);

    /// Allow fallback after a whole command stalls, not a full envelope per address.
    const BLOB_ROUND_BUDGET: Duration = Duration::from_secs(120);

    /// Candidate blob providers for a Database: its existing sync peers.
    ///
    /// Blob fetching reuses the Database/peer relationship rather than asking
    /// every peer this Instance knows or consulting any content directory.
    /// Peers without eligible outbound routes are skipped.
    pub(super) async fn blob_providers(&self, database: &ID) -> Result<BlobProviders> {
        let txn = self.sync_tree.new_transaction().await?;
        PeerManager::new(&txn)
            .blob_providers(
                database,
                Self::MAX_BLOB_PROVIDERS,
                Self::MAX_BLOB_SCAN_ENTRIES,
            )
            .await
    }

    pub(crate) async fn fetch_blob_for_database(
        &self,
        database: &ID,
        cid: &ID,
        range: std::ops::Range<u64>,
        hints: &[PeerId],
    ) -> Result<Option<Vec<u8>>> {
        let prepared = self.blob_provider_window(database, hints).await?;
        let (bytes, attempt) = self
            .fetch_blob_from_providers(&prepared.providers, cid, range)
            .await;
        match bytes {
            Some(bytes) => Ok(Some(bytes)),
            None if !prepared.incomplete && attempt.absent_from_all_queried() => Ok(None),
            None => Err(SyncError::BlobUnavailable {
                cid: cid.clone(),
                attempt,
            }
            .into()),
        }
    }

    /// Reorder only candidates that the unhinted round could already try.
    async fn blob_provider_window(&self, database: &ID, hints: &[PeerId]) -> Result<BlobProviders> {
        let mut prepared = self.blob_providers(database).await?;
        if !hints.is_empty() {
            prepared
                .providers
                .sort_by_key(|provider| !hints.contains(&provider.id));
        }
        Ok(prepared)
    }

    /// Send one blob command to the background engine and await its answer.
    async fn blob_command<T>(
        &self,
        address: &Address,
        round_deadline: Option<Instant>,
        command: impl FnOnce(oneshot::Sender<Result<T>>) -> SyncCommand,
    ) -> Result<T> {
        let start = Instant::now();
        let mut deadline = start + Self::BLOB_COMMAND_BUDGET;
        if let Some(round_deadline) = round_deadline {
            deadline = deadline.min(round_deadline);
        }
        let timed_out = || {
            SyncError::BlobCommandTimeout {
                address: address.address.clone(),
                elapsed: start.elapsed(),
            }
            .into()
        };
        if start >= deadline {
            return Err(timed_out());
        }
        let exchange = async {
            let permit = self
                .background_tx
                .get()
                .ok_or(SyncError::NoTransportEnabled)?
                .reserve()
                .await
                .map_err(|e| SyncError::CommandSendError(e.to_string()))?;
            if Instant::now() >= deadline {
                return Err(timed_out());
            }
            let (tx, rx) = oneshot::channel();
            permit.send(command(tx));
            rx.await
                .map_err(|e| SyncError::Network(format!("Response channel error: {e}")))?
        };
        // Enqueue and reply share one deadline. Dropping the exchange closes the
        // reply receiver, which also cancels any running transport future.
        tokio::select! {
            biased;
            () = sleep_until(deadline) => Err(timed_out()),
            result = exchange => {
                // A busy executor or timer granularity can delay the timer poll.
                if Instant::now() >= deadline { Err(timed_out()) } else { result }
            }
        }
    }

    /// Ask one peer address which of the named blobs it holds.
    ///
    /// A blind, bounded query: the answer covers exactly `cids`, in order, and
    /// is advisory. Errors are reported as errors, never as "absent".
    pub async fn query_blob_availability(
        &self,
        address: &Address,
        cids: &[ID],
    ) -> Result<Vec<bool>> {
        crate::sync::handler::check_blob_availability_request(cids)?;
        self.query_blobs_from_address(address, cids, None).await
    }

    async fn query_blobs_from_address(
        &self,
        address: &Address,
        cids: &[ID],
        round_deadline: Option<Instant>,
    ) -> Result<Vec<bool>> {
        self.blob_command(address, round_deadline, |response| {
            SyncCommand::QueryBlobs {
                address: address.clone(),
                cids: cids.to_vec(),
                response,
            }
        })
        .await
    }

    /// Receive a verified byte range of a blob from one peer address.
    ///
    /// Returns `Ok(None)` when the peer answers that it does not hold the
    /// blob. The stream is verified against `cid` while decoding and bounded
    /// to the requested range, so bytes that do not belong to the CID never
    /// escape. A partial range is not a whole blob and is never stored.
    pub async fn fetch_blob_range_from_peer(
        &self,
        address: &Address,
        cid: &ID,
        range: std::ops::Range<u64>,
    ) -> Result<Option<Vec<u8>>> {
        self.fetch_blob_range_from_address(address, cid, range, None)
            .await
    }

    async fn fetch_blob_range_from_address(
        &self,
        address: &Address,
        cid: &ID,
        range: std::ops::Range<u64>,
        round_deadline: Option<Instant>,
    ) -> Result<Option<Vec<u8>>> {
        crate::backend::validate_blob_cid(cid)?;
        self.blob_command(address, round_deadline, |response| {
            SyncCommand::FetchBlobRange {
                address: address.clone(),
                cid: cid.clone(),
                range,
                response,
            }
        })
        .await
    }

    /// Fetch `range` of `cid` from a bounded list of candidate providers.
    ///
    /// At most 16 providers and 16 usable addresses per provider are tried, in
    /// order, until one gives a definite answer (bytes or "absent"). Addresses
    /// without a registered transport consume no network-attempt budget. A
    /// provider whose usable addresses all fail counts once, under its last
    /// failure. The round deadline counts the provider cut short as stalled,
    /// without asking or counting later providers. The
    /// attempt summary keeps "absent" distinct from unreachable, stalled,
    /// unsupported and invalid outcomes so a failure is never reported as an
    /// authoritative "no".
    pub(super) async fn fetch_blob_from_providers(
        &self,
        providers: &[BlobProvider],
        cid: &ID,
        range: std::ops::Range<u64>,
    ) -> (Option<Vec<u8>>, crate::blob::BlobFetchAttempt) {
        let mut attempt = crate::blob::BlobFetchAttempt::default();
        let deadline = Instant::now() + Self::BLOB_ROUND_BUDGET;
        'round: for provider in providers.iter().take(Self::MAX_BLOB_PROVIDERS) {
            attempt.providers += 1;
            let mut outcome = BlobOutcome::Unsupported;
            let mut usable_attempts = 0;
            for address in &provider.addresses {
                if usable_attempts == Self::MAX_BLOB_ADDRESSES {
                    break;
                }
                match self
                    .fetch_blob_range_from_address(address, cid, range.clone(), Some(deadline))
                    .await
                {
                    Ok(Some(bytes)) => return (Some(bytes), attempt),
                    Ok(None) => {
                        outcome = BlobOutcome::Absent;
                        break;
                    }
                    Err(e) => {
                        debug!(peer = %provider.id, address = %address.address, error = %e, "Blob fetch attempt failed");
                        if matches!(&e, crate::Error::Sync(error) if matches!(**error, SyncError::BlobCommandTimeout { .. }))
                            && Instant::now() >= deadline
                        {
                            attempt.stalled += 1;
                            break 'round;
                        }
                        if !matches!(&e, crate::Error::Sync(error) if matches!(**error, SyncError::NoTransportForAddress { .. }))
                        {
                            usable_attempts += 1;
                            outcome = BlobOutcome::classify(&e);
                        }
                    }
                }
            }
            match outcome {
                BlobOutcome::Absent => attempt.absent += 1,
                BlobOutcome::Unreachable => attempt.unreachable += 1,
                BlobOutcome::Stalled => attempt.stalled += 1,
                BlobOutcome::Invalid => attempt.invalid += 1,
                BlobOutcome::Unsupported => attempt.unsupported += 1,
                BlobOutcome::Failed => attempt.failed += 1,
            }
        }
        (None, attempt)
    }

    /// Combine positional answers from the same bounded window as range fetch.
    /// Unknown positions fail the whole batch; a positive needs only one answer.
    #[cfg(all(unix, feature = "service-read-v1"))]
    pub(crate) async fn database_blob_availability(
        &self,
        database: &ID,
        cids: &[ID],
        hints: &[PeerId],
    ) -> Result<BlobAvailability> {
        crate::sync::handler::check_blob_availability_request(cids)?;
        let prepared = self.blob_provider_window(database, hints).await?;
        Ok(self.blob_availability_from_providers(&prepared, cids).await)
    }

    #[cfg(all(unix, feature = "service-read-v1"))]
    async fn blob_availability_from_providers(
        &self,
        prepared: &BlobProviders,
        cids: &[ID],
    ) -> BlobAvailability {
        let mut combined = vec![false; cids.len()];
        let mut answered = 0;
        let mut failures = crate::blob::BlobFetchAttempt::default();
        let deadline = Instant::now() + Self::BLOB_ROUND_BUDGET;
        for provider in &prepared.providers {
            match self.query_blob_provider(provider, cids, deadline).await {
                Ok(reply) => {
                    answered += 1;
                    for (available, peer_has) in combined.iter_mut().zip(reply) {
                        *available |= peer_has;
                    }
                    if combined.iter().all(|&available| available) {
                        return Ok(combined);
                    }
                }
                Err(outcome) => {
                    let round_expired =
                        matches!(outcome, BlobOutcome::Stalled) && Instant::now() >= deadline;
                    outcome.record(&mut failures);
                    if round_expired {
                        break;
                    }
                }
            }
        }
        if !prepared.incomplete && answered > 0 && failures.had_no_providers() {
            Ok(combined)
        } else {
            Err((answered, failures))
        }
    }

    #[cfg(all(unix, feature = "service-read-v1"))]
    async fn query_blob_provider(
        &self,
        provider: &BlobProvider,
        cids: &[ID],
        deadline: Instant,
    ) -> std::result::Result<Vec<bool>, BlobOutcome> {
        let mut outcome = BlobOutcome::Unsupported;
        let mut usable_attempts = 0;
        for address in &provider.addresses {
            if usable_attempts == Self::MAX_BLOB_ADDRESSES {
                break;
            }
            match self
                .query_blobs_from_address(address, cids, Some(deadline))
                .await
            {
                Ok(reply) if reply.len() == cids.len() => return Ok(reply),
                Ok(_) => {
                    usable_attempts += 1;
                    outcome = BlobOutcome::Invalid;
                }
                Err(e) => {
                    debug!(peer = %provider.id, address = %address.address, error = %e, "Blob provider attempt failed");
                    if matches!(&e, crate::Error::Sync(error) if matches!(**error, SyncError::BlobCommandTimeout { .. }))
                        && Instant::now() >= deadline
                    {
                        return Err(BlobOutcome::Stalled);
                    }
                    if !matches!(&e, crate::Error::Sync(error) if matches!(**error, SyncError::NoTransportForAddress { .. }))
                    {
                        usable_attempts += 1;
                        outcome = BlobOutcome::classify_availability(&e);
                    }
                }
            }
        }
        Err(outcome)
    }

    /// Discover available trees from a peer (simplified API).
    ///
    /// This method connects to a peer and retrieves the list of trees they're willing to sync.
    /// This is useful for discovering what can be synced before setting up sync relationships.
    ///
    /// # Arguments
    /// * `address` - The transport address of the peer.
    ///
    /// # Returns
    /// A vector of TreeInfo describing available trees, or an error.
    pub async fn discover_peer_trees(&self, address: &Address) -> Result<Vec<protocol::TreeInfo>> {
        // Connect and get handshake info
        let _peer_pubkey = self.connect_to_peer(address).await?;

        // The handshake already contains the tree list, but we need to get it again
        // since connect_to_peer doesn't return it. For now, return empty list
        // TODO: Enhance this to actually return the tree list from handshake

        tracing::warn!(
            "discover_peer_trees not fully implemented - handshake contains tree info but API needs enhancement"
        );
        Ok(vec![])
    }

    /// Sync with a peer at a given address.
    ///
    /// This is a blocking convenience method that:
    /// 1. Connects to discover the peer's public key
    /// 2. Registers the peer and performs immediate sync
    /// 3. Returns after sync completes
    ///
    /// For new code, prefer using [`register_sync_peer()`](Self::register_sync_peer)
    /// directly, which registers intent and lets background sync handle it.
    ///
    /// # Arguments
    /// * `address` - The transport address of the peer.
    /// * `tree_id` - Optional tree ID to sync (None = discover available trees)
    ///
    /// # Returns
    /// Result indicating success or failure.
    pub async fn sync_with_peer(&self, address: &Address, tree_id: Option<&ID>) -> Result<()> {
        self.sync_with_peer_as(address, tree_id, None).await
    }

    /// Sync with a peer, signing requests with `signing_key`.
    ///
    /// See [`sync_tree_with_peer_as`](Self::sync_tree_with_peer_as) for which
    /// key to pass.
    #[tracing::instrument(skip_all, fields(address = ?address, tree = ?tree_id))]
    pub async fn sync_with_peer_as(
        &self,
        address: &Address,
        tree_id: Option<&ID>,
        signing_key: Option<&PrivateKey>,
    ) -> Result<()> {
        let mut operation = SyncOperation::new("sync_address");
        let span = operation.span();
        let result = async {
            // Connect to peer if not already connected
            let peer_pubkey = self.connect_for_operation(address, &mut operation).await?;

            // Store the address for this peer (needed for sync_tree_with_peer)
            self.add_peer_address(&peer_pubkey, address.clone()).await?;

            if let Some(tree_id) = tree_id {
                let result = self
                    .sync_tree_with_peer_at(address, &peer_pubkey, tree_id, signing_key, None)
                    .await;
                operation.tree_result(&result);
                result?;
            } else {
                // TODO: Sync all available trees
                tracing::warn!(
                    "Syncing all trees not yet implemented - need to enhance discover_peer_trees first"
                );
            }

            Ok(())
        }
        .instrument(span)
        .await;
        operation.finish(&result);
        result
    }

    /// Sync with a peer using a [`DatabaseTicket`].
    ///
    /// Prefers Iroh, then custom transports, then ticket-supplied HTTP if the
    /// other routes cannot be established. Exchanges the tree only once.
    ///
    /// # Arguments
    /// * `ticket` - A ticket containing the database ID and address hints.
    ///
    /// # Errors
    /// Returns [`SyncError::InvalidAddress`] if the ticket has no address hints.
    /// A handshake failure unrelated to connectivity prevents HTTP fallback.
    #[tracing::instrument(skip_all, fields(tree = %ticket.database_id()))]
    pub async fn sync_with_ticket(&self, ticket: &DatabaseTicket) -> Result<()> {
        let mut operation = SyncOperation::new("sync_ticket");
        let span = operation.span();
        let result = async {
            let database_id = ticket.database_id().clone();
            let (address, peer_pubkey) = self
                .select_address(ticket.addresses(), None, &mut operation)
                .await?;
            // All hints in this caller-supplied ticket describe one peer.
            // A later fallback must handshake as this identity before use.
            let alternatives = ticket
                .addresses()
                .iter()
                .filter(|hint| super::route::is_http(hint) && *hint != &address)
                .cloned();
            self.add_peer_addresses(
                &peer_pubkey,
                std::iter::once(address.clone()).chain(alternatives),
            )
            .await?;
            let result = self
                .sync_tree_with_peer_at(&address, &peer_pubkey, &database_id, None, None)
                .await;
            operation.tree_result(&result);
            result
        }
        .instrument(span)
        .await;
        operation.finish(&result);
        result
    }

    /// Sync a specific tree with a peer, with optional authentication for bootstrap.
    ///
    /// This is a lower-level method that allows specifying authentication parameters
    /// for bootstrap scenarios where access needs to be requested.
    ///
    /// # Arguments
    /// * `peer_pubkey` - The public key of the peer to sync with
    /// * `tree_id` - The ID of the tree to sync
    /// * `requesting_key` - Optional private key to sign with and request access for
    /// * `requesting_key_name` - Optional name/ID of the requesting key
    /// * `requested_permission` - Optional permission level being requested
    ///
    /// # Returns
    /// A Result indicating success or failure.
    #[tracing::instrument(skip_all, fields(peer = %peer_pubkey, tree = %tree_id))]
    pub async fn sync_tree_with_peer_auth(
        &self,
        peer_pubkey: &PublicKey,
        tree_id: &ID,
        requesting_key: Option<&PrivateKey>,
        requesting_key_name: Option<&str>,
        requested_permission: Option<Permission>,
        metadata: Option<Doc>,
    ) -> Result<()> {
        let mut operation = SyncOperation::new("sync_tree_auth");
        let span = operation.span();

        let result = self
            .sync_tree_with_peer_auth_in_operation(
                peer_pubkey,
                tree_id,
                requesting_key,
                requesting_key_name,
                requested_permission,
                metadata,
                &mut operation,
            )
            .instrument(span)
            .await;
        operation.finish(&result);
        result
    }

    /// Continue a caller-owned diagnostic operation through route selection.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn sync_tree_with_peer_auth_in_operation(
        &self,
        peer_pubkey: &PublicKey,
        tree_id: &ID,
        requesting_key: Option<&PrivateKey>,
        requesting_key_name: Option<&str>,
        requested_permission: Option<Permission>,
        metadata: Option<Doc>,
        operation: &mut SyncOperation,
    ) -> Result<()> {
        let addresses = self.peer_addresses(peer_pubkey).await?;
        self.with_selected_address(&addresses, peer_pubkey, operation, |address| async move {
            self.sync_tree_with_peer_auth_at(
                &address,
                peer_pubkey,
                tree_id,
                requesting_key,
                requesting_key_name,
                requested_permission,
                metadata,
            )
            .await
        })
        .await
    }

    /// Local tips used in an authenticated pull request.
    pub(super) async fn tree_pull_tips(&self, tree_id: &ID) -> Result<crate::Snapshot> {
        let backend = self.backend()?;
        let tips = backend
            .local_engine()
            .expect("sync requires local backend")
            .verified_snapshot(tree_id)
            .await
            .map_err(|e| SyncError::BackendError(format!("Failed to get local tips: {e}")))?;
        match backend.get(tree_id).await {
            Ok(_) => Ok(tips),
            Err(error) if error.is_not_found() => {
                if !tips.is_empty() {
                    warn!(tree_id = %tree_id, "Ignoring orphan tips until the root is bootstrapped");
                }
                Ok(crate::Snapshot::EMPTY)
            }
            Err(error) => {
                Err(SyncError::BackendError(format!("Failed to get local root: {error}")).into())
            }
        }
    }

    /// One address's attempt at [`Self::sync_tree_with_peer_auth`].
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn sync_tree_with_peer_auth_at(
        &self,
        address: &Address,
        peer_pubkey: &PublicKey,
        tree_id: &ID,
        requesting_key: Option<&PrivateKey>,
        requesting_key_name: Option<&str>,
        requested_permission: Option<Permission>,
        metadata: Option<Doc>,
    ) -> Result<()> {
        // Get our current tips for this tree (empty if tree doesn't exist)
        let our_tips = self.tree_pull_tips(tree_id).await?;

        // Send the request with proof from the named requesting key. Calls
        // without a named-key request still sign with the device key for
        // authenticated data access where required.
        let instance = self.instance()?;
        let signing_key = requesting_key.unwrap_or(instance.signing_key()?);
        let auth = SyncRequestAuth::try_sign(
            signing_key,
            peer_pubkey,
            tree_id,
            &our_tips,
            &[],
            instance.clock().now_millis(),
        )?;
        let request = SyncTreeRequest {
            tree_id: tree_id.clone(),
            our_tips,
            peer_pubkey: self.get_device_pubkey().ok(),
            requesting_key: requesting_key.map(|k| k.public_key()),
            requesting_key_name: requesting_key_name.map(|k| k.to_string()),
            requested_permission,
            metadata,
            auth: Some(auth),
            dependency_path: vec![],
            bounds: None,
        };
        self.exchange_tree_request_at(address, peer_pubkey, request, Some(signing_key))
            .await
    }

    /// Send one signed tree request through `address` and apply the response.
    ///
    /// Shared by requests signed in this process and requests whose proof was
    /// signed elsewhere (a service client that keeps its key in-process). A
    /// pending or rejected bootstrap surfaces as the matching [`SyncError`].
    #[tracing::instrument(name = "sync_tree", skip_all, fields(peer = %peer_pubkey, tree = %request.tree_id, address = ?address), err)]
    pub(super) async fn exchange_tree_request_at(
        &self,
        address: &Address,
        peer_pubkey: &PublicKey,
        request: SyncTreeRequest,
        signing_key: Option<&PrivateKey>,
    ) -> Result<()> {
        debug!("Starting tree synchronization");
        let tree_id = request.tree_id.clone();
        let requested_access = request
            .requesting_key
            .clone()
            .zip(request.requested_permission);
        let pull_only = requested_access.is_some() && request.our_tips.is_empty();
        let require_direct_key = request
            .auth
            .as_ref()
            .is_some_and(SyncRequestAuth::requires_direct_key);
        let request = SyncRequest::SyncTree(request);

        // Send request via background sync command
        let (tx, rx) = oneshot::channel();
        self.background_tx
            .get()
            .ok_or(SyncError::NoTransportEnabled)?
            .send(SyncCommand::SendRequest {
                span: tracing::Span::current(),
                address: address.clone(),
                request: Box::new(request),
                response: tx,
            })
            .await
            .map_err(|_| {
                SyncError::CommandSendError("Background sync command channel closed".to_string())
            })?;

        // Wait for response
        let response = rx.await.map_err(|_| {
            SyncError::CommandSendError("Background sync response channel closed".to_string())
        })??;

        // Handle the response (same logic as existing sync_tree_with_peer)
        match response {
            SyncResponse::Bootstrap(bootstrap_response) => {
                info!(peer = %peer_pubkey, tree = %tree_id, entry_count = bootstrap_response.all_entries.len() + 1, "Received bootstrap response");

                // Neither the envelope nor the root may substitute another tree.
                if bootstrap_response.tree_id != tree_id
                    || !bootstrap_response.root_entry.is_root()
                    || bootstrap_response.root_entry.id() != tree_id
                {
                    return Err(SyncError::InvalidEntry(
                        "bootstrap response does not contain the requested root".to_string(),
                    )
                    .into());
                }
                let mut all_entries = Vec::with_capacity(1 + bootstrap_response.all_entries.len());
                all_entries.push(bootstrap_response.root_entry);
                all_entries.extend(bootstrap_response.all_entries);

                self.store_verified_response_entries(
                    &tree_id,
                    all_entries,
                    address,
                    peer_pubkey,
                    signing_key,
                )
                .await?;

                info!(peer = %peer_pubkey, tree = %tree_id, "Bootstrap sync completed successfully");
            }
            SyncResponse::Incremental(mut incremental_response) => {
                if pull_only {
                    return Err(SyncError::SyncProtocolError(
                        "ticket bootstrap requires a full response, not incremental send-back"
                            .to_string(),
                    )
                    .into());
                }
                info!(peer = %peer_pubkey, tree = %tree_id, missing_count = incremental_response.missing_entries.len(), "Received incremental sync response");
                // The response handler stores into, and sends back from, the
                // tree the response names; it must be the one requested.
                if incremental_response.tree_id != tree_id {
                    return Err(SyncError::SyncProtocolError(format!(
                        "incremental response for tree {} does not match requested tree {tree_id}",
                        incremental_response.tree_id
                    ))
                    .into());
                }

                // Do not send anything back or publish routing for an incomplete
                // supplied closure. Count and raw tips cannot establish readiness.
                self.store_verified_response_entries(
                    &tree_id,
                    std::mem::take(&mut incremental_response.missing_entries),
                    address,
                    peer_pubkey,
                    signing_key,
                )
                .await?;
                self.handle_incremental_response(incremental_response, address)
                    .await?;

                debug!(peer = %peer_pubkey, tree = %tree_id, "Incremental sync completed");
            }
            SyncResponse::BootstrapPending {
                request_id,
                message,
            } => {
                info!(peer = %peer_pubkey, tree = %tree_id, request_id = %request_id, "Bootstrap request pending manual approval");
                return Err(SyncError::BootstrapPending {
                    request_id,
                    message,
                }
                .into());
            }
            SyncResponse::BootstrapRejected {
                request_id,
                message,
            } => {
                info!(peer = %peer_pubkey, tree = %tree_id, request_id = %request_id, "Bootstrap request was rejected");
                return Err(SyncError::BootstrapRejected {
                    request_id,
                    message,
                }
                .into());
            }
            SyncResponse::Error(err) => {
                return Err(SyncError::Network(format!("Peer returned error: {err}")).into());
            }
            _ => {
                return Err(SyncError::SyncProtocolError(
                    "Unexpected response type for sync tree request".to_string(),
                )
                .into());
            }
        };

        if let Some((key, permission)) = requested_access
            && !super::bootstrap::request_satisfied(
                &self.instance()?,
                &tree_id,
                &key,
                &permission,
                require_direct_key,
            )
            .await?
        {
            return Err(SyncError::AuthenticationFailed(
                "verified transfer does not grant the requested permission".to_string(),
            )
            .into());
        }
        // Publication follows verified transfer and current requested authority.
        let mut pending = vec![tree_id];
        let mut seen = std::collections::HashSet::new();
        while let Some(tree) = pending.pop() {
            if seen.insert(tree.clone()) {
                self.add_tree_sync(peer_pubkey, &tree).await?;
                pending.extend(self.database_dependencies(&tree).await?);
            }
        }

        debug!("Completed tree synchronization");
        Ok(())
    }

    /// Require the finite supplied closure to be locally verified. Verification
    /// is prefix-closed, so a Verified supplied entry also proves its ancestry;
    /// an omitted remote branch is not something this exchange can detect.
    async fn store_verified_response_entries(
        &self,
        tree_id: &ID,
        entries: Vec<Entry>,
        address: &Address,
        peer_pubkey: &PublicKey,
        signing_key: Option<&PrivateKey>,
    ) -> Result<()> {
        let ids: Vec<_> = entries.iter().map(Entry::id).collect();
        let instance = self.instance()?;
        let initial_report = instance.put_remote_entries(tree_id, entries).await?;
        // Settle the supplied history before publishing routing or sending back
        // local data. A remote signer keeps its private key: dependency pulls
        // then use only the daemon's own authority and may remain unavailable.
        super::dependencies::acquire(
            &instance,
            &self.sync_tree,
            tree_id,
            None,
            |tree, path, bounds| {
                let initial_report = &initial_report;
                let instance = &instance;
                async move {
                    if path.is_empty() {
                        let mut report = Database::open(instance, &tree).await?.verify().await?;
                        report.verified += initial_report.verified;
                        report.failed += initial_report.failed;
                        Ok(report)
                    } else {
                        if let Some(bounds) = &bounds {
                            match super::history::verified_entries(
                                instance,
                                &tree,
                                &bounds.snapshot,
                            )
                            .await
                            {
                                Ok(_) => return Ok(crate::database::VerifyReport::default()),
                                Err(crate::Error::Auth(error))
                                    if matches!(
                                        *error,
                                        crate::auth::AuthError::DelegatedTreeUnsynced { .. }
                                    ) => {}
                                Err(error) => return Err(error),
                            }
                        }
                        self.sync_one_tree_with_peer_at(
                            address,
                            peer_pubkey,
                            &tree,
                            signing_key,
                            &path,
                            bounds.as_ref(),
                        )
                        .await
                    }
                }
            },
        )
        .await?;
        let backend = instance.require_local_engine()?;
        for id in ids {
            let status = backend.get_verification_status(&id).await?;
            if status != crate::backend::VerificationStatus::Verified {
                return Err(SyncError::InvalidEntry(format!(
                    "requested transfer entry {id} is {status:?}, not Verified"
                ))
                .into());
            }
        }
        Ok(())
    }

    // === Flush Operations ===

    /// Process all queued entries and retry any failed sends.
    ///
    /// This method:
    /// 1. Retries all entries in the retry queue (ignoring backoff timers)
    /// 2. Processes all entries in the sync queue (batched by peer)
    ///
    /// When this method returns, all pending sync work has been attempted.
    /// This is useful to eensuree that all pending pushes have completed.
    ///
    /// # Returns
    /// `Ok(())` if all operations completed successfully, or an error
    /// if the background sync engine is not running or sends failed.
    pub async fn flush(&self) -> Result<()> {
        let (tx, rx) = oneshot::channel();

        self.background_tx
            .get()
            .ok_or(SyncError::NoTransportEnabled)?
            .send(SyncCommand::Flush { response: tx })
            .await
            .map_err(|e| SyncError::CommandSendError(e.to_string()))?;

        rx.await
            .map_err(|e| SyncError::Network(format!("Response channel error: {e}")))?
    }

    /// Addresses eligible for automatic outbound selection to `peer_pubkey`.
    async fn peer_addresses(&self, peer_pubkey: &PublicKey) -> Result<Vec<Address>> {
        let txn = self.sync_tree.new_transaction().await?;
        let addresses = PeerManager::new(&txn)
            .outbound_addresses(peer_pubkey)
            .await?;
        if addresses.is_empty() {
            return Err(
                SyncError::Network(format!("No addresses found for peer {peer_pubkey}")).into(),
            );
        }
        Ok(addresses)
    }

    /// Select a route with bounded handshakes, then run the real operation once.
    ///
    /// Return selection or transfer errors unchanged; in particular the
    /// caller may need to handle `BootstrapPending` from the exchange.
    async fn with_selected_address<F, Fut>(
        &self,
        addresses: &[Address],
        peer_pubkey: &PublicKey,
        operation: &mut SyncOperation,
        f: F,
    ) -> Result<()>
    where
        F: FnOnce(Address) -> Fut,
        Fut: Future<Output = Result<()>>,
    {
        let result = match self
            .select_address(addresses, Some(peer_pubkey), operation)
            .await
        {
            Ok((address, _)) => {
                let result = f(address).await;
                operation.tree_result(&result);
                result
            }
            Err(error) => Err(error),
        };
        if let Err(e) = &result {
            warn!(
                peer = %peer_pubkey,
                attempted = ?addresses,
                error = %e,
                "Sync operation failed"
            );
        }
        result
    }

    /// Select a route from caller-supplied hints or provenance-filtered peer addresses.
    pub(super) async fn select_address(
        &self,
        addresses: &[Address],
        expected: Option<&PublicKey>,
        operation: &mut SyncOperation,
    ) -> Result<(Address, PublicKey)> {
        let ((), address, peer) = super::route::race_routes(
            addresses,
            expected,
            operation,
            |address| {
                Some(async move { self.connect_to_peer(&address).await.map(|peer| ((), peer)) })
            },
            SyncError::InvalidAddress("Ticket has no address hints".into()),
        )
        .await?;
        Ok((address, peer))
    }
}

#[cfg(test)]
mod orphan_bootstrap_tests {
    use super::*;
    use crate::{Instance, NewAccount, backend::database::InMemory, store::DocStore};

    #[tokio::test]
    async fn orphan_descendants_request_bootstrap_instead_of_incremental_sync() -> Result<()> {
        let (source, mut owner) = Instance::create_backend(
            Box::new(InMemory::new()),
            NewAccount::passwordless("source"),
        )
        .await?;
        let key = owner.get_default_key()?;
        let db = owner.create_database(Doc::new(), &key).await?;
        let tree_id = db.root_id().clone();
        let txn = db.new_transaction().await?;
        txn.get_store::<DocStore>("content")
            .await?
            .set_string("message", "hello")
            .await?;
        txn.commit().await?;
        let entries = source.require_local_engine()?.get_tree(&tree_id).await?;
        let descendants: Vec<_> = entries
            .iter()
            .filter(|entry| entry.id() != tree_id)
            .cloned()
            .collect();
        assert!(!descendants.is_empty());

        let (recipient, _user) = Instance::create_backend(
            Box::new(InMemory::new()),
            NewAccount::passwordless("recipient"),
        )
        .await?;
        assert!(
            recipient
                .put_remote_entries(&tree_id, descendants.clone())
                .await
                .is_err()
        );
        assert!(
            !recipient.backend().snapshot(&tree_id).await?.is_empty(),
            "the race has left orphan tips on the receiver"
        );
        let sync = Sync::new(recipient.clone()).await?;
        assert!(
            sync.tree_pull_tips(&tree_id).await?.is_empty(),
            "without a root, the pull must request full bootstrap, not incremental sync"
        );

        recipient.put_remote_entries(&tree_id, entries).await?;
        assert!(Database::open(&recipient, &tree_id).await.is_ok());
        assert!(
            !sync.tree_pull_tips(&tree_id).await?.is_empty(),
            "once the root arrives normal incremental tips resume"
        );
        Ok(())
    }
}

/// How one provider's blob fetch ended.
enum BlobOutcome {
    Absent,
    Unreachable,
    Stalled,
    Invalid,
    Unsupported,
    Failed,
}

impl BlobOutcome {
    #[cfg(all(unix, feature = "service-read-v1"))]
    fn classify_availability(error: &crate::Error) -> Self {
        if matches!(error, crate::Error::Sync(e) if matches!(**e, SyncError::InvalidData(_) | SyncError::SerializationError(_) | SyncError::UnexpectedResponse { .. }))
        {
            Self::Invalid
        } else {
            Self::classify(error)
        }
    }

    #[cfg(all(unix, feature = "service-read-v1"))]
    fn record(self, attempt: &mut crate::blob::BlobFetchAttempt) {
        attempt.providers += 1;
        match self {
            Self::Absent => attempt.absent += 1,
            Self::Unreachable => attempt.unreachable += 1,
            Self::Stalled => attempt.stalled += 1,
            Self::Invalid => attempt.invalid += 1,
            Self::Unsupported => attempt.unsupported += 1,
            Self::Failed => attempt.failed += 1,
        }
    }

    fn classify(error: &crate::Error) -> Self {
        use crate::backend::errors::BackendError;
        match error {
            crate::Error::Sync(e) => match **e {
                SyncError::BlobCommandTimeout { .. } => Self::Stalled,
                SyncError::Timeout { phase, .. } if phase.peer_reachable() => Self::Stalled,
                SyncError::Timeout { .. } | SyncError::ConnectionFailed { .. } => Self::Unreachable,
                SyncError::UnsupportedTransport { .. }
                | SyncError::NoTransportForAddress { .. } => Self::Unsupported,
                _ => Self::Failed,
            },
            crate::Error::Backend(e) => match **e {
                // A stream declaring more than the cap is a bad response,
                // like one that fails verification.
                BackendError::BlobStreamInvalid { .. }
                | BackendError::BlobHashMismatch { .. }
                | BackendError::BlobSizeMismatch { .. }
                | BackendError::BlobTooLarge { .. } => Self::Invalid,
                _ => Self::Failed,
            },
            _ => Self::Failed,
        }
    }
}

#[cfg(test)]
mod blob_outcome_tests {
    use std::time::Duration;

    use super::BlobOutcome;
    use crate::{
        backend::errors::BackendError,
        entry::ID,
        sync::{SyncError, error::TimeoutPhase},
    };

    fn classify(error: impl Into<crate::Error>) -> &'static str {
        match BlobOutcome::classify(&error.into()) {
            BlobOutcome::Absent => "absent",
            BlobOutcome::Unreachable => "unreachable",
            BlobOutcome::Stalled => "stalled",
            BlobOutcome::Invalid => "invalid",
            BlobOutcome::Unsupported => "unsupported",
            BlobOutcome::Failed => "failed",
        }
    }

    #[test]
    fn transport_failures_keep_their_meaning() {
        let timeout = |phase| SyncError::Timeout {
            address: "peer".into(),
            phase,
            elapsed: Duration::from_secs(1),
        };
        assert_eq!(classify(timeout(TimeoutPhase::Connect)), "unreachable");
        assert_eq!(classify(timeout(TimeoutPhase::Request)), "stalled");
        assert_eq!(
            classify(SyncError::ConnectionFailed {
                address: "peer".into(),
                reason: "refused".into()
            }),
            "unreachable"
        );
        assert_eq!(
            classify(SyncError::UnsupportedTransport {
                transport_type: "x".into()
            }),
            "unsupported"
        );
        let cid = ID::from_bytes(b"blob");
        assert_eq!(
            classify(BackendError::BlobStreamInvalid { cid: cid.clone() }),
            "invalid"
        );
        assert_eq!(
            classify(BackendError::BlobTooLarge { size: 1, max: 0 }),
            "invalid"
        );
        assert_eq!(classify(SyncError::Network("500".into())), "failed");
    }
}
