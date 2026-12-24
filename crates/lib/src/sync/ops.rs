//! Core sync operations for the sync system.

use std::future::Future;

use tokio::sync::oneshot;
use tracing::{Instrument, debug, info, warn};

use super::{
    Address, DatabaseTicket, PeerId, Sync, SyncError,
    account_sync_manager::AccountSyncManager,
    background::SyncCommand,
    operation::SyncOperation,
    outbound::validate_send_entries_receipt,
    peer_manager::PeerManager,
    peer_types,
    protocol::{self, SyncRequest, SyncRequestAuth, SyncResponse, SyncTreeRequest},
};
use crate::{
    Database, Entry, Error, Result, Snapshot,
    auth::Permission,
    auth::crypto::{PrivateKey, PublicKey},
    crdt::Doc,
    entry::ID,
};

use super::utils::collect_ancestors_to_send;

pub(super) fn validate_bootstrap_response_tree(
    requested: &ID,
    response: &protocol::BootstrapResponse,
) -> Result<()> {
    // Check the locally derived CID as well as the envelope. Cross-algorithm
    // bootstrap is unsupported without multi-CID-per-entry storage.
    if &response.tree_id != requested
        || !response.root_entry.is_root()
        || &response.root_entry.id() != requested
    {
        return Err(SyncError::InvalidEntry(
            "bootstrap response does not contain the requested root".into(),
        )
        .into());
    }
    Ok(())
}

pub(super) fn validate_incremental_response_tree(
    requested: &ID,
    response: &protocol::IncrementalResponse,
) -> Result<()> {
    if &response.tree_id != requested {
        return Err(SyncError::InvalidEntry("incremental response for another tree".into()).into());
    }
    Ok(())
}

impl Sync {
    // === Core Sync Methods ===

    /// Synchronize a specific tree with a peer using bidirectional sync.
    ///
    /// This is the main synchronization method that implements tip exchange
    /// to fetch missing entries. It may send entries back for public databases
    /// or when the recipient proves its device key and has Read at our current cut.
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
    ///
    /// If the engine returns [`SyncError::RequestOverloaded`], retry with
    /// backoff. A pull may already have completed if it was the reverse send
    /// that was rejected. Dependency failures can carry overload inside [`SyncError::PartialSync`].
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

    /// Synchronize a tree using one caller-supplied HTTP(S) origin, for example
    /// to recover a history larger than Iroh's response limit.
    ///
    /// The handshake must prove `peer_pubkey` before any tree request. Use a
    /// trusted HTTPS origin or a separately protected link: a peer handshake
    /// does not make plaintext HTTP confidential or bind its subsequent requests.
    /// The tree and its dependencies use only this origin, without changing
    /// stored routes or their eligibility for automatic selection. As with
    /// ordinary sync, this can record the tree relationship and send public
    /// entries back, but HTTP cannot send protected entries back.
    ///
    /// See [`Self::sync_tree_with_peer_as`] for signing-key selection.
    #[tracing::instrument(skip_all, fields(peer = %peer_pubkey, tree = %tree_id))]
    pub async fn sync_tree_with_peer_over_http_as(
        &self,
        peer_pubkey: &PublicKey,
        origin: &str,
        tree_id: &ID,
        signing_key: Option<&PrivateKey>,
    ) -> Result<()> {
        let address = Address::http(origin);
        let mut operation = SyncOperation::new("sync_tree_http");
        let span = operation.span();
        let result = self
            .with_selected_address(
                &[address],
                peer_pubkey,
                &mut operation,
                |address| async move {
                    self.sync_tree_with_peer_at(&address, peer_pubkey, tree_id, signing_key, None)
                        .await
                },
            )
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
        let bounds = snapshot.clone().map(|snapshot| protocol::SyncBounds {
            snapshot,
            path_snapshots: vec![],
        });
        let (report, reverse_tips) = self
            .sync_one_tree_with_peer_at(
                address,
                peer_pubkey,
                tree_id,
                signing_key,
                &[],
                bounds.as_ref(),
            )
            .await?;
        let mut root_report = Some(report);
        super::dependencies::acquire(
            &self.instance()?,
            &self.sync_tree,
            tree_id,
            snapshot,
            |tree, path, bounds| {
                // The walk starts at the root; reuse its completed pull.
                let root_report = root_report.take();
                async move {
                    if let Some(report) = root_report {
                        return Ok(report);
                    }
                    let (report, _) = self
                        .sync_one_tree_with_peer_at(
                            address,
                            peer_pubkey,
                            &tree,
                            signing_key,
                            &path,
                            bounds.as_ref(),
                        )
                        .await?;
                    Ok(report)
                }
            },
        )
        .await?;
        if let Some(their_tips) = reverse_tips {
            self.send_incremental_reverse(address, peer_pubkey, tree_id, &their_tips)
                .await?;
        }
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
    ) -> Result<(crate::database::VerifyReport, Option<Vec<ID>>)> {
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
                recipient: None,
                response: tx,
            })
            .await?;

        let response = rx
            .await
            .map_err(|e| SyncError::Network(format!("Response channel error: {e}")))??;

        let mut reverse_tips = None;
        let report = match response {
            SyncResponse::Bootstrap(bootstrap_response) => {
                self.handle_bootstrap_response(tree_id, bootstrap_response)
                    .await?
            }
            SyncResponse::Incremental(incremental_response) => {
                validate_incremental_response_tree(tree_id, &incremental_response)?;
                // Bounded pulls must not push unrelated or newer local tips.
                if bounds.is_none() {
                    reverse_tips = Some(incremental_response.their_tips);
                }
                self.store_received_entries(tree_id, incremental_response.missing_entries)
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
        Ok((retry, reverse_tips))
    }

    /// Handle bootstrap response by storing root and all entries
    pub(super) async fn handle_bootstrap_response(
        &self,
        requested: &ID,
        response: protocol::BootstrapResponse,
    ) -> Result<crate::database::VerifyReport> {
        validate_bootstrap_response_tree(requested, &response)?;
        tracing::info!(tree_id = %response.tree_id, "Processing bootstrap response");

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

    /// Send locally Verified history back after settling the incoming pull.
    async fn send_incremental_reverse(
        &self,
        peer_address: &peer_types::Address,
        recipient: &PublicKey,
        tree_id: &ID,
        their_tips: &[ID],
    ) -> Result<()> {
        let backend = self.backend()?;
        let engine = backend.local_engine().expect("sync requires local backend");
        let our_snapshot = engine.verified_snapshot(tree_id).await?;

        // Find tips they don't have
        let missing_tip_ids: Vec<_> = our_snapshot
            .tips()
            .iter()
            .filter(|tip_id| !their_tips.contains(tip_id))
            .cloned()
            .collect();

        if !missing_tip_ids.is_empty() {
            tracing::debug!(
                %tree_id,
                missing_tips = missing_tip_ids.len(),
                "Server is missing some of our entries, sending them back"
            );

            // Collect entries server is missing
            let entries_for_server =
                collect_ancestors_to_send(engine.as_ref(), &missing_tip_ids, their_tips).await?;

            if !entries_for_server.is_empty() {
                // Send these entries back to server
                self.send_missing_entries_to_peer(
                    peer_address,
                    recipient,
                    tree_id,
                    entries_for_server,
                )
                .await?;
            }
        }

        Ok(())
    }

    /// Send entries that the server is missing back to complete bidirectional sync
    async fn send_missing_entries_to_peer(
        &self,
        peer_address: &peer_types::Address,
        recipient: &PublicKey,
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

        let count = entries.len();
        let request = SyncRequest::SendEntries(entries);

        // Send via command channel
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.background_tx
            .get()
            .ok_or(SyncError::NoTransportEnabled)?
            .send(SyncCommand::SendRequest {
                span: tracing::Span::current(),
                address: peer_address.clone(),
                request: Box::new(request),
                recipient: Some(recipient.clone()),
                response: tx,
            })
            .await?;

        // A successful pull need not imply a reverse grant or a confidential
        // channel to a device. Suppressing that send does not undo the pull.
        let response = match rx
            .await
            .map_err(|e| SyncError::Network(format!("Response channel error: {e}")))?
        {
            Err(Error::Sync(e))
                if matches!(
                    *e,
                    SyncError::PermissionDenied(_)
                        | SyncError::AuthenticationFailed(_)
                        | SyncError::RecipientProofUnsupported { .. }
                ) =>
            {
                tracing::debug!(tree_id = %tree_id, "Skipping unauthorized incremental reverse send");
                return Ok(());
            }
            result => result?,
        };

        validate_send_entries_receipt(response, count)?;
        tracing::debug!(tree_id = %tree_id, "Server acknowledged receipt of missing entries");
        Ok(())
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
    /// Checks the peer's handshake and protocol version before sending entries.
    ///
    /// # Arguments
    /// * `entries` - Locally held, Verified entries from publicly readable databases.
    ///   An address alone cannot authorize private data; use
    ///   [`Self::send_entries_to_peer`] with the known device instead.
    /// * `address` - The address of the peer to send to
    ///
    /// # Returns
    /// A Result indicating whether the entries were successfully acknowledged.
    /// [`SyncError::RequestOverloaded`] means the engine did not start the send;
    /// the caller can retry with backoff.
    pub async fn send_entries(
        &self,
        entries: impl AsRef<[Entry]>,
        address: &Address,
    ) -> Result<()> {
        let entries = entries.as_ref();
        let count = entries.len();
        let request = SyncRequest::SendEntries(entries.to_vec());
        let response = self.send_request(&request, address).await?;
        validate_send_entries_receipt(response, count)
    }

    /// Send specific entries to a peer via the background sync engine.
    ///
    /// Pending IDs share the bounded sync-on-commit queue and are coalesced by
    /// peer and database. Admission does not wait for the engine or compare
    /// remote tips. The engine reloads entries from local storage before sending.
    ///
    /// # Arguments
    /// * `peer_id` - The peer ID to send to
    /// * `entries` - The specific locally Verified entries to send. Queueing is
    ///   not acknowledgment: the send/retry path rechecks local verification.
    ///
    /// # Returns
    /// An error if sync has not started or queue admission is closed. Oversize
    /// entries and capacity overflow are reported by [`Self::flush`]; an
    /// authorized recipient can pull to recover missed pushes.
    pub async fn send_entries_to_peer(&self, peer_id: &PeerId, entries: Vec<Entry>) -> Result<()> {
        self.background_tx
            .get()
            .ok_or(SyncError::NoTransportEnabled)?;
        self.queue.enqueue_entries(peer_id, &entries)?;
        Ok(())
    }

    /// Queue an entry for sync to a peer (non-blocking, for use in callbacks).
    ///
    /// This method does not wait for network I/O or a free queue slot.
    ///
    /// # Arguments
    /// * `peer_pubkey` - The public key of the peer to sync with
    /// * `entry_id` - The ID of the entry to queue
    /// * `tree_id` - The tree ID where the entry belongs
    ///
    /// # Returns
    /// Returns an error if sync has not started or no longer accepts queued work.
    /// Capacity overflow is recorded for the next flush, not returned here.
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
            .enqueue(peer_id, entry_id.clone(), tree_id.clone())?;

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
        let empty = Snapshot::EMPTY;
        for peer in peers {
            let scope = (peer.clone(), tree_id.clone());
            let cursor = cursors.get(&scope).unwrap_or(&empty);
            let new_ids = database.ids_added(cursor, &latest).await?;
            self.queue.enqueue_batch(&peer, tree_id, new_ids)?;
            // Queued, not acknowledged. A recipient can pull to repair gaps
            // after queue overflow, terminal failure or restart.
            cursors.insert(scope, latest.clone());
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
                recipient: None,
                response: tx,
            })
            .await?;

        rx.await
            .map_err(|e| SyncError::Network(format!("Response channel error: {e}")))?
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
                recipient: None,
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

        let mut reverse_tips = None;
        match response {
            SyncResponse::Bootstrap(bootstrap_response) => {
                info!(peer = %peer_pubkey, tree = %tree_id, entry_count = bootstrap_response.all_entries.len() + 1, "Received bootstrap response");

                validate_bootstrap_response_tree(&tree_id, &bootstrap_response)?;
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
            SyncResponse::Incremental(incremental_response) => {
                if pull_only {
                    return Err(SyncError::SyncProtocolError(
                        "ticket bootstrap requires a full response, not incremental send-back"
                            .to_string(),
                    )
                    .into());
                }
                info!(peer = %peer_pubkey, tree = %tree_id, missing_count = incremental_response.missing_entries.len(), "Received incremental sync response");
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
                    incremental_response.missing_entries,
                    address,
                    peer_pubkey,
                    signing_key,
                )
                .await?;
                reverse_tips = Some(incremental_response.their_tips);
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
        // A failed reverse send does not undo verified transfer or a granted
        // pull relationship. Publish only after checking requested authority.
        let mut pending = vec![tree_id.clone()];
        let mut seen = std::collections::HashSet::new();
        while let Some(tree) = pending.pop() {
            if seen.insert(tree.clone()) {
                self.add_tree_sync(peer_pubkey, &tree).await?;
                pending.extend(self.database_dependencies(&tree).await?);
            }
        }

        if let Some(their_tips) = reverse_tips {
            self.send_incremental_reverse(address, peer_pubkey, &tree_id, &their_tips)
                .await?;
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
                        let (report, _) = self
                            .sync_one_tree_with_peer_at(
                                address,
                                peer_pubkey,
                                &tree,
                                signing_key,
                                &path,
                                bounds.as_ref(),
                            )
                            .await?;
                        Ok(report)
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
    /// This covers work pending when the engine processes the command. It reports
    /// discarded work not yet reported to a caller as well as failed attempts.
    /// Cancelling the wait does not acknowledge terminal discards.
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
            .await?;

        rx.await
            .map_err(|e| SyncError::Network(format!("Response channel error: {e}")))?
            .into_result()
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
mod response_tree_tests {
    use super::*;
    use protocol::{BootstrapResponse, IncrementalResponse};

    #[test]
    fn bootstrap_response_requires_requested_root() -> Result<()> {
        // Unsigned metadata-only fixtures exercise tree binding, not ingestion.
        let root_entry = Entry::root_builder().set_metadata("selected").build()?;
        let other_root = Entry::root_builder().set_metadata("other").build()?;
        let requested = root_entry.id();
        let mut response = BootstrapResponse {
            tree_id: requested.clone(),
            root_entry,
            all_entries: Vec::new(),
            key_approved: false,
            granted_permission: None,
        };
        validate_bootstrap_response_tree(&requested, &response)?;

        response.root_entry = other_root;
        assert!(matches!(
            validate_bootstrap_response_tree(&requested, &response),
            Err(Error::Sync(e)) if matches!(*e, SyncError::InvalidEntry(_))
        ));

        // Internal agreement between the envelope and root is not sufficient.
        response.tree_id = response.root_entry.id();
        assert!(matches!(
            validate_bootstrap_response_tree(&requested, &response),
            Err(Error::Sync(e)) if matches!(*e, SyncError::InvalidEntry(_))
        ));

        let child = Entry::builder(requested.clone())
            .add_parent(requested)
            .build()?;
        response.tree_id = child.id();
        response.root_entry = child;
        assert!(matches!(
            validate_bootstrap_response_tree(&response.tree_id, &response),
            Err(Error::Sync(e)) if matches!(*e, SyncError::InvalidEntry(_))
        ));
        Ok(())
    }

    #[test]
    fn incremental_response_requires_requested_tree() -> Result<()> {
        let requested = ID::from_bytes("selected");
        let mut response = IncrementalResponse {
            tree_id: requested.clone(),
            their_tips: Vec::new(),
            missing_entries: Vec::new(),
        };
        validate_incremental_response_tree(&requested, &response)?;

        response.tree_id = ID::from_bytes("other");
        assert!(matches!(
            validate_incremental_response_tree(&requested, &response),
            Err(Error::Sync(e)) if matches!(*e, SyncError::InvalidEntry(_))
        ));
        Ok(())
    }
}

#[cfg(test)]
mod reverse_send_tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    use crate::{
        Instance, NewAccount,
        auth::{AuthKey, crypto::create_challenge_response},
        backend::database::InMemory,
        store::DocStore,
        sync::{
            handler::SyncHandler,
            protocol::{
                BootstrapResponse, HandshakeResponse, IncrementalResponse, PROTOCOL_VERSION,
                RequestContext,
            },
            transports::{SyncTransport, http::HttpTransport},
        },
    };

    const LEGACY_RECEIPT_VERSION: u32 = 3;

    struct PublicPushPeer {
        key: PrivateKey,
        reply: Mutex<(u32, bool)>,
        requests: Mutex<Vec<&'static str>>,
        pull_response: Mutex<Option<SyncResponse>>,
        sent_entries: Mutex<Vec<ID>>,
    }

    #[async_trait::async_trait]
    impl SyncHandler for PublicPushPeer {
        async fn handle_request(&self, request: &SyncRequest, _: &RequestContext) -> SyncResponse {
            match request {
                SyncRequest::Handshake(request) => {
                    self.requests.lock().unwrap().push("handshake");
                    let (protocol_version, valid_signature) = *self.reply.lock().unwrap();
                    SyncResponse::Handshake(HandshakeResponse {
                        device_id: self.key.public_key(),
                        public_key: self.key.public_key(),
                        display_name: None,
                        protocol_version,
                        challenge_response: if valid_signature {
                            create_challenge_response(&request.challenge, &self.key)
                        } else {
                            Vec::new()
                        },
                        new_challenge: Vec::new(),
                        available_trees: Vec::new(),
                    })
                }
                SyncRequest::SyncTree(_) => {
                    self.requests.lock().unwrap().push("pull");
                    self.pull_response
                        .lock()
                        .unwrap()
                        .take()
                        .expect("unexpected pull")
                }
                SyncRequest::SendEntries(entries) => {
                    self.requests.lock().unwrap().push("payload");
                    self.sent_entries
                        .lock()
                        .unwrap()
                        .extend(entries.iter().map(Entry::id));
                    if self.reply.lock().unwrap().0 == LEGACY_RECEIPT_VERSION {
                        // Model failed ingestion on v3: a single-entry request still got Ack.
                        assert_eq!(entries.len(), 1);
                        return SyncResponse::Ack;
                    }
                    SyncResponse::entries_ingested(entries.len())
                }
                other => panic!("unexpected request: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn direct_public_send_requires_compatible_handshake() -> Result<()> {
        let (instance, _) = Instance::create_backend(
            Box::new(InMemory::new()),
            NewAccount::passwordless("sender"),
        )
        .await?;
        let sync = Sync::new(instance.clone()).await?;
        sync.register_transport("http", HttpTransport::builder())
            .await?;
        let db = Database::create(&instance, instance.signing_key()?.clone(), Doc::new()).await?;
        let root = instance.require_local_engine()?.get(db.root_id()).await?;
        let peer = Arc::new(PublicPushPeer {
            key: PrivateKey::generate(),
            reply: Mutex::new((LEGACY_RECEIPT_VERSION, true)),
            requests: Mutex::default(),
            pull_response: Mutex::default(),
            sent_entries: Mutex::default(),
        });
        let server = HttpTransport::builder().bind("127.0.0.1:0").build_sync()?;
        server.start_server(peer.clone()).await?;
        let address = Address::http(server.get_server_address()?);
        let expected = peer.key.public_key();
        let entries = vec![root];
        let send = |recipient: Option<&PublicKey>| {
            let recipient = recipient.cloned();
            let (sync, address, db, entries) = (&sync, &address, &db, &entries);
            async move {
                match recipient {
                    Some(key) => {
                        sync.send_missing_entries_to_peer(
                            address,
                            &key,
                            db.root_id(),
                            entries.clone(),
                        )
                        .await
                    }
                    None => sync.send_entries(entries, address).await,
                }
            }
        };
        let take_requests = || std::mem::take(&mut *peer.requests.lock().unwrap());

        assert!(
            matches!(send(None).await, Err(Error::Sync(e)) if matches!(*e, SyncError::PermissionDenied(_)))
        );
        send(Some(&expected)).await?; // A denied reverse send is skipped.
        assert!(
            take_requests().is_empty(),
            "check local access before dialing"
        );

        let tx = db.new_transaction().await?;
        tx.get_settings()?
            .set_global_auth_key(AuthKey::active(None, Permission::Read))
            .await?;
        tx.commit().await?;

        for recipient in [None, Some(&expected)] {
            *peer.reply.lock().unwrap() = (LEGACY_RECEIPT_VERSION, true);
            let result = send(recipient).await;
            let requests = take_requests();
            assert!(
                matches!(&result, Err(Error::Sync(e)) if matches!(**e,
                SyncError::ProtocolMismatch { expected: PROTOCOL_VERSION, received: LEGACY_RECEIPT_VERSION })),
                "{result:?}; requests: {requests:?}"
            );
            assert_eq!(requests, ["handshake"]);

            *peer.reply.lock().unwrap() = (PROTOCOL_VERSION, false);
            assert!(
                matches!(send(recipient).await, Err(Error::Sync(e)) if matches!(*e, SyncError::HandshakeFailed(_)))
            );
            assert_eq!(take_requests(), ["handshake"]);

            *peer.reply.lock().unwrap() = (PROTOCOL_VERSION, true);
            send(recipient).await?;
            assert_eq!(take_requests(), ["handshake", "payload"]);
        }
        assert!(
            matches!(send(Some(&PublicKey::random())).await, Err(Error::Sync(e)) if matches!(*e, SyncError::HandshakeFailed(_)))
        );
        assert_eq!(take_requests(), ["handshake"]);
        assert!(sync.list_peers().await?.is_empty());
        server.stop_server().await?;
        Ok(())
    }

    #[tokio::test]
    async fn foreground_pull_accepts_matching_bootstrap_and_incremental_responses() -> Result<()> {
        let (source, _) = Instance::create_backend(
            Box::new(InMemory::new()),
            NewAccount::passwordless("source"),
        )
        .await?;
        let signer = source.signing_key()?;
        let source_db = Database::create(&source, signer.clone(), Doc::new()).await?;
        let tree = source_db.root_id();

        // Make the tree public so the reverse send can use HTTP.
        let tx = source_db.new_transaction().await?;
        tx.get_settings()?
            .set_global_auth_key(AuthKey::active(None, Permission::Read))
            .await?;
        let shared_tip = tx.commit().await?;
        let peer = Arc::new(PublicPushPeer {
            key: PrivateKey::generate(),
            reply: Mutex::new((PROTOCOL_VERSION, true)),
            requests: Mutex::default(),
            pull_response: Mutex::new(Some(SyncResponse::Bootstrap(BootstrapResponse {
                tree_id: tree.clone(),
                root_entry: source_db.get_entry(tree).await?,
                all_entries: vec![source_db.get_entry(&shared_tip).await?],
                key_approved: false,
                granted_permission: None,
            }))),
            sent_entries: Mutex::default(),
        });
        let server = HttpTransport::builder().bind("127.0.0.1:0").build_sync()?;
        server.start_server(peer.clone()).await?;
        let address = Address::http(server.get_server_address()?);
        let expected = peer.key.public_key();
        let (recipient, _) = Instance::create_backend(
            Box::new(InMemory::new()),
            NewAccount::passwordless("recipient"),
        )
        .await?;
        let sync = Sync::new(recipient.clone()).await?;
        sync.register_transport("http", HttpTransport::builder())
            .await?;
        sync.register_peer(&expected, None).await?;

        assert!(Database::open(&recipient, tree).await.is_err());
        sync.sync_tree_with_peer_at(&address, &expected, tree, None, None)
            .await?;
        let local_db = Database::open(&recipient, tree)
            .await?
            .with_key(signer.clone());
        assert_eq!(local_db.get_entry(tree).await?.id(), *tree);
        assert_eq!(
            local_db.snapshot().await?.tips(),
            std::slice::from_ref(&shared_tip)
        );
        assert_eq!(*peer.requests.lock().unwrap(), ["pull"]);

        // Each replica appends independently from the shared bootstrap tip.
        let tx = local_db.new_transaction().await?;
        tx.get_store::<DocStore>("content")
            .await?
            .set_string("local", "left")
            .await?;
        let local_tip = tx.commit().await?;
        let tx = source_db.new_transaction().await?;
        tx.get_store::<DocStore>("content")
            .await?
            .set_string("remote", "right")
            .await?;
        let remote_tip = tx.commit().await?;
        assert_eq!(
            local_db.snapshot().await?.tips(),
            std::slice::from_ref(&local_tip)
        );
        let response = SyncResponse::Incremental(IncrementalResponse {
            tree_id: tree.clone(),
            their_tips: vec![remote_tip.clone()],
            missing_entries: vec![source_db.get_entry(&remote_tip).await?],
        });
        *peer.pull_response.lock().unwrap() = Some(response);

        sync.sync_tree_with_peer_at(&address, &expected, tree, None, None)
            .await?;
        let received = local_db.snapshot().await?;
        assert_eq!(received.tips().len(), 2);
        assert!(received.tips().contains(&remote_tip));
        assert!(received.tips().contains(&local_tip));
        assert_eq!(
            *peer.requests.lock().unwrap(),
            ["pull", "pull", "handshake", "payload"]
        );
        let sent = std::mem::take(&mut *peer.sent_entries.lock().unwrap());
        assert!(sent.contains(&local_tip));
        assert!(!sent.contains(&remote_tip));
        server.stop_server().await?;
        Ok(())
    }

    #[tokio::test]
    async fn send_entries_receipt_checked_by_direct_and_reverse_sends() -> Result<()> {
        let (instance, _) = Instance::create_backend(
            Box::new(InMemory::new()),
            NewAccount::passwordless("sender"),
        )
        .await?;
        let sync = Sync::new(instance.clone()).await?;
        let db = Database::create(&instance, instance.signing_key()?.clone(), Doc::new()).await?;
        let root = instance.require_local_engine()?.get(db.root_id()).await?;
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        sync.background_tx
            .set(super::super::BackgroundTask::command_stub(tx))
            .unwrap();
        let address = Address::http("unused by command stub");
        let key = PublicKey::random();

        for (count, receipt, accepted) in [
            (0, SyncResponse::Ack, true),
            (0, SyncResponse::Count(0), false),
            (1, SyncResponse::Ack, true),
            (1, SyncResponse::Count(1), false),
            (2, SyncResponse::Count(2), true),
            (2, SyncResponse::Count(1), false),
            (2, SyncResponse::Count(3), false),
            (2, SyncResponse::Ack, false),
            (2, SyncResponse::Error("ingestion failed".into()), false),
            (
                2,
                SyncResponse::BootstrapPending {
                    request_id: "pending".into(),
                    message: "pending".into(),
                },
                false,
            ),
        ] {
            for reverse in [false, true] {
                if reverse && count == 0 {
                    continue;
                }
                let entries = vec![root.clone(); count];
                let (result, ()) = tokio::join!(
                    async {
                        if reverse {
                            sync.send_missing_entries_to_peer(&address, &key, db.root_id(), entries)
                                .await
                        } else {
                            sync.send_entries(entries, &address).await
                        }
                    },
                    async {
                        let Some(SyncCommand::SendRequest {
                            request, response, ..
                        }) = rx.recv().await
                        else {
                            panic!("expected SendEntries command");
                        };
                        assert!(
                            matches!(*request, SyncRequest::SendEntries(entries) if entries.len() == count)
                        );
                        response.send(Ok(receipt.clone())).unwrap();
                    }
                );
                assert_eq!(
                    result.is_ok(),
                    accepted,
                    "{count} entries, {receipt:?}, reverse={reverse}: {result:?}"
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn reverse_send_skips_refusals_but_propagates_operational_errors() -> Result<()> {
        let (instance, _) = Instance::create_backend(
            Box::new(InMemory::new()),
            NewAccount::passwordless("sender"),
        )
        .await?;
        let sync = Sync::new(instance.clone()).await?;
        let db = Database::create(&instance, instance.signing_key()?.clone(), Doc::new()).await?;
        let entries = db.get_all_entries().await?;
        assert!(!entries.is_empty());
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        sync.background_tx
            .set(super::super::BackgroundTask::command_stub(tx))
            .unwrap();
        let address = Address::iroh("unused by command stub");
        let key = PublicKey::random();

        for (error, skipped) in [
            (SyncError::PermissionDenied("no Read grant".into()), true),
            (
                SyncError::AuthenticationFailed("invalid recipient proof".into()),
                true,
            ),
            (
                SyncError::RecipientProofUnsupported {
                    transport_type: "http".into(),
                },
                true,
            ),
            (SyncError::RequestOverloaded, false),
            (SyncError::Network("proof stream reset".into()), false),
            (
                SyncError::Timeout {
                    address: "peer".into(),
                    phase: crate::sync::TimeoutPhase::Request,
                    elapsed: std::time::Duration::from_secs(1),
                },
                false,
            ),
            (
                SyncError::ProtocolMismatch {
                    expected: 2,
                    received: 1,
                },
                false,
            ),
        ] {
            let expected = error.to_string();
            let (result, ()) = tokio::join!(
                sync.send_missing_entries_to_peer(&address, &key, db.root_id(), entries.clone()),
                async {
                    let command =
                        tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
                            .await
                            .expect("reverse send did not issue a command");
                    let Some(SyncCommand::SendRequest { response, .. }) = command else {
                        panic!("expected reverse send command");
                    };
                    assert!(response.send(Err(error.into())).is_ok());
                }
            );
            if skipped {
                assert!(
                    result.is_ok(),
                    "reverse refusal should be skipped: {result:?}"
                );
            } else {
                assert!(
                    matches!(&result, Err(Error::Sync(e)) if e.to_string() == expected),
                    "expected {expected}, got {result:?}"
                );
            }
        }
        Ok(())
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
