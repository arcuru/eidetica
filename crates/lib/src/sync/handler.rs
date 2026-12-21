//! Sync request handler trait and implementation.
//!
//! This module contains transport-agnostic handlers that process
//! sync requests and generate responses. These handlers can be
//! used by any transport implementation through the SyncHandler trait.

use std::{
    collections::{BTreeMap, HashMap, hash_map},
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use tokio::sync::Semaphore;
use tracing::{Instrument, debug, error, info, info_span, trace, warn};

use super::{
    account_sync_manager::AccountSyncManager,
    bootstrap_request_manager::{BootstrapRequest, BootstrapRequestManager, RequestStatus},
    peer_manager::PeerManager,
    peer_types::Address,
    protocol::{
        BootstrapResponse, HandshakeRequest, HandshakeResponse, IncrementalResponse,
        PROTOCOL_VERSION, RequestContext, SyncRequest, SyncRequestAuth, SyncResponse,
        SyncTreeRequest,
    },
    transports::http::HttpTransport,
};
use crate::{
    Database, Entry, Error, Instance, Result, Snapshot, WeakInstance,
    auth::{
        AuthSettings, Permission,
        crypto::{PublicKey, create_challenge_response, generate_challenge},
    },
    database::fold_settings_entries,
    entry::ID,
    store::SettingsStore,
    sync::error::SyncError,
};

/// Trait for handling sync requests with database access.
///
/// Implementations of this trait can process sync requests and generate
/// appropriate responses, with full access to the database backend for
/// storing and retrieving entries.
#[async_trait]
pub trait SyncHandler: Send + std::marker::Sync {
    /// Handle a sync request and generate an appropriate response.
    ///
    /// This is the main entry point for processing sync messages,
    /// regardless of which transport they arrived through.
    ///
    /// # Arguments
    /// * `request` - The sync request to process
    /// * `context` - Context about the request (remote address, etc.)
    ///
    /// # Returns
    /// The appropriate response for the given request.
    async fn handle_request(&self, request: &SyncRequest, context: &RequestContext)
    -> SyncResponse;

    /// Allow built-in listeners to share the Instance's inbound blob allowance.
    /// Custom handlers default to an independent allowance per listener.
    #[doc(hidden)]
    fn inbound_blob_slots(&self) -> Option<Arc<Semaphore>> {
        None
    }

    /// Serve a verified bao stream for a byte range of a blob.
    ///
    /// Returns the self-describing bao encoding for `range` of blob `cid` if held
    /// locally, or `None` if absent. Resolution is local-only, without Database
    /// authorization or recursive peer fetch. This is the binary blob path, separate from
    /// the JSON `handle_request`. The default returns an unsupported error;
    /// handlers that support blob reads must explicitly report absence.
    async fn serve_blob_range(
        &self,
        cid: &ID,
        _range: std::ops::Range<u64>,
    ) -> Result<Option<Vec<u8>>> {
        crate::backend::validate_blob_cid(cid)?;
        Err(blob_serving_unsupported())
    }

    /// Answer a blind availability query for explicitly named blobs.
    ///
    /// Returns one entry per requested CID, in order, from local storage only.
    /// The default returns an unsupported error, not a negative answer.
    async fn blob_availability(&self, cids: &[ID]) -> Result<Vec<bool>> {
        check_blob_availability_request(cids)?;
        Err(blob_serving_unsupported())
    }
}

fn blob_serving_unsupported() -> Error {
    std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "handler does not serve blobs",
    )
    .into()
}

/// Each slot covers one range or availability response at the full blob cap
/// plus Bao slack (4 × 65 MiB in total). This is a logical payload budget,
/// not an RSS bound: preparation, allocation and transport buffers cost extra.
pub(crate) fn new_inbound_blob_slots() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(4))
}

/// Reject an availability query that is too large or names a non-blob CID.
pub(crate) fn check_blob_availability_request(cids: &[ID]) -> Result<()> {
    if cids.len() > crate::blob::MAX_BLOB_AVAILABILITY_BATCH {
        return Err(SyncError::InvalidData(format!(
            "blob availability query names {} CIDs; at most {} are allowed",
            cids.len(),
            crate::blob::MAX_BLOB_AVAILABILITY_BATCH
        ))
        .into());
    }
    for cid in cids {
        crate::backend::validate_blob_cid(cid)?;
    }
    Ok(())
}

/// How far a request's timestamp may sit from our clock, in either direction.
///
/// Bounds how long a captured signature stays useful. Peers with clocks further
/// apart than this cannot sync — the window trades clock tolerance against
/// replay exposure.
const MAX_REQUEST_AGE_MS: u64 = 60_000;

fn check_request_freshness(now: u64, timestamp_ms: u64) -> Result<()> {
    if now.abs_diff(timestamp_ms) > MAX_REQUEST_AGE_MS {
        return Err(SyncError::AuthenticationFailed(
            "request timestamp outside the freshness window".to_string(),
        )
        .into());
    }
    Ok(())
}

/// In-memory single-use guard shared by all handlers of a live instance.
#[derive(Default)]
pub(crate) struct SpentRequestNonces {
    timestamps: Mutex<HashMap<(PublicKey, Vec<u8>), u64>>,
}

impl SpentRequestNonces {
    fn consume(&self, instance: &Instance, auth: &SyncRequestAuth) -> Result<()> {
        let mut spent = self
            .timestamps
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Recheck freshness under the lock: another handler may already have
        // expired this nonce since the signature and timestamp were checked.
        let now = instance.clock().now_millis();
        check_request_freshness(now, auth.timestamp_ms)?;

        // Retain only nonces whose timestamps are still in the freshness window.
        spent.retain(|_, timestamp_ms| now.abs_diff(*timestamp_ms) <= MAX_REQUEST_AGE_MS);
        let hash_map::Entry::Vacant(slot) = spent.entry((auth.key.clone(), auth.nonce.clone()))
        else {
            return Err(
                SyncError::AuthenticationFailed("request nonce already spent".to_string()).into(),
            );
        };
        slot.insert(auth.timestamp_ms);
        Ok(())
    }
}

/// Default implementation of SyncHandler with database backend access.
pub struct SyncHandlerImpl {
    instance: WeakInstance,
    sync_tree_id: ID,
    blob_slots: Arc<Semaphore>,
}

impl SyncHandlerImpl {
    /// Create a new SyncHandlerImpl with the given instance.
    ///
    /// # Arguments
    /// * `instance` - Database instance for storing and retrieving entries
    /// * `sync_tree_id` - Root ID of the sync database for storing bootstrap requests
    pub fn new(instance: Instance, sync_tree_id: ID) -> Self {
        Self {
            instance: instance.downgrade(),
            sync_tree_id,
            blob_slots: instance.inbound_blob_slots().clone(),
        }
    }

    /// Authenticate a request that is about to be served data.
    ///
    /// Returns the key the caller has proven it holds. Checks, in order:
    /// the signature covers *this* request to *us*, the request is fresh, and
    /// its nonce has not been spent.
    ///
    /// This proves key possession, not authorization at a database cut.
    fn authenticate_request(&self, request: &SyncTreeRequest) -> Result<PublicKey> {
        let key = self.verify_request_signature(request)?;
        let auth = request.auth.as_ref().expect("signature was verified");
        let instance = self.instance()?;
        instance.spent_request_nonces().consume(&instance, auth)?;
        Ok(key)
    }

    /// Verify possession without consuming the request nonce.
    ///
    /// Manual bootstrap retries prove who is asking but disclose no data. The
    /// nonce is consumed only if the request later reaches a path that serves
    /// entries.
    fn verify_request_signature(&self, request: &SyncTreeRequest) -> Result<PublicKey> {
        let auth = request
            .auth
            .as_ref()
            .ok_or_else(|| SyncError::AuthenticationRequired(request.tree_id.to_string()))?;
        let instance = self.instance()?;
        auth.verify_request(
            &instance.id(),
            &request.tree_id,
            &request.our_tips,
            &request.dependency_path,
            request.bounds.as_ref(),
            request.requested_permission,
        )
        .map_err(|_| SyncError::AuthenticationFailed("invalid request signature".to_string()))?;
        check_request_freshness(instance.clock().now_millis(), auth.timestamp_ms)?;
        Ok(auth.key.clone())
    }

    /// Public history needs no credentials; private history requires a key
    /// authorized at the exact Verified cut being served.
    async fn authorize_read(
        &self,
        request: &SyncTreeRequest,
        snapshot: &Snapshot,
        auth: &AuthSettings,
    ) -> Result<()> {
        if super::history::public_read(auth) {
            return Ok(());
        }
        let key = self.authenticate_request(request)?;
        if !super::history::grants_at(
            &self.instance()?,
            &request.tree_id,
            snapshot,
            auth,
            &key,
            Permission::Read,
        )
        .await?
        {
            return Err(
                SyncError::PermissionDenied("not authorized to read this database".into()).into(),
            );
        }
        Ok(())
    }

    /// Historical access is entitlement to this snapshot, not current data.
    /// A current reader can also select any ancestry of its current snapshot.
    async fn authorize_snapshot(
        &self,
        tree: &ID,
        snapshot: &crate::Snapshot,
        key: &PublicKey,
    ) -> Result<()> {
        let instance = self.instance()?;
        if super::history::can_read_at(&instance, tree, snapshot, key).await? {
            return Ok(());
        }
        let backend = instance.require_local_engine()?;
        let current = backend.verified_snapshot(tree).await?;
        if !current.is_empty()
            && current != *snapshot
            && backend
                .check_targets_reachable_from(tree, &current, snapshot)
                .await?
                == crate::backend::Reachability::Reachable
            && super::history::can_read_at(&instance, tree, &current, key).await?
        {
            return Ok(());
        }
        Err(SyncError::PermissionDenied("not authorized for the selected history".into()).into())
    }

    async fn handle_passive_read(
        &self,
        tree_id: &ID,
        agent: &ID,
        tips: &Snapshot,
        auth: &SyncRequestAuth,
    ) -> Result<IncrementalResponse> {
        let instance = self.instance()?;
        auth.verify_passive(&instance.id(), tree_id, agent, tips)?;
        instance.spent_request_nonces().consume(&instance, auth)?;
        if !self.is_database_sync_enabled(tree_id).await {
            return Err(SyncError::PermissionDenied("database sync is not enabled".into()).into());
        }

        let snapshot =
            super::passive::authorized_snapshot(&instance, tree_id, agent, &auth.key).await?;
        let missing_entries = self
            .find_missing_entries_for_peer(snapshot.tips(), tips.tips())
            .await?;
        Ok(IncrementalResponse {
            tree_id: tree_id.clone(),
            their_tips: snapshot.into_tips(),
            missing_entries,
        })
    }

    async fn handle_bounded_sync(&self, request: &SyncTreeRequest) -> Result<SyncResponse> {
        use crate::{Snapshot, backend::Reachability};
        let path = &request.dependency_path;
        // Reject wire fan-out and malformed paths before backend traversal.
        if path.len() > super::MAX_DEPENDENCY_DEPTH {
            return Err(
                SyncError::PermissionDenied("dependency path exceeds depth bound".into()).into(),
            );
        }
        if let Some(bounds) = &request.bounds
            && (bounds.path_snapshots.len() != path.len()
                || std::iter::once(&bounds.snapshot)
                    .chain(&bounds.path_snapshots)
                    .any(|s| s.is_empty() || s.len() > 64))
        {
            return Err(SyncError::PermissionDenied("invalid snapshot bounds".into()).into());
        }
        let root = path.first().unwrap_or(&request.tree_id);
        if !self.is_database_sync_enabled(root).await {
            return Err(SyncError::PermissionDenied(format!("Tree not found: {root}")).into());
        }
        let key = self.authenticate_request(request)?;
        if request
            .requesting_key
            .as_ref()
            .is_some_and(|claimed| *claimed != key)
        {
            return Err(
                SyncError::AuthenticationFailed("claimed key differs from signer".into()).into(),
            );
        }
        let instance = self.instance()?;
        let backend = instance.require_local_engine()?;
        let mut snapshot = match &request.bounds {
            Some(bounds) if path.is_empty() => bounds.snapshot.clone(),
            Some(bounds) => bounds.path_snapshots[0].clone(),
            None => backend.verified_snapshot(root).await?,
        };
        if request.bounds.is_some() {
            self.authorize_snapshot(root, &snapshot, &key).await?;
        } else if !super::history::can_read_at(&instance, root, &snapshot, &key).await? {
            return Err(SyncError::PermissionDenied(
                "not authorized for the selected history".into(),
            )
            .into());
        }
        let root_claims = if path.is_empty() {
            Vec::new()
        } else {
            super::history::required_snapshots(&instance, root, &snapshot)
                .await?
                .paths
        };
        let mut selected_path = vec![snapshot.clone()];
        let mut parent = root;
        for (index, child) in path
            .iter()
            .skip(1)
            .chain(std::iter::once(&request.tree_id))
            .enumerate()
        {
            if path.is_empty() {
                break;
            }
            // Explicit local serving choices win, including policy read errors.
            let sync_tree = self.get_sync_tree().await?;
            let txn = sync_tree.new_transaction().await?;
            if AccountSyncManager::new(&txn)
                .get_combined_settings(child)
                .await?
                .is_some_and(|settings| !settings.sync_enabled)
            {
                return Err(SyncError::PermissionDenied(format!("Tree not found: {child}")).into());
            }
            super::history::verified_entries(&instance, parent, &snapshot).await?;
            let required = super::history::required_snapshots(&instance, parent, &snapshot).await?;
            let mut allowed: Vec<_> = required
                .required
                .get(child)
                .into_iter()
                .flatten()
                .map(|(snapshot, _)| snapshot.clone())
                .collect();
            // A Verified root entry can require a newer nested proof than the
            // middle database's configured pointer. Match its exact signed
            // prefix, not arbitrary client-provided child bounds.
            for (_, claim) in &root_claims {
                if claim.get(index).is_some_and(|step| step.tree == *child)
                    && claim[..index]
                        .iter()
                        .zip(path.iter().skip(1).zip(selected_path.iter().skip(1)))
                        .all(|(step, (tree, snapshot))| {
                            step.tree == *tree
                                && crate::Snapshot::from(step.tips.clone()) == *snapshot
                        })
                {
                    allowed.push(claim[index].tips.clone().into());
                }
            }
            if allowed.is_empty() {
                return Err(SyncError::PermissionDenied(
                    "child is not required by the selected history".into(),
                )
                .into());
            }
            let allowed = Snapshot::from(
                allowed
                    .iter()
                    .flat_map(|s| s.iter().cloned())
                    .collect::<Vec<_>>(),
            );
            let selected = match &request.bounds {
                Some(bounds) if index + 1 == path.len() => bounds.snapshot.clone(),
                Some(bounds) => bounds.path_snapshots[index + 1].clone(),
                None => allowed.clone(),
            };
            if backend
                .check_targets_reachable_from(child, &allowed, &selected)
                .await?
                != Reachability::Reachable
            {
                return Err(SyncError::PermissionDenied(
                    "snapshot exceeds required dependency history".into(),
                )
                .into());
            }
            selected_path.push(selected.clone());
            snapshot = selected;
            parent = child;
        }
        let entries =
            super::history::verified_entries(&instance, &request.tree_id, &snapshot).await?;
        if request.our_tips.is_empty() {
            let root_entry = entries
                .iter()
                .find(|e| e.id() == request.tree_id)
                .expect("complete verified history includes its root")
                .clone();
            Ok(SyncResponse::Bootstrap(BootstrapResponse {
                tree_id: request.tree_id.clone(),
                root_entry,
                all_entries: entries
                    .into_iter()
                    .filter(|e| e.id() != request.tree_id)
                    .collect(),
                key_approved: false,
                granted_permission: None,
            }))
        } else {
            Ok(SyncResponse::Incremental(IncrementalResponse {
                tree_id: request.tree_id.clone(),
                their_tips: snapshot.tips().to_vec(),
                missing_entries: self
                    .find_missing_entries_for_peer(&snapshot, &request.our_tips)
                    .await?,
            }))
        }
    }

    /// Upgrade the weak instance reference to a strong reference.
    pub(super) fn instance(&self) -> Result<Instance> {
        self.instance
            .upgrade()
            .ok_or_else(|| SyncError::InstanceDropped.into())
    }

    /// Get access to the sync tree for bootstrap request management.
    ///
    /// # Returns
    /// A Database instance for the sync tree with device key authentication.
    async fn get_sync_tree(&self) -> Result<Database> {
        // Load sync tree with the device key
        let instance = self.instance()?;
        let signing_key = instance.signing_key()?.clone();
        Ok(Database::open(&instance, &self.sync_tree_id)
            .await?
            .with_key(signing_key))
    }

    /// Resolve an explicit bootstrap request under the lifecycle lock.
    ///
    /// Rejected history wins over current authority; otherwise live authority
    /// approves immediately and a missing grant creates or resumes a pending
    /// record.
    async fn resolve_bootstrap_request(
        &self,
        sync_request: &SyncTreeRequest,
        requesting_key_name: &str,
        require_direct_key: bool,
    ) -> Result<BootstrapRequestOutcome> {
        let tree_id = &sync_request.tree_id;
        let requesting_key = sync_request
            .requesting_key
            .as_ref()
            .expect("explicit bootstrap request has a requesting key");
        let requested_permission = sync_request
            .requested_permission
            .expect("explicit bootstrap request has a requested permission");
        let sync_tree = self.get_sync_tree().await?;
        let instance = self.instance()?;
        let lock = instance.tree_lock(&self.sync_tree_id);
        sync_tree.snapshot().await?;
        let guard = lock.lock_owned().await;
        let snapshot = Snapshot::from(sync_tree.verified_frontier().await?);
        let txn = sync_tree.new_transaction_at(&snapshot).await?;
        let manager = BootstrapRequestManager::new(&txn);

        if let Some((request_id, request)) = manager
            .find_existing_request(
                tree_id,
                requesting_key,
                &requested_permission,
                require_direct_key,
            )
            .await?
        {
            match request.status {
                RequestStatus::Rejected { .. } => {
                    return Ok(BootstrapRequestOutcome::Rejected(request_id));
                }
                RequestStatus::Pending => {
                    if super::bootstrap::request_satisfied(
                        &instance,
                        tree_id,
                        requesting_key,
                        &requested_permission,
                        require_direct_key,
                    )
                    .await?
                    {
                        return Ok(BootstrapRequestOutcome::Approved);
                    }
                    return Ok(BootstrapRequestOutcome::Pending(request_id));
                }
                RequestStatus::Approved { .. } => {
                    if super::bootstrap::request_satisfied(
                        &instance,
                        tree_id,
                        requesting_key,
                        &requested_permission,
                        require_direct_key,
                    )
                    .await?
                    {
                        return Ok(BootstrapRequestOutcome::Approved);
                    }
                }
            }
        }

        if super::bootstrap::request_satisfied(
            &instance,
            tree_id,
            requesting_key,
            &requested_permission,
            require_direct_key,
        )
        .await?
        {
            return Ok(BootstrapRequestOutcome::Approved);
        }

        let request = BootstrapRequest {
            tree_id: tree_id.clone(),
            requesting_pubkey: requesting_key.clone(),
            requesting_key_name: requesting_key_name.to_string(),
            requested_permission,
            require_direct_key,
            timestamp: self.instance()?.clock().now_rfc3339(),
            status: RequestStatus::Pending,
            // TODO: We need to get the actual peer address from the transport layer
            // For now, use a placeholder that will need to be fixed when implementing notifications
            peer_address: Address {
                transport_type: "unknown".to_string(),
                address: "unknown".to_string(),
            },
            // TODO(bootstrap-metadata-bound): `metadata` is unbounded, remote-supplied
            // data persisted to the system sync tree before any approval decision. A
            // hostile peer can spam large/many pending requests (storage/DoS on the
            // multi-tenant boundary). Bound the metadata size here, and cap pending
            // requests per peer, before this is exposed to untrusted peers. Note the
            // `Doc` is already deserialized at the protocol layer ahead of the
            // sync-enabled gate, so the size cap ideally belongs there too.
            metadata: sync_request.metadata.clone(),
        };

        let request_id = manager.store_request(request).await?;
        txn.commit_under_tree_lock(guard).await?;

        Ok(BootstrapRequestOutcome::Pending(request_id))
    }
}

enum BootstrapRequestOutcome {
    Pending(String),
    Rejected(String),
    Approved,
}

/// HTTP has no verified inbound device identity or return route. Even a
/// successful, signed tree pull says nothing about where to push future writes.
fn allows_incoming_route_updates(context: &RequestContext) -> bool {
    !context
        .remote_address
        .as_ref()
        .is_some_and(|addr| addr.transport_type == HttpTransport::TRANSPORT_TYPE)
}

#[async_trait]
impl SyncHandler for SyncHandlerImpl {
    async fn handle_request(
        &self,
        request: &SyncRequest,
        context: &RequestContext,
    ) -> SyncResponse {
        let sync = self.instance.upgrade().and_then(|instance| instance.sync());
        let _admission = match sync.as_ref().map(|sync| sync.admit_peer_work()).transpose() {
            Ok(guard) => guard,
            Err(error) => return SyncResponse::Error(error.to_string()),
        };
        match request {
            SyncRequest::Handshake(handshake_req) => {
                debug!("Received handshake request");
                self.handle_handshake(handshake_req, context).await
            }
            SyncRequest::SyncTree(sync_req) => {
                debug!(tree_id = %sync_req.tree_id, tips_count = sync_req.our_tips.len(), "Received sync tree request");
                self.handle_sync_tree(sync_req, context).await
            }
            SyncRequest::PassiveRead {
                tree_id,
                agent,
                tips,
                auth,
            } => match self.handle_passive_read(tree_id, agent, tips, auth).await {
                Ok(response) => SyncResponse::PassiveRead(response),
                Err(_) => SyncResponse::Error("Passive read denied".into()),
            },
            SyncRequest::SendEntries(entries) => {
                // Process and store the received entries
                let count = entries.len();
                info!(count = count, "Received entries for synchronization");

                let instance = match self.instance() {
                    Ok(i) => i,
                    Err(e) => return SyncResponse::Error(format!("Instance dropped: {e}")),
                };

                // Group entries by tree_id so we can fire callbacks per-database.
                // BTreeMap so iteration order is deterministic (sorted by id);
                // sender order within a tree is preserved by per-tree push order.
                //
                // Root entries declare an empty `tree.root` and act as their
                // own tree_id. Non-root entries always carry a tree_id;
                // well-formed peers should never send a non-root entry with
                // `root() == None`. If they do, the entry ends up filed under
                // its own id and parent-existence checks downstream reject it.
                let mut by_tree: BTreeMap<ID, Vec<Entry>> = BTreeMap::new();
                for entry in entries {
                    let tree_id = entry.root().unwrap_or_else(|| entry.id());
                    by_tree.entry(tree_id).or_default().push(entry.clone());
                }

                let mut stored_count = 0usize;
                for (tree_id, tree_entries) in by_tree {
                    let batch_size = tree_entries.len();
                    // Entries arrive over the wire without per-entry signature
                    // verification; `put_remote_entries` stores them
                    // Unverified so a future re-verification pass can promote
                    // them.
                    match instance.put_remote_entries(&tree_id, tree_entries).await {
                        Ok(_) => {
                            stored_count += batch_size;
                            debug!(tree_id = %tree_id, requested = batch_size, stored = batch_size, "Stored entries");
                        }
                        Err(e) => {
                            error!(tree_id = %tree_id, error = %e, "Failed to store entries batch");
                        }
                    }
                }

                debug!(
                    received = count,
                    stored = stored_count,
                    "Completed entry synchronization"
                );
                if count <= 1 {
                    SyncResponse::Ack
                } else {
                    SyncResponse::Count(stored_count)
                }
            }
        }
    }

    fn inbound_blob_slots(&self) -> Option<Arc<Semaphore>> {
        Some(self.blob_slots.clone())
    }

    /// Serve a verified bao stream of a blob range by CID — the sole way a peer
    /// fetches blob bytes (both partial reads and, via a `0..cap` range, whole
    /// blobs go through here).
    ///
    /// Blob reads are deliberately unauthorized: a peer that names a CID gets
    /// the bytes, with no per-blob or per-Database check. A CID is not a
    /// secret — predictable content can be hashed by anyone — so this is a
    /// policy choice, not a confidentiality guarantee. What the peer cannot do
    /// is discover anything it did not name: only the requested CID is
    /// answered, a CID we lack returns nothing (`None` → 404), and there is no
    /// list, prefix or summary form. The returned stream is self-verifying —
    /// every parent and leaf hashes to the CID as the receiver decodes — so the
    /// bytes need no separate trust step on the far side.
    async fn serve_blob_range(
        &self,
        cid: &ID,
        range: std::ops::Range<u64>,
    ) -> Result<Option<Vec<u8>>> {
        // Local only: never recurse into peer fetch or refresh retention.
        // SQL reads the persisted outboard and chunk-aligned window; InMemory
        // rehashes the whole resident blob to derive its outboard.
        let instance = self.instance()?;
        instance.encode_blob_range_for_peer(cid, range).await
    }

    /// Answer a blind availability query from local storage only. Like range
    /// serving, it never fetches from other peers or records retention.
    async fn blob_availability(&self, cids: &[ID]) -> Result<Vec<bool>> {
        check_blob_availability_request(cids)?;
        let instance = self.instance()?;
        let mut available = Vec::with_capacity(cids.len());
        for cid in cids {
            available.push(instance.has_blob_local(cid).await?);
        }
        Ok(available)
    }
}

impl SyncHandlerImpl {
    /// Get the highest permission level a key has in the database's auth settings.
    ///
    /// This looks up all permissions the key has (direct + global wildcard) and returns
    /// the highest one. Used for auto-detecting permissions during bootstrap.
    ///
    /// # Arguments
    /// * `tree_id` - The database/tree ID to check auth settings for
    /// * `requesting_pubkey` - The public key to look up
    ///
    /// # Returns
    /// - `Ok(Some(Permission))` if key has any permissions
    /// - `Ok(None)` if key not found in auth settings
    /// - `Err` if database access fails
    async fn get_key_highest_permission(
        &self,
        tree_id: &ID,
        requesting_pubkey: &PublicKey,
    ) -> Result<Option<Permission>> {
        let instance = self.instance()?;
        let snapshot = instance
            .require_local_engine()?
            .verified_snapshot(tree_id)
            .await?;
        let auth = fold_settings_entries(
            &super::history::verified_entries(&instance, tree_id, &snapshot).await?,
        )?;
        Ok(auth
            .find_all_sigkeys_for_pubkey(requesting_pubkey)
            .first()
            .map(|(_, p)| *p))
    }

    /// Check that the caller signed this request with `claimed_key`.
    ///
    /// Named-key bootstrap requests enter a persistent lifecycle and may expose
    /// its status, so possession is required even when the database is public.
    /// This validation is non-consuming; the nonce is spent only if entries are
    /// served.
    fn prove_possession(&self, request: &SyncTreeRequest, claimed_key: &PublicKey) -> Result<()> {
        let proven = self.verify_request_signature(request)?;
        if proven != *claimed_key {
            return Err(SyncError::AuthenticationFailed(format!(
                "request is signed by {proven}, which is not the claimed key {claimed_key}"
            ))
            .into());
        }
        Ok(())
    }

    /// Check if a database requires authentication for unauthenticated requests.
    ///
    /// This method checks if the database requires authentication for bootstrap requests
    /// that don't provide credentials. A database allows unauthenticated access if:
    /// 1. It has no auth settings configured at all (empty auth), OR
    /// 2. It has a global `*` permission configured that allows unauthenticated access
    ///
    /// # Arguments
    /// * `tree_id` - The database/tree ID to check auth configuration for
    ///
    /// # Returns
    /// - `Ok(true)` if database requires authentication (has auth but no global permission)
    /// - `Ok(false)` if database allows unauthenticated access (no auth or has global permission)
    /// - `Err` if the check fails
    async fn check_if_database_has_auth(&self, tree_id: &ID) -> Result<bool> {
        let database = Database::open(&self.instance()?, tree_id).await?;
        let transaction = database.new_transaction().await?;
        let settings_store = SettingsStore::new(&transaction)?;

        let auth_settings = settings_store.auth_snapshot().await?;

        // Check if auth settings is completely empty (no auth configured)
        if auth_settings.as_doc().is_empty() {
            debug!(
                tree_id = %tree_id,
                "Database has no auth configured - allowing unauthenticated access"
            );
            return Ok(false); // No auth required
        }

        // Auth is configured - check if there's an Active global permission
        if let Ok(global_key) = auth_settings.get_global_key()
            && global_key.is_active()
        {
            debug!(
                tree_id = %tree_id,
                global_permission = ?global_key.permissions(),
                "Database has global permission - allowing unauthenticated access"
            );
            return Ok(false); // Global permission allows unauthenticated access
        }

        // Auth is configured but no global permission - require authentication
        debug!(
            tree_id = %tree_id,
            "Database has auth configured without global permission - requiring authentication"
        );
        Ok(true) // Auth required
    }

    /// Check if a database has sync enabled by at least one user.
    ///
    /// This is a security-critical check that determines if a database should accept
    /// any sync requests at all. A database is only eligible for sync if at least one
    /// user has it in their preferences with `sync_enabled: true`.
    ///
    /// # Security
    /// This method implements fail-closed behavior:
    /// - Returns `false` on any error (no information leakage)
    /// - Returns `false` if no users have the database in preferences
    /// - Returns `false` if combined_settings.sync_enabled is false
    /// - Only returns `true` if explicitly enabled
    ///
    /// # Arguments
    /// * `tree_id` - The ID of the database to check
    ///
    /// # Returns
    /// `true` if the database has sync enabled, `false` otherwise (including errors)
    async fn is_database_sync_enabled(&self, tree_id: &ID) -> bool {
        let instance = match self.instance() {
            Ok(i) => i,
            Err(_) => return false, // Fail closed
        };

        let signing_key = match instance.signing_key() {
            Ok(k) => k.clone(),
            Err(_) => return false, // Fail closed
        };

        let sync_database = match Database::open(&instance, &self.sync_tree_id).await {
            Ok(db) => db.with_key(signing_key),
            Err(_) => return false, // Fail closed
        };

        let transaction = match sync_database.new_transaction().await {
            Ok(tx) => tx,
            Err(_) => return false, // Fail closed
        };

        // Directly tracked databases use their own combined settings. Durable
        // delegated replicas inherit from the parent that caused acquisition;
        // a later direct tracking record naturally takes precedence.
        let user_mgr = AccountSyncManager::new(&transaction);
        let peer_mgr = PeerManager::new(&transaction);
        match peer_mgr.inherited_settings(tree_id, &user_mgr).await {
            Ok(Some(settings)) => settings.sync_enabled,
            _ => false, // Fail closed: no settings or error
        }
    }

    /// Register an incoming peer and add their addresses to the peer list.
    ///
    /// This method registers a peer that initiated a connection to us during handshake.
    /// It adds both the peer-advertised addresses and the transport-provided remote address.
    ///
    /// # Arguments
    /// * `peer_pubkey` - The peer's public key
    /// * `display_name` - Optional display name for the peer
    /// * `advertised_addresses` - Addresses the peer advertised in their handshake
    /// * `remote_address` - The actual address from which the connection originated
    ///
    /// # Returns
    /// Result indicating success or failure of registration
    async fn register_incoming_peer(
        &self,
        peer_pubkey: &PublicKey,
        display_name: Option<&str>,
        advertised_addresses: &[Address],
        remote_address: &Option<Address>,
    ) -> Result<()> {
        let sync_tree = self.get_sync_tree().await?;
        let instance = self.instance()?;
        sync_tree.snapshot().await?;
        let guard = instance.tree_lock(sync_tree.root_id()).lock_owned().await;
        let snapshot = Snapshot::from(sync_tree.verified_frontier().await?);
        let txn = sync_tree.new_transaction_at(&snapshot).await?;
        let peer_manager = PeerManager::new(&txn);
        if let Some(existing) = peer_manager.get_peer_info(peer_pubkey).await?
            && advertised_addresses
                .iter()
                .chain(remote_address.iter())
                .all(|addr| existing.addresses.contains(addr))
        {
            return Ok(());
        }

        // Try to register the peer (ignore if already exists)
        match peer_manager.register_peer(peer_pubkey, display_name).await {
            Ok(()) => {
                info!(peer_pubkey = %peer_pubkey, "Registered new incoming peer");
            }
            Err(Error::Sync(ref e)) if matches!(**e, SyncError::PeerAlreadyExists(_)) => {
                debug!(peer_pubkey = %peer_pubkey, "Peer already registered, updating addresses");
            }
            Err(e) => return Err(e),
        }

        // Add all advertised addresses
        for addr in advertised_addresses {
            if let Err(e) = peer_manager.add_address(peer_pubkey, addr.clone()).await {
                warn!(peer_pubkey = %peer_pubkey, address = ?addr, error = %e, "Failed to add advertised address");
            }
        }

        // Add the remote address from transport if available
        if let Some(addr) = remote_address
            && let Err(e) = peer_manager.add_address(peer_pubkey, addr.clone()).await
        {
            warn!(peer_pubkey = %peer_pubkey, address = ?addr, error = %e, "Failed to add remote address");
        }

        txn.commit_under_tree_lock(guard).await?;
        Ok(())
    }

    /// Track tree/peer sync relationship when a peer requests a tree.
    ///
    /// This method adds the tree to the peer's sync list, enabling bidirectional
    /// sync for the requested tree. This is critical for `sync_on_commit` to work
    /// in both directions.
    ///
    /// # Arguments
    /// * `tree_id` - The ID of the tree being requested
    /// * `peer_pubkey` - The public key of the peer requesting the tree (device key, not auth key)
    ///
    /// # Returns
    /// Result indicating success or failure
    async fn track_tree_sync_relationship(
        &self,
        tree_id: &ID,
        peer_pubkey: &PublicKey,
    ) -> Result<()> {
        let sync_tree = self.get_sync_tree().await?;
        let instance = self.instance()?;
        sync_tree.snapshot().await?;
        let guard = instance.tree_lock(sync_tree.root_id()).lock_owned().await;
        let snapshot = Snapshot::from(sync_tree.verified_frontier().await?);
        let txn = sync_tree.new_transaction_at(&snapshot).await?;
        let peer_manager = PeerManager::new(&txn);

        if peer_manager
            .is_tree_synced_with_peer(peer_pubkey, tree_id)
            .await?
        {
            return Ok(());
        }
        peer_manager.add_tree_sync(peer_pubkey, tree_id).await?;
        txn.commit_under_tree_lock(guard).await?;

        debug!(tree_id = %tree_id, peer_pubkey = %peer_pubkey, "Tracked tree/peer sync relationship");
        Ok(())
    }

    /// Handle a handshake request from a peer.
    async fn handle_handshake(
        &self,
        request: &HandshakeRequest,
        context: &RequestContext,
    ) -> SyncResponse {
        async move {
            debug!(
                peer_device_id = %request.device_id,
                peer_public_key = %request.public_key,
                display_name = ?request.display_name,
                protocol_version = request.protocol_version,
                "Processing handshake request"
            );

            // Check protocol version compatibility
            if request.protocol_version != PROTOCOL_VERSION {
                warn!(
                    expected = PROTOCOL_VERSION,
                    received = request.protocol_version,
                    "Protocol version mismatch"
                );
                return SyncResponse::Error(format!(
                    "Protocol version mismatch: expected {}, got {}",
                    PROTOCOL_VERSION, request.protocol_version
                ));
            }

            // Get device signing key from backend
            let instance = match self.instance() {
                Ok(i) => i,
                Err(e) => {
                    error!(error = %e, "Failed to get instance");
                    return SyncResponse::Error(format!("Failed to get instance: {e}"));
                }
            };
            let signing_key = match instance.signing_key() {
                Ok(k) => k.clone(),
                Err(e) => {
                    error!(error = %e, "Failed to get device key");
                    return SyncResponse::Error(format!("Failed to get device key: {e}"));
                }
            };

            // Generate device ID and public key from signing key
            let public_key = signing_key.public_key();
            let device_id = public_key.clone(); // Device ID is the public key

            // Sign the challenge with our device key to prove identity
            let challenge_response = create_challenge_response(&request.challenge, &signing_key);

            // Generate a new challenge for mutual authentication
            let new_challenge = generate_challenge();

            // Get available trees for discovery
            let available_trees = self.get_available_trees().await;

            // Do not let an incoming HTTP handshake change even an existing
            // peer's addresses: those addresses can carry pushes for other trees.
            if allows_incoming_route_updates(context)
                && let Err(e) = self.register_incoming_peer(&request.public_key, request.display_name.as_deref(), &request.listen_addresses, &context.remote_address).await
            {
                // Log the error but don't fail the handshake - peer registration is best-effort
                warn!(peer_pubkey = %request.public_key, error = %e, "Failed to register incoming peer");
            }

            info!(
                our_device_id = %device_id,
                peer_device_id = %request.device_id,
                tree_count = available_trees.len(),
                "Handshake completed successfully"
            );

            SyncResponse::Handshake(HandshakeResponse {
                device_id,
                public_key,
                display_name: Some("Eidetica Peer".to_string()),
                protocol_version: PROTOCOL_VERSION,
                challenge_response,
                new_challenge,
                available_trees,
            })
        }
        .instrument(info_span!("handle_handshake", peer = %request.device_id))
        .await
    }

    /// Handle a unified sync tree request (bootstrap or incremental).
    ///
    /// This method routes between two sync modes:
    /// 1. **Bootstrap**: When peer has no tips (empty database), sends complete tree
    /// 2. **Incremental**: When peer has existing tips, sends only new entries
    ///
    /// # Bootstrap Authentication
    /// During bootstrap, if the peer provides authentication credentials:
    /// - `requesting_key`: Public key to add
    /// - `requesting_key_name`: Name for the key
    /// - `requested_permission`: Access level requested
    /// - `auth`: Proof that the requester holds `requesting_key`
    ///
    /// The handler will evaluate the bootstrap policy and either:
    /// - Auto-approve a proven key with existing authority
    /// - Store a proven request for manual approval
    /// - Proceed anonymously only when no named-key request is made and the
    ///   database is public
    async fn handle_sync_tree(
        &self,
        request: &SyncTreeRequest,
        context: &RequestContext,
    ) -> SyncResponse {
        async move {
            trace!(tree_id = %request.tree_id, "Processing sync tree request");
            let membership = request.auth.as_ref().is_some_and(SyncRequestAuth::requires_direct_key);
            if membership && (request.requesting_key.is_none()
                || request.requesting_key_name.as_deref().is_none_or(str::is_empty)
                || request.requested_permission.is_none())
            {
                return SyncResponse::Error("membership requires a named key and permission".to_owned());
            }

            // History/dependency pulls never enter the full-replica or grant
            // lifecycle paths: their admission and response share one bound.
            if request.bounds.is_some() || !request.dependency_path.is_empty() {
                return match self.handle_bounded_sync(request).await {
                    Ok(response) => response,
                    Err(Error::Auth(_)) => SyncResponse::Error(
                        SyncError::PermissionDenied("not authorized for the selected history".into()).to_string(),
                    ),
                    Err(Error::Backend(error)) if error.is_not_found()
                        || matches!(*error, crate::backend::BackendError::EntryNotInTree { .. }) =>
                    {
                        SyncResponse::Error(SyncError::PermissionDenied(
                            "not authorized for the selected history".into(),
                        ).to_string())
                    }
                    Err(error) => SyncResponse::Error(error.to_string()),
                };
            }

            // A named permission request must resolve its lifecycle even when
            // the caller supplies tips; tips cannot bypass terminal rejection.
            let response = if request.our_tips.is_empty() || request.requested_permission.is_some() {
                self.handle_bootstrap_request(request, membership).await
            } else {
                self.handle_incremental_sync(request).await
            };
            // Preserve existing non-HTTP tracking after successful pulls only.
            if allows_incoming_route_updates(context)
                && matches!(response, SyncResponse::Bootstrap(_) | SyncResponse::Incremental(_))
                && let Some(peer_pubkey) = &context.peer_pubkey
                && let Err(e) = self.track_tree_sync_relationship(&request.tree_id, peer_pubkey).await
            {
                warn!(tree_id = %request.tree_id, peer_pubkey = %peer_pubkey, error = %e, "Failed to track tree/peer relationship");
            }
            response
        }
        .instrument(info_span!("handle_sync_tree", tree = %request.tree_id))
        .await
    }

    /// Handle bootstrap request by sending complete tree state and optionally approving auth key.
    ///
    /// Bootstrap is the initial synchronization when a peer has no local data for a tree.
    /// This method:
    /// 1. Validates the tree exists and sync is enabled
    /// 2. Processes authentication and permission resolution
    /// 3. Sends all entries from the tree to the peer
    ///
    /// # Authentication Flow
    ///
    /// The bootstrap process handles three authentication scenarios:
    ///
    /// ## 1. Explicit Permission Request
    /// When all three request parameters are provided (`requesting_key`, `requesting_key_name`, `requested_permission`):
    /// - Verify `auth` proves possession of `requesting_key`
    /// - Check if the key already has sufficient permissions
    /// - If yes: Approve immediately without adding a key
    /// - If no: Store the request for manual approval and return `BootstrapPending`
    ///
    /// ## 2. Auto-Detection
    /// When key is provided but `requested_permission` is `None`:
    /// - Look up key's existing permissions in database auth settings
    /// - Uses `find_all_sigkeys_for_pubkey()` to find all permissions (direct + global wildcard)
    /// - If key found: Use highest available permission and approve immediately
    /// - If key not found: Reject with authentication error
    ///
    /// ## 3. Anonymous Access
    /// When no named-key request is made:
    /// - Only allowed if the database has no auth configured or has a global wildcard permission
    /// - Otherwise rejected with authentication required error
    ///
    /// # Arguments
    /// * `tree_id` - The database/tree to bootstrap
    /// * `requesting_key` - Optional public key requesting access; possession must be proven
    /// * `requesting_key_name` - Optional name/identifier for the key
    /// * `requested_permission` - Optional permission level requested (if None, auto-detects from auth settings)
    ///
    /// # Returns
    /// - `BootstrapResponse`: Contains entries and approval status (key_approved, granted_permission)
    /// - `BootstrapPending`: Manual approval required (request queued)
    /// - `Error`: Tree not found, auth required, key not authorized, or processing failure
    async fn handle_bootstrap_request(
        &self,
        request: &SyncTreeRequest,
        require_direct_key: bool,
    ) -> SyncResponse {
        let tree_id = &request.tree_id;
        let requesting_key = request.requesting_key.as_ref();
        let requesting_key_name = request.requesting_key_name.as_deref();
        let requested_permission = request.requested_permission;

        // SECURITY: Check if database has sync enabled (FIRST CHECK - before anything else)
        // This prevents information leakage about database existence: the gate
        // returns false both for databases that are absent and for databases that
        // are present-but-not-tracked-for-sync, and we deliberately respond with
        // the same opaque "Tree not found" to peers in either case.
        if !self.is_database_sync_enabled(tree_id).await {
            warn!(
                tree_id = %tree_id,
                requesting_key = ?requesting_key,
                requesting_key_name = ?requesting_key_name,
                "Bootstrap request rejected: database is absent or has no user with sync enabled (responding as not-found)"
            );
            return SyncResponse::Error(format!("Tree not found: {tree_id}"));
        }

        // Get the root entry (to verify tree exists)
        let instance = match self.instance() {
            Ok(i) => i,
            Err(e) => return SyncResponse::Error(format!("Instance dropped: {e}")),
        };
        let _root_entry = match instance.backend().get(tree_id).await {
            Ok(entry) => entry,
            Err(e) if e.is_not_found() => {
                warn!(
                    tree_id = %tree_id,
                    requesting_key = ?requesting_key,
                    requesting_key_name = ?requesting_key_name,
                    "Bootstrap request rejected: a user has this tree marked sync-enabled but the backend has no root entry for it"
                );
                return SyncResponse::Error(format!("Tree not found: {tree_id}"));
            }
            Err(e) => {
                error!(tree_id = %tree_id, error = %e, "Failed to get root entry");
                return SyncResponse::Error(format!("Failed to get tree root: {e}"));
            }
        };

        // Check if database has authentication configured
        let auth_configured = match self.check_if_database_has_auth(tree_id).await {
            Ok(has_auth) => has_auth,
            Err(e) => {
                error!(tree_id = %tree_id, error = %e, "Failed to check if database has auth");
                return SyncResponse::Error(format!("Failed to check database auth: {e}"));
            }
        };

        // If auth is configured but no credentials provided, reject the request
        if auth_configured && requesting_key.is_none() {
            warn!(
                tree_id = %tree_id,
                "Unauthenticated bootstrap request rejected - database requires authentication"
            );
            return SyncResponse::Error(
                "Authentication required: This database requires authenticated access. \
                 Please provide credentials (requesting_key, requesting_key_name, requested_permission) \
                 to bootstrap sync.".to_string()
            );
        }

        // A named key must prove ownership before any approval lookup or
        // lifecycle response, even when the database is public.
        if let Some(key) = requesting_key
            && let Err(e) = self.prove_possession(request, key)
        {
            warn!(
                tree_id = %tree_id,
                requesting_key = %key,
                error = %e,
                "Bootstrap request rejected: caller did not prove it holds the claimed key"
            );
            return SyncResponse::Error(e.to_string());
        }

        // Handle key approval for bootstrap requests FIRST
        let (key_approved, granted_permission) = match (
            requesting_key,
            requesting_key_name,
            requested_permission,
        ) {
            // Case 1: All three parameters provided - explicit permission request
            (Some(key), Some(key_name), Some(permission)) => {
                info!(
                    tree_id = %tree_id,
                    requesting_key = %key,
                    key_name = %key_name,
                    requested_permission = ?permission,
                    "Processing key approval request for bootstrap"
                );

                match self
                    .resolve_bootstrap_request(request, key_name, require_direct_key)
                    .await
                {
                    Ok(BootstrapRequestOutcome::Pending(request_id)) => {
                        info!(
                            tree_id = %tree_id,
                            request_id = %request_id,
                            "Bootstrap request stored for manual approval"
                        );
                        return SyncResponse::BootstrapPending {
                            request_id,
                            message: "Bootstrap request pending manual approval".to_string(),
                        };
                    }
                    Ok(BootstrapRequestOutcome::Rejected(request_id)) => {
                        return SyncResponse::BootstrapRejected {
                            request_id,
                            message: "Bootstrap request was rejected by an administrator"
                                .to_string(),
                        };
                    }
                    Ok(BootstrapRequestOutcome::Approved) => (true, Some(permission)),
                    Err(e) => {
                        error!(
                            tree_id = %tree_id,
                            error = %e,
                            "Failed to resolve bootstrap request"
                        );
                        return SyncResponse::Error(format!(
                            "Failed to resolve bootstrap request: {e}"
                        ));
                    }
                }
            }

            // Case 2: Key provided but permission not specified - auto-detect from auth settings
            (Some(key), Some(_key_name), None) => {
                info!(
                    tree_id = %tree_id,
                    requesting_key = %key,
                    "Auto-detecting permission from auth settings for bootstrap request"
                );

                match self.get_key_highest_permission(tree_id, key).await {
                    Ok(Some(permission)) => {
                        info!(
                            tree_id = %tree_id,
                            requesting_key = %key,
                            detected_permission = ?permission,
                            "Approved bootstrap using auto-detected permission from auth settings"
                        );
                        (true, Some(permission))
                    }
                    Ok(None) => {
                        warn!(
                            tree_id = %tree_id,
                            requesting_key = %key,
                            "Key not found in auth settings - rejecting bootstrap request"
                        );
                        return SyncResponse::Error(
                            "Authentication required: provided key is not authorized for this database".to_string()
                        );
                    }
                    Err(e) => {
                        error!(
                            tree_id = %tree_id,
                            requesting_key = %key,
                            error = %e,
                            "Failed to lookup key permissions"
                        );
                        return SyncResponse::Error(format!("Failed to access auth settings: {e}"));
                    }
                }
            }

            // Case 3: No key provided, or key provided without key_name - unauthenticated access
            _ => {
                debug!(
                    tree_id = %tree_id,
                    "No authentication credentials provided - proceeding with unauthenticated bootstrap"
                );
                (false, None)
            }
        };

        // A database with auth configured serves entries only to a caller that
        // proved it holds a key with read access. Cases that fall through
        // without approval (no credentials, or a key with no key name) must not
        // be served just because they reached this point.
        if auth_configured && !key_approved {
            warn!(
                tree_id = %tree_id,
                requesting_key = ?requesting_key,
                "Bootstrap request rejected: no proven authority for a database that requires authentication"
            );
            return SyncResponse::Error(
                SyncError::AuthenticationRequired(tree_id.to_string()).to_string(),
            );
        }

        // Named-key requests validate non-consumingly before lifecycle access so
        // legitimate pending retries can reuse the same proof. Once this path
        // will serve entries, consume the nonce and reject replays.
        if let Some(key) = requesting_key
            && let Err(e) = self.authenticate_request(request).and_then(|proven| {
                if proven == *key {
                    Ok(())
                } else {
                    Err(SyncError::AuthenticationFailed(format!(
                        "request is signed by {proven}, which is not the claimed key {key}"
                    ))
                    .into())
                }
            })
        {
            return SyncResponse::Error(e.to_string());
        }

        // Approval can update the tree. Authorize the post-approval cut and
        // serve that very closure; a later write must not widen this response.
        let all_entries = match async {
            let snapshot = instance
                .require_local_engine()?
                .verified_snapshot(tree_id)
                .await?;
            let entries = super::history::verified_entries(&instance, tree_id, &snapshot).await?;
            let auth = fold_settings_entries(&entries)?;
            if let (Some(key), Some(permission)) = (requesting_key, granted_permission) {
                if !super::bootstrap::request_satisfied_at(
                    &instance,
                    tree_id,
                    &snapshot,
                    &auth,
                    key,
                    &permission,
                    require_direct_key,
                )
                .await?
                {
                    return Err(SyncError::PermissionDenied(
                        "not authorized to read this database".into(),
                    )
                    .into());
                }
            } else {
                self.authorize_read(request, &snapshot, &auth).await?;
            }
            Ok::<_, Error>(entries)
        }
        .await
        {
            Ok(entries) => entries,
            Err(e) => {
                debug!(tree_id = %tree_id, error = %e, "Bootstrap transfer refused");
                return SyncResponse::Error(e.to_string());
            }
        };

        // For bootstrap, we need to send the actual root entry (tree_id) as root_entry
        // The root_entry should always be the tree's root, not a tip
        let root_entry = match all_entries.iter().find(|entry| entry.id() == *tree_id) {
            Some(entry) => entry.clone(),
            None => return SyncResponse::Error(format!("No Verified root for tree: {tree_id}")),
        };

        // Filter out the root from all_entries since we send it separately as root_entry
        let other_entries: Vec<_> = all_entries
            .into_iter()
            .filter(|entry| entry.id() != *tree_id)
            .collect();

        info!(
            tree_id = %tree_id,
            entry_count = other_entries.len() + 1,
            key_approved = key_approved,
            "Sending bootstrap response"
        );

        SyncResponse::Bootstrap(BootstrapResponse {
            tree_id: tree_id.clone(),
            root_entry,
            all_entries: other_entries,
            key_approved,
            granted_permission,
        })
    }

    /// Handle incremental sync request.
    ///
    /// The caller selects this path by sending any non-empty tip list, so it
    /// enforces the same read policy bootstrap does. Without that, a single
    /// fabricated tip — which matches nothing in our DAG and therefore never
    /// stops the ancestor walk — returns the entire tree.
    async fn handle_incremental_sync(&self, request: &SyncTreeRequest) -> SyncResponse {
        let tree_id = &request.tree_id;
        let peer_tips = request.our_tips.tips();

        // SECURITY: Check if database has sync enabled (FIRST CHECK - before anything else)
        // This prevents information leakage about database existence: the gate
        // returns false both for databases that are absent and for databases that
        // are present-but-not-tracked-for-sync, and we deliberately respond with
        // the same opaque "Tree not found" to peers in either case.
        if !self.is_database_sync_enabled(tree_id).await {
            warn!(
                tree_id = %tree_id,
                peer_tip_count = peer_tips.len(),
                "Incremental sync request rejected: database is absent or has no user with sync enabled (responding as not-found)"
            );
            return SyncResponse::Error(format!("Tree not found: {tree_id}"));
        }

        let our_tips = match async {
            let instance = self.instance()?;
            let snapshot = instance
                .require_local_engine()?
                .verified_snapshot(tree_id)
                .await?;
            if snapshot.is_empty() {
                return Err(SyncError::PermissionDenied(
                    "not authorized to read this database".into(),
                )
                .into());
            }
            let auth = Database::open(&instance, tree_id)
                .await?
                .auth_settings_at(&snapshot)
                .await?;
            self.authorize_read(request, &snapshot, &auth).await?;
            Ok::<_, Error>(snapshot.into_tips())
        }
        .await
        {
            Ok(tips) => tips,
            Err(e) => {
                debug!(tree_id = %tree_id, error = %e, "Incremental transfer refused");
                return SyncResponse::Error(e.to_string());
            }
        };

        // Find entries peer is missing
        let missing_entries = match self
            .find_missing_entries_for_peer(&our_tips, peer_tips)
            .await
        {
            Ok(entries) => entries,
            Err(e) => {
                error!(tree_id = %tree_id, error = %e, "Failed to find missing entries");
                return SyncResponse::Error(format!("Failed to find missing entries: {e}"));
            }
        };

        debug!(
            tree_id = %tree_id,
            our_tips = our_tips.len(),
            peer_tips = peer_tips.len(),
            missing_count = missing_entries.len(),
            "Sending incremental sync response"
        );

        SyncResponse::Incremental(IncrementalResponse {
            tree_id: tree_id.clone(),
            their_tips: our_tips,
            missing_entries,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NewAccount, auth::crypto::PrivateKey};

    #[tokio::test]
    async fn shutdown_drains_peer_work_and_blocks_new_requests() -> Result<()> {
        let (instance, _) =
            Instance::connect_or_create("memory://", NewAccount::passwordless("owner")).await?;
        instance.enable_sync().await?;
        let sync = instance.sync().unwrap();
        let active_peer = sync.admit_peer_work()?;
        let tx = sync.background_tx.get().unwrap();
        let handler = SyncHandlerImpl::new(instance.clone(), sync.sync_tree_root_id().clone());
        let request = SyncRequest::SendEntries(Vec::new());
        let context = RequestContext::default();
        assert!(matches!(
            handler.handle_request(&request, &context).await,
            SyncResponse::Ack
        ));

        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            sync.stop_server_for_shutdown().await?;
            assert!(tx.is_closed());
            let drain = sync.drain_peer_work_for_shutdown();
            tokio::pin!(drain);
            assert!(futures_util::poll!(&mut drain).is_pending());
            drop(active_peer);
            drain.await;
            Ok::<(), crate::Error>(())
        })
        .await
        .unwrap()?;
        assert!(matches!(handler.handle_request(&request, &context).await,
            SyncResponse::Error(message) if message.contains("shutting down")));
        Ok(())
    }

    #[tokio::test]
    async fn signed_request_nonce_survives_handler_replacement() -> Result<()> {
        let (instance, _) =
            Instance::connect_or_create("memory://", NewAccount::passwordless("owner")).await?;
        let tree_id = ID::default();
        let signer = PrivateKey::generate();
        let request = SyncTreeRequest {
            auth: Some(SyncRequestAuth::sign(
                &signer,
                &instance.id(),
                &tree_id,
                &Snapshot::EMPTY,
                &[],
                instance.clock().now_millis(),
            )),
            tree_id: tree_id.clone(),
            our_tips: Snapshot::EMPTY,
            peer_pubkey: None,
            requesting_key: None,
            requesting_key_name: None,
            requested_permission: None,
            metadata: None,
            dependency_path: Vec::new(),
            bounds: None,
        };

        // Each transport can build its own handler. No listener is needed to
        // check that replacing a handler leaves the instance's guard intact.
        assert_eq!(
            SyncHandlerImpl::new(instance.clone(), tree_id.clone())
                .authenticate_request(&request)?,
            signer.public_key()
        );
        let replacement = SyncHandlerImpl::new(instance.clone(), tree_id);
        assert!(matches!(
            replacement.authenticate_request(&request),
            Err(Error::Sync(err)) if matches!(&*err, SyncError::AuthenticationFailed(message)
                if message == "request nonce already spent")
        ));
        Ok(())
    }
}
