//! Bootstrap sync operations and request management.

use tracing::{Instrument, info};

use super::protocol::{SyncRequestAuth, SyncTreeRequest};
use super::{
    Address, BootstrapRequest, DatabaseTicket, RequestStatus, Sync, SyncError,
    bootstrap_request_manager::BootstrapRequestManager, operation::SyncOperation,
};
use crate::{
    Database, Result, Snapshot,
    auth::{
        Permission,
        crypto::{PrivateKey, PublicKey},
        types::AuthKey,
    },
    constants::SETTINGS,
    crdt::Doc,
    database::DatabaseKey,
    entry::ID,
};

impl Sync {
    // === Bootstrap Sync Methods ===
    //
    // Bootstrap sync allows a device to request access to a database it doesn't
    // have permission to yet. The device sends its public key and requested
    // permission level to the peer, creating a pending bootstrap request that
    // an administrator can approve or reject.
    //
    // Use `sync_with_peer_for_bootstrap_with_key()` with AccountSession API managed keys.

    /// Internal helper for bootstrap sync operations.
    ///
    /// This method contains the common logic for bootstrap scenarios where the local
    /// device doesn't have access to the target tree yet and needs to request
    /// permission during the initial sync.
    ///
    /// # Arguments
    /// * `address` - The transport address of the peer to sync with
    /// * `tree_id` - The ID of the tree to sync
    /// * `requesting_key` - The private key to sign the request with and request access for
    /// * `requesting_key_name` - The name/ID of the requesting key
    /// * `requested_permission` - The permission level being requested
    ///
    /// # Returns
    /// A Result indicating success or failure.
    ///
    /// # Errors
    /// * `SyncError::InvalidPublicKey` if the public key is empty or malformed
    /// * `SyncError::InvalidKeyName` if the key name is empty
    #[tracing::instrument(skip_all, fields(tree = %tree_id, address = ?address))]
    async fn sync_with_peer_for_bootstrap_internal(
        &self,
        address: &Address,
        tree_id: &ID,
        requesting_key: &PrivateKey,
        requesting_key_name: &str,
        requested_permission: Permission,
        metadata: Option<Doc>,
    ) -> Result<()> {
        let mut operation = SyncOperation::new("bootstrap_address");
        let span = operation.span();
        let result = async {
            // Validate key name is not empty
            if requesting_key_name.is_empty() {
                return Err(SyncError::InvalidKeyName {
                    reason: "Key name cannot be empty".to_string(),
                }
                .into());
            }

            // Connect to peer if not already connected
            let peer_pubkey = self.connect_for_operation(address, &mut operation).await?;

            // Store the address for this peer
            self.add_peer_address(&peer_pubkey, address.clone()).await?;

            let result = self
                .sync_tree_with_peer_auth_at(
                    address,
                    &peer_pubkey,
                    tree_id,
                    Some(requesting_key),
                    Some(requesting_key_name),
                    Some(requested_permission),
                    metadata,
                )
                .await;
            operation.tree_result(&result);
            result
        }
        .instrument(span)
        .await;
        operation.finish(&result);
        result
    }

    /// Sync with a peer for bootstrap using a user-provided public key.
    ///
    /// This method is specifically designed for bootstrap scenarios where the local
    /// device doesn't have access to the target tree yet and needs to request
    /// permission during the initial sync. The public key is provided directly
    /// rather than looked up from backend storage, making it compatible with
    /// AccountSession API managed keys.
    ///
    /// # Arguments
    /// * `address` - The transport address of the peer to sync with
    /// * `tree_id` - The ID of the tree to sync
    /// * `requesting_key` - The private key to sign the request with and request access for
    /// * `requesting_key_name` - The name/ID of the requesting key for audit trail
    /// * `requested_permission` - The permission level being requested
    ///
    /// # Returns
    /// A Result indicating success or failure.
    ///
    /// # Example
    /// ```rust,ignore
    /// // With AccountSession API managed keys:
    /// let signing_key = user.get_signing_key(user_key_id)?;
    /// sync.sync_with_peer_for_bootstrap_with_key(
    ///     &Address::http("127.0.0.1:8080"),
    ///     &tree_id,
    ///     &signing_key,
    ///     user_key_id,
    ///     Permission::Write(5),
    /// ).await?;
    /// ```
    pub async fn sync_with_peer_for_bootstrap_with_key(
        &self,
        address: &Address,
        tree_id: &ID,
        requesting_key: &PrivateKey,
        requesting_key_name: &str,
        requested_permission: Permission,
    ) -> Result<()> {
        // Delegate to internal method. This lower-level entry point carries no
        // approver metadata; use `bootstrap_with_ticket` to attach it.
        self.sync_with_peer_for_bootstrap_internal(
            address,
            tree_id,
            requesting_key,
            requesting_key_name,
            requested_permission,
            None,
        )
        .await
    }

    /// Bootstrap with a peer using a [`DatabaseTicket`].
    ///
    /// Prefers Iroh, then custom transports, then ticket-supplied HTTP if the
    /// other routes cannot be established. Performs the bootstrap exchange once.
    ///
    /// # Arguments
    /// * `ticket` - A ticket containing the database ID and address hints.
    /// * `requesting_key` - The private key to sign the request with and request access for.
    /// * `requesting_key_name` - The name/ID of the requesting key.
    /// * `requested_permission` - The permission level being requested.
    /// * `metadata` - Optional free-form context the requester attaches for the
    ///   approver to inspect, surfaced verbatim on the stored [`BootstrapRequest`].
    ///
    /// # Errors
    /// Returns [`SyncError::InvalidAddress`] if the ticket has no address hints.
    /// A handshake failure unrelated to connectivity prevents HTTP fallback.
    /// If the local engine returns [`SyncError::RequestOverloaded`], retry with backoff.
    #[tracing::instrument(skip_all, fields(tree = %ticket.database_id()))]
    pub async fn bootstrap_with_ticket(
        &self,
        ticket: &DatabaseTicket,
        requesting_key: &PrivateKey,
        requesting_key_name: &str,
        requested_permission: Permission,
        metadata: Option<Doc>,
    ) -> Result<()> {
        self.bootstrap_ticket_request(
            ticket,
            requesting_key,
            requesting_key_name,
            requested_permission,
            metadata,
            false,
        )
        .await
    }

    /// Request explicit Read membership for this instance's device key on the
    /// database named by a trusted ticket (typically an Identity).
    ///
    /// Uses ordinary bootstrap approval. [`SyncError::BootstrapPending`] means
    /// an Admin on that database must decide; retry with the same ticket after
    /// approval. `Ok(())` means the returned history verified locally and
    /// contains an active direct grant for the device. This does not select an
    /// Account signer, grant access on a delegating database, or share a replica.
    /// The label is for the approver to display, not proof of the device's owner.
    pub async fn request_device_membership(
        &self,
        ticket: &DatabaseTicket,
        label: &str,
    ) -> Result<()> {
        self.request_membership_with_ticket(
            ticket,
            self.instance()?.signing_key()?,
            label,
            Permission::Read,
            None,
        )
        .await
    }

    /// Request an explicit key membership grant through the ordinary bootstrap lifecycle.
    /// Public/global or delegated access does not substitute for that direct grant.
    /// Uses a distinct request identity and a proof bound to membership intent.
    pub(crate) async fn request_membership_with_ticket(
        &self,
        ticket: &DatabaseTicket,
        requesting_key: &PrivateKey,
        requesting_key_name: &str,
        requested_permission: Permission,
        metadata: Option<Doc>,
    ) -> Result<()> {
        self.bootstrap_ticket_request(
            ticket,
            requesting_key,
            requesting_key_name,
            requested_permission,
            metadata,
            true,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn bootstrap_ticket_request(
        &self,
        ticket: &DatabaseTicket,
        requesting_key: &PrivateKey,
        requesting_key_name: &str,
        requested_permission: Permission,
        metadata: Option<Doc>,
        require_direct_key: bool,
    ) -> Result<()> {
        let mut operation = SyncOperation::new("bootstrap_ticket");
        let span = operation.span();
        let result = async {
            let database_id = ticket.database_id().clone();
            let instance = self.instance()?;
            // Held/unreadable acquisition remains fail-closed. Empty tips protect
            // confidentiality; they do not settle native competing grant/revoke rules.
            if !instance.backend().snapshot(&database_id).await?.is_empty()
                && !request_satisfied(
                    &instance,
                    &database_id,
                    &requesting_key.public_key(),
                    &Permission::Read,
                    false,
                )
                .await?
            {
                return Err(SyncError::AuthenticationFailed(
                    "held database is not readable by the requesting key".to_string(),
                )
                .into());
            }
            if requesting_key_name.is_empty() {
                return Err(SyncError::InvalidKeyName {
                    reason: "Key name cannot be empty".to_string(),
                }
                .into());
            }
            let (address, peer_pubkey) = self
                .select_address(ticket.addresses(), None, &mut operation)
                .await?;
            let tips = Snapshot::EMPTY;
            let auth = SyncRequestAuth::try_sign_access(
                requesting_key,
                &peer_pubkey,
                &database_id,
                &tips,
                instance.clock().now_millis(),
                require_direct_key.then_some(requested_permission),
            )?;
            self.add_peer_address(&peer_pubkey, address.clone()).await?;
            let result = self
                .exchange_tree_request_at(
                    &address,
                    &peer_pubkey,
                    SyncTreeRequest {
                        tree_id: database_id,
                        our_tips: tips,
                        peer_pubkey: self.get_device_pubkey().ok(),
                        requesting_key: Some(requesting_key.public_key()),
                        requesting_key_name: Some(requesting_key_name.to_string()),
                        requested_permission: Some(requested_permission),
                        metadata,
                        auth: Some(auth),
                        dependency_path: vec![],
                        bounds: None,
                    },
                    Some(requesting_key),
                )
                .await;
            operation.tree_result(&result);
            result
        }
        .instrument(span)
        .await;
        operation.finish(&result);
        result
    }

    /// Select a ticket route and report what a remote signer must bind.
    ///
    /// A request proof is bound to the answering peer and to the tips the
    /// request advertises, so a signer outside this process (a service client
    /// holding its own key) needs both before it can sign. Returns the chosen
    /// address, the identity that answered on it, and an empty tip set.
    /// Preparation never reads or discloses local database state.
    #[tracing::instrument(skip_all, fields(tree = %ticket.database_id()))]
    pub(crate) async fn prepare_ticket_bootstrap(
        &self,
        ticket: &DatabaseTicket,
    ) -> Result<(Address, PublicKey, Snapshot)> {
        let mut operation = SyncOperation::new("prepare_ticket");
        let span = operation.span();
        let result = async {
            let (address, peer_pubkey) = self
                .select_address(ticket.addresses(), None, &mut operation)
                .await?;
            Ok((address, peer_pubkey, Snapshot::EMPTY))
        }
        .instrument(span)
        .await;
        operation.finish(&result);
        result
    }

    /// Bootstrap a database with a request whose proof was signed elsewhere.
    ///
    /// The counterpart of [`Self::bootstrap_with_ticket`] for a requester
    /// whose private key never enters this process: the caller supplies the
    /// complete named-key request, including its [`SyncRequestAuth`] proof.
    /// The proof is checked here before anything is sent, so this instance
    /// never relays a request the peer would reject for a mismatched key,
    /// peer, database, or tip set. Pending and rejected outcomes surface as
    /// [`SyncError::BootstrapPending`] and [`SyncError::BootstrapRejected`].
    #[tracing::instrument(skip_all, fields(peer = %peer_pubkey, tree = %request.tree_id))]
    pub(crate) async fn bootstrap_with_signed_request(
        &self,
        address: &Address,
        peer_pubkey: &PublicKey,
        mut request: SyncTreeRequest,
    ) -> Result<()> {
        let mut operation = SyncOperation::new("bootstrap_signed");
        let span = operation.span();
        let result = async {
            if !request.our_tips.is_empty() {
                return Err(SyncError::SyncProtocolError(
                    "ticket bootstrap must advertise empty tips".to_string(),
                )
                .into());
            }
            let auth = request
                .auth
                .as_ref()
                .ok_or_else(|| SyncError::AuthenticationRequired(request.tree_id.to_string()))?;
            if request.requesting_key.as_ref() != Some(&auth.key) {
                return Err(SyncError::InvalidPublicKey {
                    reason: "requesting key does not match the request proof".to_string(),
                }
                .into());
            }
            if request
                .requesting_key_name
                .as_deref()
                .is_none_or(str::is_empty)
            {
                return Err(SyncError::InvalidKeyName {
                    reason: "Key name cannot be empty".to_string(),
                }
                .into());
            }
            let permission = request.requested_permission.ok_or_else(|| SyncError::SyncProtocolError(
                    "bootstrap request must name a permission".to_string(),
                ))?;
            auth.verify_request(
                peer_pubkey,
                &request.tree_id,
                &request.our_tips,
                &request.dependency_path,
                request.bounds.as_ref(),
                Some(permission),
            )
                .map_err(|_| {
                    SyncError::AuthenticationFailed(
                        "request proof does not cover this peer, database, tip set or membership intent".to_string(),
                    )
                })?;

            // The route arrives from outside this process, so prove the address
            // answers as `peer_pubkey` before recording it in the shared peer
            // store; otherwise a caller could attach any address to a real peer.
            self.select_address(
                std::slice::from_ref(address),
                Some(peer_pubkey),
                &mut operation,
            )
            .await?;
            request.peer_pubkey = self.get_device_pubkey().ok();
            self.add_peer_address(peer_pubkey, address.clone()).await?;
            let result = self
                .exchange_tree_request_at(address, peer_pubkey, request, None)
                .await;
            operation.tree_result(&result);
            result
        }
        .instrument(span)
        .await;
        operation.finish(&result);
        result
    }

    // === Bootstrap Request Management Methods ===

    /// Get all pending bootstrap requests.
    ///
    /// # Returns
    /// A vector of (request_id, bootstrap_request) pairs for pending requests.
    pub async fn pending_bootstrap_requests(&self) -> Result<Vec<(String, BootstrapRequest)>> {
        let txn = self.sync_tree.new_transaction().await?;
        let manager = BootstrapRequestManager::new(&txn);
        manager.pending_requests().await
    }

    /// Get all approved bootstrap requests.
    ///
    /// # Returns
    /// A vector of (request_id, bootstrap_request) pairs for approved requests.
    pub async fn approved_bootstrap_requests(&self) -> Result<Vec<(String, BootstrapRequest)>> {
        let txn = self.sync_tree.new_transaction().await?;
        let manager = BootstrapRequestManager::new(&txn);
        manager.approved_requests().await
    }

    /// Get all rejected bootstrap requests.
    ///
    /// # Returns
    /// A vector of (request_id, bootstrap_request) pairs for rejected requests.
    pub async fn rejected_bootstrap_requests(&self) -> Result<Vec<(String, BootstrapRequest)>> {
        let txn = self.sync_tree.new_transaction().await?;
        let manager = BootstrapRequestManager::new(&txn);
        manager.rejected_requests().await
    }

    /// Get a specific bootstrap request by ID.
    ///
    /// # Arguments
    /// * `request_id` - The unique identifier of the request
    ///
    /// # Returns
    /// A tuple of (request_id, bootstrap_request) if found, None otherwise.
    pub async fn get_bootstrap_request(
        &self,
        request_id: &str,
    ) -> Result<Option<(String, BootstrapRequest)>> {
        let txn = self.sync_tree.new_transaction().await?;
        let manager = BootstrapRequestManager::new(&txn);

        match manager.get_request(request_id).await? {
            Some(request) => Ok(Some((request_id.to_string(), request))),
            None => Ok(None),
        }
    }

    /// Approve a bootstrap request using a `DatabaseKey`.
    ///
    /// This variant allows approval using keys that are not stored in the backend,
    /// such as user keys managed in memory.
    ///
    /// # Arguments
    /// * `request_id` - The unique identifier of the request to approve
    /// * `key` - The `DatabaseKey` to use for the transaction and audit trail
    ///
    /// # Returns
    /// Result indicating success or failure of the approval operation.
    ///
    /// # Errors
    /// Returns `SyncError::InsufficientPermission` if the approving key lacks current
    /// Admin permission or a new grant would exceed its permission/priority ceiling.
    pub async fn approve_bootstrap_request_with_key(
        &self,
        request_id: &str,
        key: &DatabaseKey,
    ) -> Result<()> {
        let instance = self.instance()?;
        let lock = instance.tree_lock(self.sync_tree.root_id());
        self.sync_tree.snapshot().await?;
        let guard = lock.lock_owned().await;

        // Load the request from sync database
        let sync_snapshot = Snapshot::from(self.sync_tree.verified_frontier().await?);
        let sync_op = self.sync_tree.new_transaction_at(&sync_snapshot).await?;
        let manager = BootstrapRequestManager::new(&sync_op);

        let request = manager
            .get_request(request_id)
            .await?
            .ok_or_else(|| SyncError::RequestNotFound(request_id.to_string()))?;

        if matches!(request.status, RequestStatus::Rejected { .. }) {
            return Err(SyncError::InvalidRequestState {
                request_id: request_id.to_string(),
                current_status: format!("{:?}", request.status),
                expected_status: "Pending".to_string(),
            }
            .into());
        }

        // Load the existing database with the user's signing key
        let database = Database::open(&self.instance()?, &request.tree_id)
            .await?
            .with_key(key.clone());

        // Explicitly check that the approving user has Admin permission
        // This provides clear error messages and fails fast before modifying the database
        let permission = database.current_permission().await?;
        if !permission.can_admin() {
            return Err(SyncError::InsufficientPermission {
                request_id: request_id.to_string(),
                required_permission: "Admin".to_string(),
                actual_permission: permission,
            }
            .into());
        }

        // A completed decision acknowledges its history, not a new grant.
        if matches!(request.status, RequestStatus::Approved { .. }) {
            return Ok(());
        }
        if !request_satisfied(
            &instance,
            &request.tree_id,
            &request.requesting_pubkey,
            &request.requested_permission,
            request.require_direct_key,
        )
        .await?
        {
            let target_guard = instance.tree_lock(database.root_id()).lock_owned().await;
            let snapshot = Snapshot::from(database.verified_frontier().await?);
            let tx = database.new_transaction_at(&snapshot).await?;
            let settings = tx.get_settings()?;
            let auth = settings.auth_snapshot().await?;
            let key_path = format!("auth.keys.{}", request.requesting_pubkey);
            // Missing current authority is not proof it was never granted.
            // Reuse signed history; uncertain/reduced/removed authority needs a
            // fresh explicit settings decision, not replay of this Pending row.
            let mut seen_authority = auth.get_key_by_pubkey(&request.requesting_pubkey).is_ok();
            // Store history follows Store parents, so a Database tip that only
            // writes another Store cannot seed this read. Project the same verified cut.
            let settings_snapshot = instance
                .backend()
                .store_snapshot_at(database.root_id(), SETTINGS, &snapshot)
                .await?;
            for entry in instance
                .backend()
                .store_at(database.root_id(), SETTINGS, &settings_snapshot)
                .await?
            {
                let delta: Doc = serde_json::from_slice(entry.data(SETTINGS)?)?;
                if delta.get(&key_path).is_some()
                    || delta.is_tombstone(&key_path)
                    // These routes can satisfy ordinary access, but have never
                    // satisfied a request for explicit membership.
                    || (!request.require_direct_key
                        && (delta.get("auth.global").is_some()
                            || delta.is_tombstone("auth.global")
                            || delta.get("auth.delegations").is_some()
                            || delta.is_tombstone("auth.delegations")))
                {
                    seen_authority = true;
                    break;
                }
            }
            if seen_authority || snapshot != instance.backend().snapshot(database.root_id()).await?
            {
                return Err(SyncError::PermissionDenied("approval retry cannot restore reduced, revoked, removed or uncertain authority; explicitly grant access before finalizing".to_string()).into());
            }
            // Key creation must obey the same permission/priority ceiling as
            // ordinary Auth management. Recheck under the target tree lock so
            // a concurrent downgrade cannot turn an old Admin check into a grant.
            let permission = database.current_permission().await?;
            if !permission.can_admin() || permission < request.requested_permission {
                return Err(SyncError::InsufficientPermission {
                    request_id: request_id.to_string(),
                    required_permission: format!("{:?}", request.requested_permission),
                    actual_permission: permission,
                }
                .into());
            }
            settings
                .set_auth_key(
                    &request.requesting_pubkey,
                    AuthKey::active(
                        Some(&request.requesting_key_name),
                        request.requested_permission,
                    ),
                )
                .await?;
            tx.commit_under_tree_lock(target_guard).await?;
        }

        // Update request status to approved
        let approver_id = key.identity().display_id();
        let approval_time = self
            .instance
            .upgrade()
            .ok_or(SyncError::InstanceDropped)?
            .clock()
            .now_rfc3339();
        manager
            .update_status(
                request_id,
                RequestStatus::Approved {
                    approved_by: approver_id.to_string(),
                    approval_time,
                },
            )
            .await?;
        sync_op.commit_under_tree_lock(guard).await?;

        info!(
            request_id = %request_id,
            tree_id = %request.tree_id,
            approved_by = %approver_id,
            "Bootstrap request approved and key added to database using user-provided key"
        );

        Ok(())
    }

    /// Reject a bootstrap request using a `DatabaseKey` with Admin permission validation.
    ///
    /// This variant allows rejection using keys that are not stored in the backend,
    /// such as user keys managed in memory. It validates that the rejecting user has
    /// Admin permission on the target database before allowing the rejection.
    ///
    /// # Arguments
    /// * `request_id` - The unique identifier of the request to reject
    /// * `key` - The `DatabaseKey` to use for permission validation and audit trail
    ///
    /// # Returns
    /// Result indicating success or failure of the rejection operation.
    ///
    /// # Errors
    /// Returns `SyncError::InsufficientPermission` if the rejecting key does not have
    /// Admin permission on the target database.
    pub async fn reject_bootstrap_request_with_key(
        &self,
        request_id: &str,
        key: &DatabaseKey,
    ) -> Result<()> {
        let instance = self.instance()?;
        let lock = instance.tree_lock(self.sync_tree.root_id());
        self.sync_tree.snapshot().await?;
        let guard = lock.lock_owned().await;

        // Load the request from sync database
        let sync_snapshot = Snapshot::from(self.sync_tree.verified_frontier().await?);
        let sync_op = self.sync_tree.new_transaction_at(&sync_snapshot).await?;
        let manager = BootstrapRequestManager::new(&sync_op);

        let request = manager
            .get_request(request_id)
            .await?
            .ok_or_else(|| SyncError::RequestNotFound(request_id.to_string()))?;

        // Validate request is still pending
        if matches!(request.status, RequestStatus::Approved { .. }) {
            return Err(SyncError::InvalidRequestState {
                request_id: request_id.to_string(),
                current_status: format!("{:?}", request.status),
                expected_status: "Pending".to_string(),
            }
            .into());
        }

        // Load the existing database with the user's signing key to validate permissions
        let database = Database::open(&self.instance()?, &request.tree_id)
            .await?
            .with_key(key.clone());

        // Check that the rejecting user has Admin permission
        let permission = database.current_permission().await?;
        if !permission.can_admin() {
            return Err(SyncError::InsufficientPermission {
                request_id: request_id.to_string(),
                required_permission: "Admin".to_string(),
                actual_permission: permission,
            }
            .into());
        }

        if matches!(request.status, RequestStatus::Rejected { .. }) {
            return Ok(());
        }
        // AccountSession has Admin permission, proceed with rejection
        let rejecter_id = key.identity().display_id();
        let rejection_time = self
            .instance
            .upgrade()
            .ok_or(SyncError::InstanceDropped)?
            .clock()
            .now_rfc3339();
        manager
            .update_status(
                request_id,
                RequestStatus::Rejected {
                    rejected_by: rejecter_id.to_string(),
                    rejection_time,
                },
            )
            .await?;
        sync_op.commit_under_tree_lock(guard).await?;

        info!(
            request_id = %request_id,
            tree_id = %request.tree_id,
            rejected_by = %rejecter_id,
            "Bootstrap request rejected by user with Admin permission"
        );

        Ok(())
    }
}

/// Shared explicit-key versus ordinary access decision. Global Read never counts
/// as direct membership; ordinary joins retain their existing authority discovery.
pub(crate) async fn request_satisfied(
    instance: &crate::Instance,
    tree: &ID,
    key: &PublicKey,
    permission: &Permission,
    require_direct_key: bool,
) -> Result<bool> {
    let snapshot = instance
        .require_local_engine()?
        .verified_snapshot(tree)
        .await?;
    let auth = crate::database::fold_settings_entries(
        &super::history::verified_entries(instance, tree, &snapshot).await?,
    )?;
    request_satisfied_at(
        instance,
        tree,
        &snapshot,
        &auth,
        key,
        permission,
        require_direct_key,
    )
    .await
}

pub(super) async fn request_satisfied_at(
    instance: &crate::Instance,
    tree: &ID,
    snapshot: &Snapshot,
    auth: &crate::auth::AuthSettings,
    key: &PublicKey,
    permission: &Permission,
    require_direct_key: bool,
) -> Result<bool> {
    if !require_direct_key {
        return super::history::grants_at(instance, tree, snapshot, auth, key, *permission).await;
    }
    Ok(auth
        .get_key_by_pubkey(key)
        .is_ok_and(|grant| grant.is_active() && grant.permissions() >= permission))
}

impl Sync {
    /// Read only one authorized target's pending requests, never the raw sync store.
    pub(crate) async fn pending_access_requests_for(
        &self,
        root_id: &ID,
        key: &PublicKey,
        identity: &crate::auth::SigKey,
    ) -> Result<Vec<(String, BootstrapRequest)>> {
        self.require_request_admin(root_id, key, identity).await?;
        let tx = self.sync_tree.new_transaction().await?;
        BootstrapRequestManager::new(&tx)
            .pending_requests_for(root_id)
            .await
    }

    async fn require_request_admin(
        &self,
        root_id: &ID,
        key: &PublicKey,
        identity: &crate::auth::SigKey,
    ) -> Result<()> {
        let instance = self.instance()?;
        let denied = || crate::auth::AuthError::PermissionDenied {
            reason: format!("access request management requires Admin on {root_id}"),
        };
        // The lifecycle store is not an enrollment target (and this check can
        // run under its lock while committing a terminal decision).
        if root_id == self.sync_tree.root_id() || !instance.has_database(root_id).await {
            return Err(denied().into());
        }
        let auth = Database::open(&instance, root_id)
            .await?
            .live_auth_settings()
            .await?;
        let permission = crate::auth::validation::permissions::resolve_identity_permission(
            key,
            identity,
            &auth,
            Some(&instance),
        )
        .await
        .map_err(|_| denied())?;
        if !permission.can_admin() {
            return Err(denied().into());
        }
        Ok(())
    }

    /// Finalize an explicit admin decision after any ordinary target Auth write.
    /// Approval never creates/restores a grant: sufficient current authority must
    /// already exist. This is the shared connected-client bookkeeping seam.
    pub(crate) async fn finish_access_request(
        &self,
        root_id: &ID,
        request_id: &str,
        key: &PublicKey,
        identity: &crate::auth::SigKey,
        reject: bool,
    ) -> Result<()> {
        let instance = self.instance()?;
        self.sync_tree.snapshot().await?;
        let guard = instance
            .tree_lock(self.sync_tree.root_id())
            .lock_owned()
            .await;
        self.require_request_admin(root_id, key, identity).await?;
        let snapshot = Snapshot::from(self.sync_tree.verified_frontier().await?);
        let tx = self.sync_tree.new_transaction_at(&snapshot).await?;
        let manager = BootstrapRequestManager::new(&tx);
        let request = manager
            .get_request(request_id)
            .await?
            .filter(|request| &request.tree_id == root_id)
            .ok_or_else(|| SyncError::RequestNotFound(request_id.to_owned()))?;
        let status = match (&request.status, reject) {
            (RequestStatus::Pending, true) => RequestStatus::Rejected {
                rejected_by: identity.display_id(),
                rejection_time: instance.clock().now_rfc3339(),
            },
            (RequestStatus::Pending, false) => {
                if !request_satisfied(
                    &instance,
                    &request.tree_id,
                    &request.requesting_pubkey,
                    &request.requested_permission,
                    request.require_direct_key,
                )
                .await?
                {
                    return Err(SyncError::AccessGrantRequired.into());
                }
                RequestStatus::Approved {
                    approved_by: identity.display_id(),
                    approval_time: instance.clock().now_rfc3339(),
                }
            }
            (RequestStatus::Approved { .. }, false) | (RequestStatus::Rejected { .. }, true) => {
                return Ok(());
            }
            _ => {
                return Err(SyncError::InvalidRequestState {
                    request_id: request_id.to_owned(),
                    current_status: format!("{:?}", request.status),
                    expected_status: "Pending or matching terminal decision".to_owned(),
                }
                .into());
            }
        };
        manager.update_status(request_id, status).await?;
        tx.commit_under_tree_lock(guard).await?;
        Ok(())
    }
}
