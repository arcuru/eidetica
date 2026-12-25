//! Internal peer management for the sync module.
//!
//! This module handles all peer registration, status tracking, and tree-peer
//! sync relationships. It operates on the sync tree but doesn't own it.

use std::collections::{BTreeMap, BTreeSet};

use tracing::{debug, info};

use super::{
    error::SyncError,
    peer_types::{Address, ConnectionState, PeerInfo, PeerStatus},
    route::is_http,
};
use crate::{
    Database, Error, Instance, Result, Transaction,
    auth::crypto::PublicKey,
    crdt::doc::{Value, path},
    entry::ID,
    instance::settings_merge::merge_sync_settings,
    store::DocStore,
    sync::PeerId,
};

/// Private constants for peer management subtree names
pub(super) const PEERS_SUBTREE: &str = "peers"; // Maps peer pubkey -> PeerInfo
pub(super) const TREES_SUBTREE: &str = "trees"; // Maps tree ID -> list of peer pubkeys
pub(super) const DEPENDENCIES_SUBTREE: &str = "dependencies"; // Maps parent tree -> delegated database roots
const CONFIGURED_HTTP: &str = "configured_http";

/// Read one durable graph cut without loading Sync, running verification, or
/// publishing a derived cache. Unlike the best-effort sync settings lookups,
/// malformed records must fail the caller's attribution report.
pub(crate) async fn recorded_dependency_graph(
    instance: &Instance,
    sync_id: &ID,
) -> Result<BTreeMap<ID, BTreeSet<ID>>> {
    let backend = instance.require_local_engine()?;
    let db = Database::open(instance, sync_id).await?;
    let snapshot = backend.verified_snapshot(sync_id).await?;
    if snapshot.is_empty() || backend.non_failed_snapshot(sync_id).await? != snapshot {
        return Err(
            SyncError::InvalidData("no complete verified dependency graph cut".into()).into(),
        );
    }
    let tx = db.new_transaction_at(&snapshot).await?;
    let doc = tx.historical_doc_uncached(DEPENDENCIES_SUBTREE).await?;
    doc.iter()
        .map(|(parent, value)| {
            let malformed =
                || SyncError::InvalidData(format!("invalid dependency record for {parent}"));
            let Value::Doc(record) = value else {
                return Err(malformed().into());
            };
            let Some(Value::Text(json)) = record.get_literal("database_ids") else {
                return Err(malformed().into());
            };
            let parse_root = |s: &str| -> Result<ID> {
                let id = ID::parse(s)?;
                if id.is_empty() || id.to_string() != s {
                    return Err(malformed().into());
                }
                Ok(id)
            };
            let children: Vec<String> = serde_json::from_str(json).map_err(|_| malformed())?;
            Ok((
                parse_root(parent)?,
                children
                    .iter()
                    .map(|id| parse_root(id))
                    .collect::<Result<_>>()?,
            ))
        })
        .collect()
}

/// Internal peer manager for the sync module.
///
/// This struct manages all peer-related operations for the sync module,
/// operating on a Transaction to stage changes.
pub(super) struct PeerManager<'a> {
    txn: &'a Transaction,
}

impl<'a> PeerManager<'a> {
    /// Create a new PeerManager that operates on the given Transaction.
    pub(super) fn new(txn: &'a Transaction) -> Self {
        Self { txn }
    }

    /// Register a new remote peer in the sync network.
    ///
    /// # Arguments
    /// * `pubkey` - The peer's public key
    /// * `display_name` - Optional human-readable name for the peer
    ///
    /// # Returns
    /// A Result indicating success or an error.
    pub(super) async fn register_peer(
        &self,
        pubkey: &PublicKey,
        display_name: Option<&str>,
    ) -> Result<()> {
        let pk_str = pubkey.to_string();
        let now = self.txn.now_rfc3339()?;
        let peer_info = PeerInfo::new_at(pubkey, display_name, now);
        let peers = self.txn.get_store::<DocStore>(PEERS_SUBTREE).await?;

        // Check if peer already exists using path-based check
        if peers.contains_path(path!(&pk_str)).await {
            debug!(peer = %pk_str, "Peer already registered, skipping");
            return Err(Error::Sync(Box::new(SyncError::PeerAlreadyExists(pk_str))));
        }

        debug!(peer = %pk_str, display_name = ?display_name, "Registering new peer");

        // Store peer info using path-based structure
        peers
            .set_path(path!(&pk_str, "pubkey"), peer_info.id.to_string())
            .await?;
        if let Some(name) = &peer_info.display_name {
            peers
                .set_path(path!(&pk_str, "display_name"), name.clone())
                .await?;
        }
        peers
            .set_path(path!(&pk_str, "first_seen"), peer_info.first_seen.clone())
            .await?;
        peers
            .set_path(path!(&pk_str, "last_seen"), peer_info.last_seen.clone())
            .await?;
        peers
            .set_path(
                path!(&pk_str, "status"),
                match peer_info.status {
                    PeerStatus::Active => "active".to_string(),
                    PeerStatus::Inactive => "inactive".to_string(),
                    PeerStatus::Blocked => "blocked".to_string(),
                },
            )
            .await?;

        // Store addresses if any
        if !peer_info.addresses.is_empty() {
            let addresses_json = serde_json::to_string(&peer_info.addresses).unwrap_or_default();
            peers
                .set_path(path!(&pk_str, "addresses"), addresses_json)
                .await?;
        }

        info!(peer = %pk_str, display_name = ?display_name, "Successfully registered new peer");
        Ok(())
    }

    /// Update complete peer information.
    ///
    /// # Arguments
    /// * `pubkey` - The peer's public key
    /// * `peer_info` - The updated peer information
    ///
    /// # Returns
    /// A Result indicating success or an error.
    pub(super) async fn update_peer_info(
        &self,
        pubkey: &PublicKey,
        peer_info: PeerInfo,
    ) -> Result<()> {
        let pk_str = pubkey.to_string();
        let peers = self.txn.get_store::<DocStore>(PEERS_SUBTREE).await?;

        // Check if peer exists
        if !peers.contains_path_str(&pk_str).await {
            return Err(Error::Sync(Box::new(SyncError::PeerNotFound(pk_str))));
        }

        // Update all peer fields
        peers
            .set_path(path!(&pk_str, "pubkey"), peer_info.id.to_string())
            .await?;

        if let Some(name) = &peer_info.display_name {
            peers
                .set_path(path!(&pk_str, "display_name"), name.clone())
                .await?;
        }

        peers
            .set_path(path!(&pk_str, "first_seen"), peer_info.first_seen.clone())
            .await?;

        peers
            .set_path(path!(&pk_str, "last_seen"), peer_info.last_seen.clone())
            .await?;

        // Update status
        let status_str = match peer_info.status {
            PeerStatus::Active => "active",
            PeerStatus::Inactive => "inactive",
            PeerStatus::Blocked => "blocked",
        };
        peers
            .set_path(path!(&pk_str, "status"), status_str.to_string())
            .await?;

        // Update connection state
        let connection_state_str = match &peer_info.connection_state {
            ConnectionState::Disconnected => "disconnected",
            ConnectionState::Connecting => "connecting",
            ConnectionState::Connected => "connected",
            ConnectionState::Failed(msg) => &format!("failed:{msg}"),
        };
        peers
            .set_path(
                path!(&pk_str, "connection_state"),
                connection_state_str.to_string(),
            )
            .await?;

        // Update optional fields
        peers
            .set_path(
                path!(&pk_str, "connection_attempts"),
                peer_info.connection_attempts as i64,
            )
            .await?;

        if let Some(error) = &peer_info.last_error {
            peers
                .set_path(path!(&pk_str, "last_error"), error.clone())
                .await?;
        }

        debug!(peer = %pk_str, "Successfully updated peer information");
        Ok(())
    }

    /// Update the status of a registered peer.
    ///
    /// # Arguments
    /// * `pubkey` - The peer's public key
    /// * `status` - The new status for the peer
    ///
    /// # Returns
    /// A Result indicating success or an error.
    pub(super) async fn update_peer_status(
        &self,
        pubkey: &PublicKey,
        status: PeerStatus,
    ) -> Result<()> {
        let pk_str = pubkey.to_string();
        let peers = self.txn.get_store::<DocStore>(PEERS_SUBTREE).await?;

        // Check if peer exists
        if !peers.contains_path_str(&pk_str).await {
            return Err(Error::Sync(Box::new(SyncError::PeerNotFound(pk_str))));
        }

        // Update status using path-based modification
        let status_str = match status {
            PeerStatus::Active => "active",
            PeerStatus::Inactive => "inactive",
            PeerStatus::Blocked => "blocked",
        };
        peers
            .set_path(path!(&pk_str, "status"), status_str.to_string())
            .await?;

        // Update last_seen timestamp
        let now = self.txn.now_rfc3339()?;
        peers.set_path(path!(&pk_str, "last_seen"), now).await?;

        Ok(())
    }

    /// Get information about a registered peer.
    ///
    /// # Arguments
    /// * `pubkey` - The peer's public key
    ///
    /// # Returns
    /// The peer information if found, None otherwise.
    pub(super) async fn get_peer_info(&self, pubkey: &PublicKey) -> Result<Option<PeerInfo>> {
        self.get_peer_info_str(&pubkey.to_string()).await
    }

    /// Internal: get peer info by string key (used by `list_peers` iteration).
    async fn get_peer_info_str(&self, pk_str: &str) -> Result<Option<PeerInfo>> {
        let peers = self.txn.get_store::<DocStore>(PEERS_SUBTREE).await?;

        // Check if peer exists using path-based check
        if !peers.contains_path_str(pk_str).await {
            return Ok(None);
        }

        // Get peer fields using path-based access
        let peer_pubkey = peers
            .get_path_as::<String>(path!(pk_str, "pubkey"))
            .await
            .map_err(|_| {
                Error::Sync(Box::new(SyncError::SerializationError(
                    "Missing pubkey field".to_string(),
                )))
            })?;

        let display_name = peers
            .get_path_as::<String>(path!(pk_str, "display_name"))
            .await
            .ok();

        let first_seen = peers
            .get_path_as::<String>(path!(pk_str, "first_seen"))
            .await
            .map_err(|_| {
                Error::Sync(Box::new(SyncError::SerializationError(
                    "Missing first_seen field".to_string(),
                )))
            })?;

        let last_seen = peers
            .get_path_as::<String>(path!(pk_str, "last_seen"))
            .await
            .map_err(|_| {
                Error::Sync(Box::new(SyncError::SerializationError(
                    "Missing last_seen field".to_string(),
                )))
            })?;

        let status_str = peers
            .get_path_as::<String>(path!(pk_str, "status"))
            .await
            .unwrap_or_else(|_| "active".to_string());
        let status = match status_str.as_str() {
            "active" => PeerStatus::Active,
            "inactive" => PeerStatus::Inactive,
            "blocked" => PeerStatus::Blocked,
            _ => PeerStatus::Active, // Default
        };

        // Get connection state if present
        let connection_state_str = peers
            .get_path_as::<String>(path!(pk_str, "connection_state"))
            .await
            .unwrap_or_else(|_| "disconnected".to_string());
        let connection_state = match connection_state_str.as_str() {
            "disconnected" => ConnectionState::Disconnected,
            "connecting" => ConnectionState::Connecting,
            "connected" => ConnectionState::Connected,
            s if s.starts_with("failed:") => {
                ConnectionState::Failed(s.strip_prefix("failed:").unwrap_or("").to_string())
            }
            _ => ConnectionState::Disconnected,
        };

        let connection_attempts = peers
            .get_path_as::<i64>(path!(pk_str, "connection_attempts"))
            .await
            .map(|v| v as u32)
            .unwrap_or(0);

        let last_error = peers
            .get_path_as::<String>(path!(pk_str, "last_error"))
            .await
            .ok();

        let mut peer_info = PeerInfo {
            id: PeerId::new(PublicKey::from_prefixed_string(&peer_pubkey)?),
            display_name,
            first_seen,
            last_seen,
            status,
            addresses: Vec::new(),
            connection_state,
            connection_attempts,
            last_error,
        };

        // Parse addresses if present
        if let Ok(addresses_json) = peers
            .get_path_as::<String>(path!(pk_str, "addresses"))
            .await
            && let Ok(addresses) = serde_json::from_str(&addresses_json)
        {
            peer_info.addresses = addresses;
        }

        // Only return non-blocked peers
        if peer_info.status != PeerStatus::Blocked {
            Ok(Some(peer_info))
        } else {
            Ok(None)
        }
    }

    /// List all registered peers.
    ///
    /// # Returns
    /// A vector of all registered peer information.
    pub(super) async fn list_peers(&self) -> Result<Vec<PeerInfo>> {
        let peers = self.txn.get_store::<DocStore>(PEERS_SUBTREE).await?;
        let all_peers = peers.get_all().await?;
        let mut peer_list = Vec::new();

        // Extract pubkeys (top-level keys are peer pubkeys)
        for pubkey_str in all_peers.keys() {
            // Get peer info using string-based internal access
            if let Some(peer_info) = self.get_peer_info_str(pubkey_str).await? {
                peer_list.push(peer_info);
            }
        }

        Ok(peer_list)
    }

    /// Remove a peer from the sync network.
    ///
    /// This removes the peer entry and all associated sync relationships.
    ///
    /// # Arguments
    /// * `pubkey` - The peer's public key
    ///
    /// # Returns
    /// A Result indicating success or an error.
    pub(super) async fn remove_peer(&self, pubkey: &PublicKey) -> Result<()> {
        let pk_str = pubkey.to_string();
        let peers = self.txn.get_store::<DocStore>(PEERS_SUBTREE).await?;

        // Mark peer as blocked instead of removing (using path-based access)
        if peers.contains_path_str(&pk_str).await {
            peers
                .set_path(path!(&pk_str, "status"), "blocked".to_string())
                .await?;
            peers
                .set_path(path!(&pk_str, CONFIGURED_HTTP), "[]")
                .await?;
        }

        // Remove peer from all tree sync lists using path-based access
        let trees = self.txn.get_store::<DocStore>(TREES_SUBTREE).await?;
        let all_keys = trees.get_all().await?.keys().cloned().collect::<Vec<_>>();
        for tree_id in all_keys {
            let peer_list_path = path!(&tree_id, "peer_pubkeys");
            if let Ok(peer_list_json) = trees.get_path_as::<String>(&peer_list_path).await
                && let Ok(mut peer_pubkeys) = serde_json::from_str::<Vec<String>>(&peer_list_json)
            {
                let initial_len = peer_pubkeys.len();
                peer_pubkeys.retain(|p| p.as_str() != pk_str);

                if peer_pubkeys.len() != initial_len {
                    // Peer was removed
                    if peer_pubkeys.is_empty() {
                        trees.delete(&tree_id).await?;
                    } else {
                        let updated_json = serde_json::to_string(&peer_pubkeys).unwrap_or_default();
                        trees.set_path(&peer_list_path, updated_json).await?;
                    }
                }
            }
        }

        Ok(())
    }

    // === Database Sync Relationship Methods ===

    /// Add a tree to the sync relationship with a peer.
    ///
    /// # Arguments
    /// * `peer_pubkey` - The peer's public key
    /// * `tree_root_id` - The root ID of the tree to sync
    ///
    /// # Returns
    /// A Result indicating success or an error.
    pub(super) async fn add_tree_sync(
        &self,
        peer_pubkey: &PublicKey,
        tree_root_id: &ID,
    ) -> Result<()> {
        let pk_str = peer_pubkey.to_string();
        let tree_root_str = tree_root_id.to_string();

        // First check if peer exists using path-based check
        let peers = self.txn.get_store::<DocStore>(PEERS_SUBTREE).await?;
        if !peers.contains_path_str(&pk_str).await {
            return Err(Error::Sync(Box::new(SyncError::PeerNotFound(pk_str))));
        }

        let trees = self.txn.get_store::<DocStore>(TREES_SUBTREE).await?;

        // Get existing peer list for this tree, or create empty list
        let peer_list_path = path!(&tree_root_str, "peer_pubkeys");
        let peer_list_result = trees.get_path_as::<String>(&peer_list_path).await;
        let mut peer_pubkeys: Vec<String> = peer_list_result
            .ok()
            .and_then(|json| serde_json::from_str(&json).ok())
            .unwrap_or_else(Vec::new);

        // Add peer if not already present
        if !peer_pubkeys.contains(&pk_str) {
            peer_pubkeys.push(pk_str.clone());

            // Store the updated list using path-based access (as JSON)
            let peer_list_json = serde_json::to_string(&peer_pubkeys).unwrap_or_default();
            trees.set_path(&peer_list_path, peer_list_json).await?;

            // Also store tree_id for consistency
            trees
                .set_path(path!(&tree_root_str, "tree_id"), tree_root_str.clone())
                .await?;
        } else {
            debug!(peer = %pk_str, tree = %tree_root_str, "Peer already syncing with tree");
        }

        Ok(())
    }

    /// Persist a delegated-database dependency and inherit the parent's peer
    /// relationships onto it. The edge remains after the immediate acquisition
    /// so serving policy and future periodic sync continue to follow the parent.
    pub(super) async fn add_dependency(&self, parent: &ID, dependency: &ID) -> Result<()> {
        let dependencies = self.txn.get_store::<DocStore>(DEPENDENCIES_SUBTREE).await?;
        let parent_str = parent.to_string();
        let dependency_str = dependency.to_string();
        let list_path = path!(&parent_str, "database_ids");
        let mut database_ids: Vec<String> = dependencies
            .get_path_as::<String>(&list_path)
            .await
            .ok()
            .and_then(|json| serde_json::from_str(&json).ok())
            .unwrap_or_default();
        if !database_ids.contains(&dependency_str) {
            database_ids.push(dependency_str);
            database_ids.sort();
            dependencies
                .set_path(&list_path, serde_json::to_string(&database_ids).unwrap())
                .await?;
        }

        for peer in self.get_tree_peers(parent).await? {
            self.add_tree_sync(peer.public_key(), dependency).await?;
        }
        Ok(())
    }

    /// Get the direct delegated-database dependencies of a database.
    pub(super) async fn get_dependencies(&self, parent: &ID) -> Result<Vec<ID>> {
        let dependencies = self.txn.get_store::<DocStore>(DEPENDENCIES_SUBTREE).await?;
        let list_path = path!(&parent.to_string(), "database_ids");
        let database_ids: Vec<String> = dependencies
            .get_path_as::<String>(&list_path)
            .await
            .ok()
            .and_then(|json| serde_json::from_str(&json).ok())
            .unwrap_or_default();
        database_ids.into_iter().map(|id| ID::parse(&id)).collect()
    }

    /// Resolve the effective sync settings for a database, inheriting from all
    /// tracked parent dependency edges when the database has no direct setting.
    pub(super) async fn inherited_settings(
        &self,
        database_id: &ID,
        user_mgr: &super::account_sync_manager::AccountSyncManager<'_>,
    ) -> Result<Option<crate::account::SyncSettings>> {
        let dependencies = self.txn.get_store::<DocStore>(DEPENDENCIES_SUBTREE).await?;
        let all = dependencies.get_all().await?;
        let mut current = vec![database_id.clone()];
        let mut seen = std::collections::HashSet::new();
        let mut inherited = Vec::new();
        while let Some(candidate) = current.pop() {
            if !seen.insert(candidate.clone()) {
                continue;
            }
            if let Some(settings) = user_mgr.get_combined_settings(&candidate).await? {
                if candidate == *database_id {
                    return Ok(Some(settings));
                }
                inherited.push(settings);
            }
            for parent in all.keys() {
                let Ok(parent_id) = ID::parse(parent) else {
                    continue;
                };
                if self
                    .get_dependencies(&parent_id)
                    .await?
                    .contains(&candidate)
                {
                    current.push(parent_id);
                }
            }
        }
        Ok((!inherited.is_empty()).then(|| merge_sync_settings(inherited)))
    }

    /// Remove a tree from the sync relationship with a peer.
    ///
    /// # Arguments
    /// * `peer_pubkey` - The peer's public key
    /// * `tree_root_id` - The root ID of the tree to stop syncing
    ///
    /// # Returns
    /// A Result indicating success or an error.
    pub(super) async fn remove_tree_sync(
        &self,
        peer_pubkey: &PublicKey,
        tree_root_id: &ID,
    ) -> Result<()> {
        let pk_str = peer_pubkey.to_string();
        let tree_root_str = tree_root_id.to_string();
        info!(peer = %pk_str, tree = %tree_root_str, "Removing tree sync relationship");
        let trees = self.txn.get_store::<DocStore>(TREES_SUBTREE).await?;

        // Get existing peer list for this tree
        let peer_list_path = path!(&tree_root_str, "peer_pubkeys");
        if let Ok(peer_list_json) = trees.get_path_as::<String>(&peer_list_path).await
            && let Ok(mut peer_pubkeys) = serde_json::from_str::<Vec<String>>(&peer_list_json)
        {
            // Remove the peer from the list
            let initial_len = peer_pubkeys.len();
            peer_pubkeys.retain(|p| p.as_str() != pk_str);

            if peer_pubkeys.len() != initial_len {
                // Peer was removed
                if peer_pubkeys.is_empty() {
                    // Remove the entire tree record if no peers left
                    trees.delete(&tree_root_str).await?;
                } else {
                    // Update the peer list
                    let updated_json = serde_json::to_string(&peer_pubkeys).unwrap_or_default();
                    trees.set_path(&peer_list_path, updated_json).await?;
                }
            }
        }

        Ok(())
    }

    /// Get the list of trees synced with a peer.
    ///
    /// # Arguments
    /// * `peer_pubkey` - The peer's public key
    ///
    /// # Returns
    /// A vector of tree root IDs synced with this peer.
    pub(super) async fn get_peer_trees(&self, peer_pubkey: &PublicKey) -> Result<Vec<ID>> {
        let pk_str = peer_pubkey.to_string();
        let trees = self.txn.get_store::<DocStore>(TREES_SUBTREE).await?;
        let all_trees = trees.get_all().await?;
        let mut synced_trees = Vec::new();

        for tree_id_str in all_trees.keys() {
            let peer_list_path = path!(tree_id_str, "peer_pubkeys");
            if let Ok(peer_list_json) = trees.get_path_as::<String>(&peer_list_path).await
                && let Ok(peer_pubkeys) = serde_json::from_str::<Vec<String>>(&peer_list_json)
                && peer_pubkeys.contains(&pk_str)
                && let Ok(id) = ID::parse(tree_id_str)
            {
                synced_trees.push(id);
            }
        }

        Ok(synced_trees)
    }

    /// Get all peers that sync a specific tree.
    ///
    /// # Arguments
    /// * `tree_root_id` - The root ID of the tree
    ///
    /// # Returns
    /// A vector of peer public keys that sync this tree.
    pub(super) async fn get_tree_peers(&self, tree_root_id: &ID) -> Result<Vec<PeerId>> {
        let tree_root_str = tree_root_id.to_string();
        let trees = self.txn.get_store::<DocStore>(TREES_SUBTREE).await?;
        let peer_list_path = path!(&tree_root_str, "peer_pubkeys");
        let peer_list_result = trees.get_path_as::<String>(&peer_list_path).await;
        let string_vec: Vec<String> = peer_list_result
            .ok()
            .and_then(|json| serde_json::from_str(&json).ok())
            .unwrap_or_else(Vec::new);
        Ok(string_vec
            .into_iter()
            .filter_map(|s| PublicKey::from_prefixed_string(&s).ok())
            .map(PeerId::new)
            .collect())
    }

    /// Check if a tree is synced with a specific peer.
    ///
    /// # Arguments
    /// * `peer_pubkey` - The peer's public key
    /// * `tree_root_id` - The root ID of the tree
    ///
    /// # Returns
    /// True if the tree is synced with the peer, false otherwise.
    pub(super) async fn is_tree_synced_with_peer(
        &self,
        peer_pubkey: &PublicKey,
        tree_root_id: &ID,
    ) -> Result<bool> {
        let pk_str = peer_pubkey.to_string();
        let tree_root_str = tree_root_id.to_string();
        let trees = self.txn.get_store::<DocStore>(TREES_SUBTREE).await?;
        let peer_list_path = path!(&tree_root_str, "peer_pubkeys");
        match trees.get_path_as::<String>(&peer_list_path).await {
            Ok(peer_list_json) => {
                if let Ok(peer_pubkeys) = serde_json::from_str::<Vec<String>>(&peer_list_json) {
                    Ok(peer_pubkeys.contains(&pk_str))
                } else {
                    Ok(false)
                }
            }
            Err(_) => Ok(false),
        }
    }

    // === Address Management Methods ===

    /// The additive marker does not change the mixed address list older
    /// readers use. An absent marker never authorizes a legacy HTTP hint.
    async fn configured_http(peers: &DocStore, peer: &str) -> Result<Vec<String>> {
        let Some(value) = peers.try_get_path(path!(peer, CONFIGURED_HTTP)).await? else {
            return Ok(Vec::new());
        };
        let json = String::try_from(&value)?;
        serde_json::from_str(&json)
            .map_err(|error| SyncError::SerializationError(error.to_string()).into())
    }

    /// Return addresses eligible for automatic outbound selection.
    pub(super) async fn outbound_addresses(&self, peer_pubkey: &PublicKey) -> Result<Vec<Address>> {
        let mut info = self
            .get_peer_info(peer_pubkey)
            .await?
            .ok_or_else(|| SyncError::PeerNotFound(peer_pubkey.to_string()))?;
        if info.addresses.iter().any(is_http) {
            let peers = self.txn.get_store::<DocStore>(PEERS_SUBTREE).await?;
            let configured = Self::configured_http(&peers, &peer_pubkey.to_string()).await?;
            info.addresses
                .retain(|address| !is_http(address) || configured.contains(&address.address));
        }
        Ok(info.addresses)
    }

    /// Record local configuration, including explicit re-adds of learned hints.
    pub(super) async fn add_configured_address(
        &self,
        peer_pubkey: &PublicKey,
        address: Address,
    ) -> Result<bool> {
        let http = is_http(&address).then(|| address.address.clone());
        let added = self.add_address(peer_pubkey, address).await?;
        if let Some(http) = http {
            let peers = self.txn.get_store::<DocStore>(PEERS_SUBTREE).await?;
            let pk_str = peer_pubkey.to_string();
            let mut configured = Self::configured_http(&peers, &pk_str).await?;
            if !configured.contains(&http) {
                configured.push(http);
                Self::write_configured_http(&peers, &pk_str, &configured).await?;
                return Ok(true);
            }
        }
        Ok(added)
    }

    async fn write_configured_http(
        peers: &DocStore,
        peer: &str,
        addresses: &[String],
    ) -> Result<()> {
        let json = serde_json::to_string(addresses)
            .map_err(|error| SyncError::SerializationError(error.to_string()))?;
        peers.set_path(path!(peer, CONFIGURED_HTTP), json).await
    }

    /// Add an address hint without authorizing outbound HTTP.
    ///
    /// # Arguments
    /// * `peer_pubkey` - The peer's public key
    /// * `address` - The address to add
    ///
    /// # Returns
    /// A Result indicating success or an error.
    pub(super) async fn add_address(
        &self,
        peer_pubkey: &PublicKey,
        address: Address,
    ) -> Result<bool> {
        let pk_str = peer_pubkey.to_string();
        let peers = self.txn.get_store::<DocStore>(PEERS_SUBTREE).await?;

        // Check if peer exists
        if !peers.contains_path_str(&pk_str).await {
            return Err(Error::Sync(Box::new(SyncError::PeerNotFound(pk_str))));
        }

        // Get current addresses
        let addresses_result = peers
            .get_path_as::<String>(path!(&pk_str, "addresses"))
            .await;
        let mut all_addresses: Vec<Address> = addresses_result
            .ok()
            .and_then(|json| serde_json::from_str(&json).ok())
            .unwrap_or_else(Vec::new);

        // Add the new address if not already present
        if !all_addresses.contains(&address) {
            all_addresses.push(address);

            // Store updated addresses
            let addresses_json = serde_json::to_string(&all_addresses).unwrap_or_default();
            peers
                .set_path(path!(&pk_str, "addresses"), addresses_json)
                .await?;

            // Update last_seen timestamp
            let now = self.txn.now_rfc3339()?;
            peers.set_path(path!(&pk_str, "last_seen"), now).await?;
            return Ok(true);
        }

        Ok(false)
    }

    /// Remove a specific address from a peer.
    ///
    /// # Arguments
    /// * `peer_pubkey` - The peer's public key
    /// * `address` - The address to remove
    ///
    /// # Returns
    /// A Result indicating success or an error (true if removed, false if not found).
    pub(super) async fn remove_address(
        &self,
        peer_pubkey: &PublicKey,
        address: &Address,
    ) -> Result<bool> {
        let pk_str = peer_pubkey.to_string();
        let peers = self.txn.get_store::<DocStore>(PEERS_SUBTREE).await?;

        // Check if peer exists
        if !peers.contains_path_str(&pk_str).await {
            return Err(Error::Sync(Box::new(SyncError::PeerNotFound(pk_str))));
        }

        // Get current addresses
        let addresses_result = peers
            .get_path_as::<String>(path!(&pk_str, "addresses"))
            .await;
        let mut all_addresses: Vec<Address> = addresses_result
            .ok()
            .and_then(|json| serde_json::from_str(&json).ok())
            .unwrap_or_else(Vec::new);

        // Remove the address
        if is_http(address) {
            let mut configured = Self::configured_http(&peers, &pk_str).await?;
            let initial_len = configured.len();
            configured.retain(|configured| configured != &address.address);
            if configured.len() != initial_len {
                Self::write_configured_http(&peers, &pk_str, &configured).await?;
            }
        }
        let initial_len = all_addresses.len();
        all_addresses.retain(|a| a != address);

        if all_addresses.len() != initial_len {
            // Address was removed, update storage
            let addresses_json = serde_json::to_string(&all_addresses).unwrap_or_default();
            peers
                .set_path(path!(&pk_str, "addresses"), addresses_json)
                .await?;

            // Update last_seen timestamp
            let now = self.txn.now_rfc3339()?;
            peers.set_path(path!(&pk_str, "last_seen"), now).await?;

            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Get addresses for a peer, optionally filtered by transport type.
    ///
    /// # Arguments
    /// * `peer_pubkey` - The peer's public key
    /// * `transport_type` - Optional transport type filter
    ///
    /// # Returns
    /// A vector of addresses matching the criteria.
    pub(super) async fn get_addresses(
        &self,
        peer_pubkey: &PublicKey,
        transport_type: Option<&str>,
    ) -> Result<Vec<Address>> {
        if let Some(peer_info) = self.get_peer_info(peer_pubkey).await? {
            match transport_type {
                Some(transport) => Ok(peer_info
                    .get_addresses(transport)
                    .into_iter()
                    .cloned()
                    .collect()),
                None => Ok(peer_info.addresses),
            }
        } else {
            Ok(Vec::new())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Database, Instance, NewAccount, auth::crypto::PrivateKey, backend::database::InMemory,
        crdt::Doc,
    };

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn storage_report_reads_durable_graph_without_starting_sync() -> Result<()> {
        use crate::{
            account::{
                AccountStatus, StorageReasonKind, StorageRetainer, SyncSettings, local_logins,
            },
            backend::database::Sqlite,
            sync::Sync,
        };

        let dir = tempfile::tempdir()?;
        let db_path = dir.path().join("storage.sqlite");
        let (before, ids) = {
            let (instance, mut steve) = Instance::create_backend(
                Box::new(Sqlite::open(&db_path).await?),
                NewAccount::passwordless("steve"),
            )
            .await?;
            let key = steve.get_default_key()?;
            let signing_key = steve.get_signing_key(&key)?;
            let named = |name: &str| {
                let mut settings = Doc::new();
                settings.set("name", name);
                settings
            };
            let identity = steve.create_identity("identity", &key).await?;
            let start = steve.create_database(named("start"), &key).await?;
            let leaf = Database::create(&instance, signing_key.clone(), named("leaf")).await?;
            steve
                .track_database(leaf.root_id(), &key, SyncSettings::disabled())
                .await?;

            // Treat the disabled alias as a second registration of the same
            // Account, with an independent native tracking record.
            let mut disabled = steve.account_info().unwrap().clone();
            disabled.username = "steve-disabled".into();
            disabled.status = AccountStatus::Disabled;
            let alias_login = uuid::Uuid::new_v4().to_string();
            local_logins::register(&instance, &alias_login, &disabled).await?;
            let alias_only = Database::create(&instance, signing_key, named("alias only")).await?;
            crate::account::local_state::update(&instance, &alias_login, |state| {
                state.databases.insert(
                    alias_only.root_id().to_string(),
                    crate::account::TrackedDatabase {
                        database_id: alias_only.root_id().clone(),
                        key_id: key.clone(),
                        sync_settings: SyncSettings::disabled(),
                    },
                );
                Ok(())
            })
            .await?;

            // One intermediate root has no Entries locally. Traversal must
            // still go through that root, retaining both incoming diamond edges.
            let missing = ID::from_bytes("not held on this instance");
            let sync = Sync::new(instance.clone()).await?;
            let tx = sync.sync_tree.new_transaction().await?;
            let peers = PeerManager::new(&tx);
            for (from, to) in [
                (start.root_id(), identity.root_id()),
                (start.root_id(), &missing),
                (identity.root_id(), leaf.root_id()),
                (&missing, leaf.root_id()),
                (leaf.root_id(), start.root_id()),
                (instance.users_db_id(), leaf.root_id()),
            ] {
                peers.add_dependency(from, to).await?;
            }
            tx.commit().await?;
            let backend = instance.require_local_engine()?;
            let mut metadata = backend.get_instance_metadata().await?.unwrap();
            metadata.sync_db = Some(sync.sync_tree_root_id().clone());
            backend.set_instance_metadata(&metadata).await?;
            let report = steve.admin().await?.storage_report().await?;
            let ids = (
                steve.account().id().clone(),
                start.root_id().clone(),
                identity.root_id().clone(),
                leaf.root_id().clone(),
                missing,
                alias_only.root_id().clone(),
            );
            (report, ids)
        };

        let instance = Instance::open_backend(Box::new(Sqlite::open(&db_path).await?)).await?;
        let steve = instance.login_account("steve", "").await?;
        let admin = steve.admin().await?;
        let report = admin.storage_report().await?;
        assert!(instance.sync().is_none());
        assert_eq!(report, before);
        let (account, start, identity, leaf, missing, alias_only) = ids;
        assert_eq!(
            report.account_names[&account],
            ["steve".into(), "steve-disabled".into()].into()
        );
        assert!(
            report.databases[&alias_only]
                .reasons
                .iter()
                .any(|r| r.retainer == StorageRetainer::Account(account.clone())
                    && r.via_parent.is_none())
        );
        assert!(!report.databases.contains_key(&missing));
        let row = &report.databases[&leaf];
        let parents: BTreeSet<_> = row
            .reasons
            .iter()
            .filter(|r| r.origin_database == start)
            .filter_map(|r| r.via_parent.clone())
            .collect();
        assert_eq!(parents, [identity.clone(), missing].into());
        assert!(
            row.reasons
                .iter()
                .any(|r| r.kind == StorageReasonKind::TrackedIdentity
                    && r.origin_database == identity)
        );
        assert!(
            row.reasons
                .iter()
                .any(|r| r.kind == StorageReasonKind::TrackedDatabase && r.via_parent.is_none())
        );
        assert!(
            row.reasons
                .iter()
                .any(|r| r.retainer == StorageRetainer::Instance)
        );
        assert_eq!(
            report.shared_entry_bytes,
            row.entry_bytes
                + report.databases[&start].entry_bytes
                + report.databases[&identity].entry_bytes
        );
        assert_eq!(
            report.total_entry_bytes,
            report.shared_entry_bytes
                + report.non_account_entry_bytes
                + report.exclusive_account_bytes.values().sum::<u64>()
        );

        // No metadata pointer is a legitimate empty graph; an unreadable
        // pointer must not silently erase inherited reasons.
        let backend = instance.require_local_engine()?;
        let mut metadata = backend.get_instance_metadata().await?.unwrap();
        let sync_id = metadata
            .sync_db
            .replace(ID::from_bytes("not a database"))
            .unwrap();
        backend.set_instance_metadata(&metadata).await?;
        assert!(admin.storage_report().await.is_err());
        metadata.sync_db = Some(sync_id.clone());
        backend.set_instance_metadata(&metadata).await?;
        let sync_db = Database::open(&instance, &sync_id)
            .await?
            .with_key(instance.signing_key()?.clone());
        let tx = sync_db.new_transaction().await?;
        tx.get_store::<DocStore>(DEPENDENCIES_SUBTREE)
            .await?
            .set_path(path!(&start.to_string(), "database_ids"), "not JSON")
            .await?;
        tx.commit().await?;
        assert!(
            matches!(admin.storage_report().await, Err(Error::Sync(err)) if matches!(*err, SyncError::InvalidData(_)))
        );
        Ok(())
    }

    #[tokio::test]
    async fn inherited_settings_merge_shared_parents_and_prefer_direct_tracking() {
        let (instance, _) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
                .await
                .unwrap();
        let sync_tree = Database::create(&instance, PrivateKey::generate(), Doc::new())
            .await
            .unwrap();
        let txn = sync_tree.new_transaction().await.unwrap();
        let peers = PeerManager::new(&txn);
        let users = super::super::account_sync_manager::AccountSyncManager::new(&txn);
        let parent_a = ID::from_bytes("parent-a");
        let parent_b = ID::from_bytes("parent-b");
        let dependency = ID::from_bytes("shared-dependency");

        users
            .set_combined_settings(
                &parent_a,
                &crate::account::SyncSettings::enabled().with_interval(300),
            )
            .await
            .unwrap();
        users
            .set_combined_settings(
                &parent_b,
                &crate::account::SyncSettings::on_commit().with_interval(60),
            )
            .await
            .unwrap();
        peers.add_dependency(&parent_a, &dependency).await.unwrap();
        peers.add_dependency(&parent_b, &dependency).await.unwrap();

        let inherited = peers
            .inherited_settings(&dependency, &users)
            .await
            .unwrap()
            .unwrap();
        assert!(inherited.sync_enabled);
        assert!(inherited.sync_on_commit);
        assert_eq!(inherited.interval_seconds, Some(60));

        users
            .set_combined_settings(&dependency, &crate::account::SyncSettings::disabled())
            .await
            .unwrap();
        let direct = peers
            .inherited_settings(&dependency, &users)
            .await
            .unwrap()
            .unwrap();
        assert!(!direct.sync_enabled, "direct settings must take precedence");
    }

    #[tokio::test]
    async fn invalid_direct_policy_must_not_restore_inherited_serving() {
        let (instance, _) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
                .await
                .unwrap();
        let sync_tree = Database::create(&instance, PrivateKey::generate(), Doc::new())
            .await
            .unwrap();
        let txn = sync_tree.new_transaction().await.unwrap();
        let peers = PeerManager::new(&txn);
        let users = super::super::account_sync_manager::AccountSyncManager::new(&txn);
        let parent = ID::from_bytes("parent");
        let dependency = ID::from_bytes("dependency");
        users
            .set_combined_settings(&parent, &crate::account::SyncSettings::enabled())
            .await
            .unwrap();
        users
            .set_combined_settings(&dependency, &crate::account::SyncSettings::disabled())
            .await
            .unwrap();
        peers.add_dependency(&parent, &dependency).await.unwrap();
        assert!(
            !peers
                .inherited_settings(&dependency, &users)
                .await
                .unwrap()
                .unwrap()
                .sync_enabled
        );

        // An unreadable direct policy is not an absent tracking record. It
        // must fail closed, not fall back to the enabled parent's policy.
        txn.get_store::<DocStore>(super::super::account_sync_manager::DATABASE_USERS_SUBTREE)
            .await
            .unwrap()
            .set_path(path!(&dependency.to_string(), "combined_settings"), false)
            .await
            .unwrap();
        peers
            .inherited_settings(&dependency, &users)
            .await
            .expect_err("an invalid direct policy must not enable inherited serving");
    }
}
