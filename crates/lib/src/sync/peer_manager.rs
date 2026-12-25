//! Internal peer management for the sync module.
//!
//! This module handles all peer registration, status tracking, and tree-peer
//! sync relationships. It operates on the sync tree but doesn't own it.

use std::{collections::HashSet, fmt, marker::PhantomData};

use serde::{
    Deserialize, Deserializer,
    de::{IgnoredAny, SeqAccess, Visitor},
};
use tracing::{debug, info};

use super::{
    error::SyncError,
    peer_types::{Address, ConnectionState, PeerInfo, PeerStatus},
    route::is_http,
};
use crate::{
    Error, Result, Transaction, auth::crypto::PublicKey, crdt::doc::path, entry::ID,
    instance::settings_merge::merge_sync_settings, store::DocStore, sync::PeerId,
};

/// Private constants for peer management subtree names
pub(super) const PEERS_SUBTREE: &str = "peers"; // Maps peer pubkey -> PeerInfo
pub(super) const TREES_SUBTREE: &str = "trees"; // Maps tree ID -> list of peer pubkeys
pub(super) const DEPENDENCIES_SUBTREE: &str = "dependencies"; // Maps parent tree -> delegated database roots
const CONFIGURED_HTTP: &str = "configured_http";

pub(crate) struct BlobProvider {
    pub(crate) id: PeerId,
    pub(super) addresses: Vec<Address>,
}

#[cfg(test)]
impl BlobProvider {
    pub(crate) fn addresses(&self) -> &[Address] {
        &self.addresses
    }
}

#[derive(Default)]
pub(crate) struct BlobProviders {
    pub(crate) providers: Vec<BlobProvider>,
    /// A scan limit may have hidden an otherwise eligible provider.
    pub(super) incomplete: bool,
    #[cfg(test)]
    pub(super) peers_inspected: usize,
    #[cfg(test)]
    pub(super) routes_inspected: Vec<usize>,
}

/// Decode only the prefix of a stored JSON array. Serde still walks the tail
/// to validate framing, but does not allocate or deserialize its candidates.
fn stored_prefix<'de, T: Deserialize<'de>>(json: &'de str, limit: usize) -> Result<(Vec<T>, bool)> {
    struct Prefix<T>(usize, PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for Prefix<T> {
        type Value = (Vec<T>, bool);

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a stored JSON array")
        }

        fn visit_seq<A: SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut entries = Vec::new();
            while entries.len() < self.0 {
                let Some(entry) = seq.next_element()? else {
                    return Ok((entries, false));
                };
                entries.push(entry);
            }
            let more = seq.next_element::<IgnoredAny>()?.is_some();
            if more {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
            }
            Ok((entries, more))
        }
    }

    let mut de = serde_json::Deserializer::from_str(json);
    de.deserialize_seq(Prefix(limit, PhantomData))
        .and_then(|prefix| {
            de.end()?;
            Ok(prefix)
        })
        .map_err(|error| SyncError::SerializationError(error.to_string()).into())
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

        let status = Self::peer_status(&peers, pk_str).await;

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

    async fn peer_status(peers: &DocStore, pk_str: &str) -> PeerStatus {
        match peers
            .get_path_as::<String>(path!(pk_str, "status"))
            .await
            .as_deref()
        {
            Ok("inactive") => PeerStatus::Inactive,
            Ok("blocked") => PeerStatus::Blocked,
            _ => PeerStatus::Active,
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
        Self::read_configured_http(peers, peer).await
    }

    async fn read_configured_http<T: serde::de::DeserializeOwned + Default>(
        peers: &DocStore,
        peer: &str,
    ) -> Result<T> {
        let Some(value) = peers.try_get_path(path!(peer, CONFIGURED_HTTP)).await? else {
            return Ok(T::default());
        };
        let json = <&str>::try_from(&value)?;
        serde_json::from_str(json)
            .map_err(|error| SyncError::SerializationError(error.to_string()).into())
    }

    /// Prepare a bounded, ordered prefix of this Database's active sync peers.
    /// The Doc and JSON strings still have to be read; entries past a scan cap
    /// are skipped structurally without constructing additional keys or routes.
    pub(super) async fn blob_providers(
        &self,
        database: &ID,
        provider_limit: usize,
        scan_limit: usize,
    ) -> Result<BlobProviders> {
        let trees = self.txn.get_store::<DocStore>(TREES_SUBTREE).await?;
        let Some(value) = trees
            .try_get_path(path!(&database.to_string(), "peer_pubkeys"))
            .await?
        else {
            return Ok(BlobProviders::default());
        };
        let (keys, more_keys) = stored_prefix::<String>(<&str>::try_from(&value)?, scan_limit)?;
        let peers = self.txn.get_store::<DocStore>(PEERS_SUBTREE).await?;
        let mut prepared = BlobProviders::default();
        for key in keys {
            if prepared.providers.len() == provider_limit {
                break;
            }
            #[cfg(test)]
            {
                prepared.peers_inspected += 1;
            }
            let Ok(pubkey) = PublicKey::from_prefixed_string(&key) else {
                continue;
            };
            let key = pubkey.to_string();
            let Some(value) = peers.try_get_path(path!(&key, "pubkey")).await? else {
                continue;
            };
            let status = peers.try_get_path(path!(&key, "status")).await?;
            match status.as_ref().map(<&str>::try_from).transpose()? {
                // Only a genuinely missing legacy field defaults to active.
                None | Some("active") => {}
                Some("inactive" | "blocked") => continue,
                Some(_) => {
                    return Err(SyncError::SerializationError(
                        "invalid blob provider status".into(),
                    )
                    .into());
                }
            }
            let id = PeerId::new(PublicKey::from_prefixed_string(<&str>::try_from(&value)?)?);
            let Some(value) = peers.try_get_path(path!(&key, "addresses")).await? else {
                continue;
            };
            let (mut addresses, more_addresses) =
                stored_prefix::<Address>(<&str>::try_from(&value)?, scan_limit)?;
            #[cfg(test)]
            {
                prepared.routes_inspected.push(addresses.len());
            }
            if addresses.iter().any(is_http) {
                // Read provenance once, not once per candidate. The legacy
                // marker is an unindexed JSON list and must be decoded whole.
                let configured: HashSet<String> = Self::read_configured_http(&peers, &key).await?;
                addresses
                    .retain(|address| !is_http(address) || configured.contains(&address.address));
            }
            if addresses.is_empty() {
                // A skipped suffix might have made this peer eligible. For a
                // retained peer, exhausting the prefix without an answer is
                // already a provider failure, not an absence answer.
                prepared.incomplete |= more_addresses;
            } else {
                prepared.providers.push(BlobProvider { id, addresses });
            }
        }
        prepared.incomplete |= more_keys && prepared.providers.len() < provider_limit;
        Ok(prepared)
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
        Database, Instance, NewAccount,
        auth::crypto::PrivateKey,
        backend::database::InMemory,
        crdt::{Doc, doc::Value},
    };

    #[tokio::test]
    async fn blob_preparation_distinguishes_missing_and_invalid_peer_status() -> Result<()> {
        let (instance, _) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
                .await?;
        let sync = crate::sync::Sync::new(instance.clone()).await?;
        let database = ID::from_bytes("blob database");
        let txn = sync.sync_tree.new_transaction().await?;
        let trees = txn.get_store::<DocStore>(TREES_SUBTREE).await?;
        let peer = PrivateKey::generate().public_key().to_string();
        trees
            .set_path(
                path!(&database.to_string(), "peer_pubkeys"),
                serde_json::to_string(&[&peer]).unwrap(),
            )
            .await?;
        let peers = txn.get_store::<DocStore>(PEERS_SUBTREE).await?;
        peers.set_path(path!(&peer, "pubkey"), peer.clone()).await?;
        let address = Address::iroh("fixture");
        peers
            .set_path(
                path!(&peer, "addresses"),
                serde_json::to_string(&[&address]).unwrap(),
            )
            .await?;
        txn.commit().await?;

        let legacy = sync.blob_providers(&database).await?;
        assert_eq!(legacy.providers.len(), 1);
        assert_eq!(legacy.providers[0].addresses, [address]);

        for (status, eligible) in [
            (Value::from("active"), Some(true)),
            (Value::from("inactive"), Some(false)),
            (Value::from("blocked"), Some(false)),
            (Value::from("unrecognized"), None),
            (Value::from(17i64), None),
        ] {
            let txn = sync.sync_tree.new_transaction().await?;
            let peers = txn.get_store::<DocStore>(PEERS_SUBTREE).await?;
            peers
                .set_path(path!(&peer, "status"), status.clone())
                .await?;
            txn.commit().await?;
            let result = sync.blob_providers(&database).await;
            match eligible {
                Some(eligible) => assert_eq!(result?.providers.len(), usize::from(eligible)),
                None => assert!(
                    result.is_err(),
                    "invalid status {status:?} must fail preparation"
                ),
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn blob_preparation_counts_raw_entries_and_stops_after_sixteen_providers() -> Result<()> {
        let (instance, _) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
                .await?;
        let sync = crate::sync::Sync::new(instance.clone()).await?;
        let txn = sync.sync_tree.new_transaction().await?;
        let manager = PeerManager::new(&txn);
        let database = ID::from_bytes("blob database");
        let peers = txn.get_store::<DocStore>(PEERS_SUBTREE).await?;
        let trees = txn.get_store::<DocStore>(TREES_SUBTREE).await?;
        let mut ids = Vec::new();
        for i in 0..18 {
            let key = PrivateKey::generate().public_key();
            manager.register_peer(&key, None).await?;
            let peer = key.to_string();
            match i {
                0 => peers.set_path(path!(&peer, "status"), "inactive").await?,
                1 => {
                    let routes = vec![Address::new("unsupported", "opaque"); 257];
                    peers
                        .set_path(
                            path!(&peer, "addresses"),
                            serde_json::to_string(&routes).unwrap(),
                        )
                        .await?;
                }
                17 => {
                    manager.add_address(&key, Address::http("unread")).await?;
                    // If preparation reaches this peer, reading its marker errors.
                    peers
                        .set_path(path!(&peer, CONFIGURED_HTTP), "invalid JSON")
                        .await?;
                }
                _ => {
                    manager
                        .add_address(&key, Address::iroh(peer.clone()))
                        .await?;
                }
            }
            ids.push(peer);
        }
        let db = database.to_string();
        let peer_list = path!(&db, "peer_pubkeys");
        trees
            .set_path(&peer_list, serde_json::to_string(&ids).unwrap())
            .await?;
        txn.commit().await?;

        let prepared = sync.blob_providers(&database).await?;
        assert!(!prepared.incomplete);
        assert_eq!(prepared.peers_inspected, 17); // 1 inactive, then 16 eligible.
        assert_eq!(prepared.routes_inspected, [vec![256], vec![1; 15]].concat());
        assert_eq!(
            prepared
                .providers
                .iter()
                .map(|p| p.id.public_key().to_string())
                .collect::<Vec<_>>(),
            ids[1..17]
        );

        let txn = sync.sync_tree.new_transaction().await?;
        let trees = txn.get_store::<DocStore>(TREES_SUBTREE).await?;
        let mut sparse = vec!["invalid key"; 255];
        sparse.extend([ids[1].as_str(), ids[17].as_str()]);
        trees
            .set_path(&peer_list, serde_json::to_string(&sparse).unwrap())
            .await?;
        txn.commit().await?;
        let prepared = sync.blob_providers(&database).await?;
        assert!(prepared.incomplete);
        assert_eq!(prepared.peers_inspected, 256);
        assert_eq!(prepared.routes_inspected, [256]);
        assert_eq!(prepared.providers.len(), 1);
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
