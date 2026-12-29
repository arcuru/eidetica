//! Internal peer management for the sync module.
//!
//! This module handles all peer registration, status tracking, and tree-peer
//! sync relationships. It operates on the sync tree but doesn't own it.

use std::collections::{HashMap, HashSet};

use serde::de::DeserializeOwned;
use tracing::{debug, info, warn};

use super::{
    error::SyncError,
    peer_types::{Address, ConnectionState, PeerInfo, PeerStatus},
    route::is_http,
};
use crate::{
    Error, Result, Transaction,
    account::SyncSettings,
    auth::crypto::PublicKey,
    crdt::doc::{Doc, Value, path},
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

/// Reverse dependency edges from one transaction, reusable for a set of trees.
#[derive(Default)]
pub(super) struct DependencyParents {
    parents: HashMap<ID, Vec<ID>>,
    malformed: HashSet<ID>,
}

impl DependencyParents {
    pub(super) async fn inherited_settings<F>(
        &self,
        database_id: &ID,
        mut direct_settings: impl FnMut(ID) -> F,
    ) -> Result<Option<SyncSettings>>
    where
        F: Future<Output = Result<Option<SyncSettings>>>,
    {
        let mut current = vec![database_id];
        let mut seen = HashSet::new();
        let mut inherited = Vec::new();
        while let Some(candidate) = current.pop() {
            if !seen.insert(candidate) {
                continue;
            }
            if self.malformed.contains(candidate) {
                return Err(SyncError::SerializationError(format!(
                    "Malformed dependency registration for {candidate}"
                ))
                .into());
            }
            if candidate != database_id
                && let Some(settings) = direct_settings(candidate.clone()).await?
            {
                inherited.push(settings);
            }
            if let Some(parents) = self.parents.get(candidate) {
                current.extend(parents);
            }
        }
        // Preserve the merged flags and properties, but only enabled policies
        // can contribute a cadence to an enabled dependency.
        if inherited.iter().any(|settings| settings.sync_enabled) {
            for settings in &mut inherited {
                if !settings.sync_enabled {
                    settings.interval_seconds = None;
                }
            }
        }
        Ok((!inherited.is_empty()).then(|| merge_sync_settings(inherited)))
    }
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
        let peers = self.txn.get_store::<DocStore>(PEERS_SUBTREE).await?;
        registration_row(peers.get_all().await?.get_literal(pubkey.to_string()))?
            .map(Self::decode_peer_info)
            .transpose()
            .map(Option::flatten)
    }

    fn decode_peer_info(row: &Doc) -> Result<Option<PeerInfo>> {
        let required = |field| -> Result<&str> {
            text_field(row, field)?.ok_or_else(|| {
                SyncError::SerializationError(format!("Missing peer {field} field")).into()
            })
        };
        let status = match text_field(row, "status")? {
            None | Some("active") => PeerStatus::Active,
            Some("inactive") => PeerStatus::Inactive,
            Some("blocked") => return Ok(None),
            Some(_) => {
                return Err(SyncError::SerializationError("Invalid peer status".into()).into());
            }
        };
        let connection_state = match row.get_as::<String>("connection_state").as_deref() {
            Some("connecting") => ConnectionState::Connecting,
            Some("connected") => ConnectionState::Connected,
            Some(s) if s.starts_with("failed:") => ConnectionState::Failed(s[7..].to_string()),
            _ => ConnectionState::Disconnected,
        };
        Ok(Some(PeerInfo {
            id: PeerId::new(PublicKey::from_prefixed_string(required("pubkey")?)?),
            display_name: row.get_as("display_name"),
            first_seen: required("first_seen")?.to_owned(),
            last_seen: required("last_seen")?.to_owned(),
            status,
            addresses: json_field(row, "addresses")?.unwrap_or_default(),
            connection_state,
            connection_attempts: row.get_as::<i64>("connection_attempts").unwrap_or(0) as u32,
            last_error: row.get_as("last_error"),
        }))
    }

    /// List all registered peers.
    ///
    /// # Returns
    /// A vector of all registered peer information.
    pub(super) async fn list_peers(&self) -> Result<Vec<PeerInfo>> {
        let peers = self.txn.get_store::<DocStore>(PEERS_SUBTREE).await?;
        let all_peers = peers.get_all().await?;
        let mut peer_list = Vec::new();

        for (_, value) in all_peers.iter() {
            if let Some(row) = registration_row(Some(value))?
                && let Some(info) = Self::decode_peer_info(row)?
            {
                peer_list.push(info);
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
    /// Whether a new registration was staged.
    pub(super) async fn add_tree_sync(
        &self,
        peer_pubkey: &PublicKey,
        tree_root_id: &ID,
    ) -> Result<bool> {
        let pk_str = peer_pubkey.to_string();
        let tree_root_str = tree_root_id.to_string();

        let peers = self.txn.get_store::<DocStore>(PEERS_SUBTREE).await?;
        if registration_row(peers.get_all().await?.get_literal(&pk_str))?.is_none() {
            return Err(Error::Sync(Box::new(SyncError::PeerNotFound(pk_str))));
        }

        let trees = self.txn.get_store::<DocStore>(TREES_SUBTREE).await?;

        // Get existing peer list for this tree, or create empty list
        let peer_list_path = path!(&tree_root_str, "peer_pubkeys");
        let mut peer_pubkeys = tree_peer_keys(trees.get_all().await?.get_literal(&tree_root_str))?;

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
            Ok(true)
        } else {
            debug!(peer = %pk_str, tree = %tree_root_str, "Peer already syncing with tree");
            Ok(false)
        }
    }

    /// Persist a delegated-database dependency and inherit the parent's peer
    /// relationships onto it. The edge remains after the immediate acquisition
    /// so serving policy and future periodic sync continue to follow the parent.
    /// Returns whether either the edge or an inherited registration was staged.
    pub(super) async fn add_dependency(&self, parent: &ID, dependency: &ID) -> Result<bool> {
        let mut changed = self.record_dependency(parent, dependency).await?;
        for peer in self.get_tree_peers(parent).await? {
            changed |= self.add_tree_sync(peer.public_key(), dependency).await?;
        }
        Ok(changed)
    }

    pub(super) async fn record_dependency(&self, parent: &ID, dependency: &ID) -> Result<bool> {
        let dependencies = self.txn.get_store::<DocStore>(DEPENDENCIES_SUBTREE).await?;
        let parent_str = parent.to_string();
        let dependency_str = dependency.to_string();
        let list_path = path!(&parent_str, "database_ids");
        let all = dependencies.get_all().await?;
        let mut database_ids = dependency_keys(all.get_literal(&parent_str))?;
        let changed = !database_ids.contains(&dependency_str);
        if changed {
            database_ids.push(dependency_str);
            database_ids.sort();
            dependencies
                .set_path(&list_path, serde_json::to_string(&database_ids).unwrap())
                .await?;
        }

        Ok(changed)
    }

    /// Get the direct delegated-database dependencies of a database.
    pub(super) async fn get_dependencies(&self, parent: &ID) -> Result<Vec<ID>> {
        let dependencies = self.txn.get_store::<DocStore>(DEPENDENCIES_SUBTREE).await?;
        dependency_keys(
            dependencies
                .get_all()
                .await?
                .get_literal(parent.to_string()),
        )?
        .iter()
        .map(|id| dependency_id(id))
        .collect()
    }

    pub(super) async fn dependency_parents(&self) -> Result<DependencyParents> {
        let dependencies = self.txn.get_store::<DocStore>(DEPENDENCIES_SUBTREE).await?;
        let all = dependencies.get_all().await?;
        let mut graph = DependencyParents::default();
        for (key, row) in all.iter() {
            let ids = match registration_keys::<serde_json::Value>(Some(row), "database_ids") {
                Ok(ids) => ids,
                Err(error) => {
                    warn!(parent = %key, %error, "Ignoring unreadable dependency registration");
                    continue;
                }
            };
            let parent = dependency_id(key);
            let mut children = Vec::new();
            let mut malformed_child = false;
            for id in ids {
                match id.as_str().and_then(|key| dependency_id(key).ok()) {
                    Some(id) => children.push(id),
                    None => malformed_child = true,
                }
            }
            if let Ok(parent) = parent
                && !malformed_child
            {
                for child in children {
                    graph.parents.entry(child).or_default().push(parent.clone());
                }
            } else {
                // Quarantine identifiable children of the malformed row rather
                // than inheriting from an incomplete set of parents. Direct
                // policies don't consult this graph.
                warn!(parent = %key, "Ignoring malformed dependency IDs");
                graph.malformed.extend(children);
            }
        }
        Ok(graph)
    }

    /// Resolve the effective sync settings for a database, inheriting from all
    /// tracked parent dependency edges when the database has no direct setting.
    pub(super) async fn inherited_settings(
        &self,
        database_id: &ID,
        user_mgr: &super::account_sync_manager::AccountSyncManager<'_>,
    ) -> Result<Option<SyncSettings>> {
        if let Some(settings) = user_mgr.get_combined_settings(database_id).await? {
            return Ok(Some(settings));
        }
        self.dependency_parents()
            .await?
            .inherited_settings(database_id, |id| async move {
                user_mgr.get_combined_settings(&id).await
            })
            .await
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
        Ok(self
            .tree_registrations()
            .await?
            .into_iter()
            .filter_map(|(tree, keys)| keys.contains(&pk_str).then_some(tree))
            .collect())
    }

    /// Decode the tree-to-peer registration matrix from one Store read.
    pub(super) async fn tree_registrations(&self) -> Result<Vec<(ID, Vec<String>)>> {
        let trees = self.txn.get_store::<DocStore>(TREES_SUBTREE).await?;
        let all = trees.get_all().await?;
        all.iter()
            .filter_map(|(key, row)| ID::parse(key).ok().map(|id| (id, row)))
            .map(|(id, row)| Ok((id, tree_peer_keys(Some(row))?)))
            .collect()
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
        let string_vec = tree_peer_keys(trees.get_all().await?.get_literal(tree_root_str))?;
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
        self.outbound_addresses_for(peer_pubkey, false)
            .await?
            .ok_or_else(|| SyncError::PeerNotFound(peer_pubkey.to_string()).into())
    }

    pub(super) async fn active_outbound_addresses(
        &self,
        peer_pubkey: &PublicKey,
    ) -> Result<Option<Vec<Address>>> {
        self.outbound_addresses_for(peer_pubkey, true).await
    }

    async fn outbound_addresses_for(
        &self,
        peer_pubkey: &PublicKey,
        active_only: bool,
    ) -> Result<Option<Vec<Address>>> {
        let peers = self.txn.get_store::<DocStore>(PEERS_SUBTREE).await?;
        let all = peers.get_all().await?;
        let Some(row) = registration_row(all.get_literal(peer_pubkey.to_string()))? else {
            return Ok(None);
        };
        let Some(mut info) = Self::decode_peer_info(row)? else {
            return Ok(None);
        };
        if active_only && info.status != PeerStatus::Active {
            return Ok(None);
        }
        if info.addresses.iter().any(is_http) {
            let configured: Vec<String> = json_field(row, CONFIGURED_HTTP)?.unwrap_or_default();
            info.addresses
                .retain(|address| !is_http(address) || configured.contains(&address.address));
        }
        Ok(Some(info.addresses))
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

fn registration_row(value: Option<&Value>) -> Result<Option<&Doc>> {
    value
        .map(|value| {
            value.as_doc().ok_or_else(|| {
                SyncError::SerializationError("Expected a registration record".into()).into()
            })
        })
        .transpose()
}

fn text_field<'a>(row: &'a Doc, field: &str) -> Result<Option<&'a str>> {
    match row.get_literal(field) {
        Some(Value::Text(text)) => Ok(Some(text.as_str())),
        None => Ok(None),
        Some(_) => Err(SyncError::SerializationError(format!("Expected text for {field}")).into()),
    }
}

fn json_field<T: DeserializeOwned>(row: &Doc, field: &str) -> Result<Option<T>> {
    text_field(row, field)?
        .map(|json| {
            serde_json::from_str(json).map_err(|error| {
                SyncError::SerializationError(format!("Invalid {field}: {error}")).into()
            })
        })
        .transpose()
}

fn registration_keys<T: DeserializeOwned>(row: Option<&Value>, field: &str) -> Result<Vec<T>> {
    let Some(row) = registration_row(row)? else {
        return Ok(Vec::new());
    };
    Ok(json_field(row, field)?.unwrap_or_default())
}

fn tree_peer_keys(row: Option<&Value>) -> Result<Vec<String>> {
    registration_keys(row, "peer_pubkeys")
}

fn dependency_keys(row: Option<&Value>) -> Result<Vec<String>> {
    registration_keys(row, "database_ids")
}

fn dependency_id(key: &str) -> Result<ID> {
    let id = ID::parse(key)?;
    if id.is_empty() {
        return Err(SyncError::SerializationError("Empty dependency ID".into()).into());
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Database, Instance, NewAccount, auth::crypto::PrivateKey, backend::database::InMemory,
        crdt::Doc,
    };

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
