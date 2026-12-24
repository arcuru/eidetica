//! Sync-specific utility functions.
//!
//! This module contains DAG traversal algorithms and other utilities
//! specific to the synchronization protocol.

use std::collections::{HashMap, HashSet, VecDeque};

use crate::{
    Instance, Result,
    backend::{BackendError, BackendImpl, VerificationStatus},
    entry::{Entry, ID},
    sync::{error::SyncError, protocol::SyncRequest},
};

/// Only genesis determines locality. Never decode the marker: unknown or
/// malformed state must stay local too, even before a login points at it.
pub(crate) fn require_network_genesis(entry: &Entry) -> Result<()> {
    if entry.in_subtree(crate::constants::LOCAL_ACCOUNT_STATE) && entry.root().is_none() {
        return Err(SyncError::PermissionDenied("Instance-local database".into()).into());
    }
    Ok(())
}

/// Cold pulls and imports may lack genesis. Other read failures are not absence.
pub(crate) async fn require_network_root(instance: &Instance, root: &ID) -> Result<()> {
    match instance.get(root).await {
        Ok(entry) => require_network_genesis(&entry),
        Err(crate::Error::Backend(error)) if matches!(&*error, BackendError::EntryNotFound { id } if id == root) => {
            Ok(())
        }
        Err(error) => Err(error),
    }
}

/// A signed claim can name intermediate databases that have not themselves
/// been fetched. Check the path as well as the requested leaf.
pub(super) async fn require_network_path(
    instance: &Instance,
    tree: &ID,
    path: &[ID],
) -> Result<()> {
    for root in path.iter().chain([tree]) {
        require_network_root(instance, root).await?;
    }
    Ok(())
}

/// Recheck at dispatch, including empty-tip joins signed outside this process.
pub(super) async fn check_outgoing_request(
    instance: &Instance,
    request: &SyncRequest,
) -> Result<()> {
    match request {
        SyncRequest::SendEntries(entries) => {
            require_verified_entries(instance.require_local_engine()?.as_ref(), entries).await
        }
        SyncRequest::SyncTree(pull) => {
            require_network_path(instance, &pull.tree_id, &pull.dependency_path).await
        }
        SyncRequest::PassiveRead { tree_id, agent, .. } => {
            require_network_root(instance, tree_id).await?;
            require_network_root(instance, agent).await
        }
        SyncRequest::Handshake(_) => Ok(()),
    }
}

/// Outgoing data requires positive evidence, even if the peer already has
/// genesis. Read it at most once per tree in this batch, never across retries.
async fn check_outgoing_tree(
    backend: &dyn BackendImpl,
    checked: &mut HashSet<ID>,
    entry: &Entry,
) -> Result<()> {
    match entry.root() {
        Some(root) if checked.insert(root.clone()) => {
            require_network_genesis(&backend.get(&root).await?)
        }
        Some(_) => Ok(()),
        None => require_network_genesis(entry),
    }
}

/// Collect all missing ancestors for given entry IDs using DAG traversal.
///
/// This function performs a breadth-first traversal of the DAG to find
/// all entries that are referenced but not present locally. It's used
/// when receiving tips from a peer to determine what entries need to be fetched.
///
/// # Algorithm Complexity
/// * **Time**: O(V + E) where V is the number of visited entries and E is the number of parent relationships
/// * **Space**: O(V) for the visited set and queue storage
///
/// # Arguments
/// * `backend` - Database backend to check for entry existence
/// * `entry_ids` - Starting entry IDs to traverse from
///
/// # Returns
/// Vec of entry IDs that are missing from the local database
///
/// # Example
/// ```rust,ignore
/// use eidetica::sync::utils::collect_missing_ancestors;
/// use eidetica::backend::database::InMemory;
///
/// let backend = InMemory::new();
/// let missing_ids = vec![ID::from_bytes("tip1"), ID::from_bytes("tip2")];
/// let missing = collect_missing_ancestors(&backend, &missing_ids).await?;
/// // Returns IDs of entries that need to be fetched from peer
/// ```
pub async fn collect_missing_ancestors(
    backend: &dyn BackendImpl,
    entry_ids: &[ID],
) -> Result<Vec<ID>> {
    let mut missing = Vec::new();
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();

    // Start with the given entry IDs
    for id in entry_ids {
        queue.push_back(id.clone());
    }

    while let Some(entry_id) = queue.pop_front() {
        if visited.contains(&entry_id) {
            continue;
        }
        visited.insert(entry_id.clone());

        match backend.get(&entry_id).await {
            Ok(entry) => {
                // We have this entry, but we need to check its parents
                if let Ok(parents) = entry.parents() {
                    for parent_id in parents {
                        if !visited.contains(&parent_id) {
                            queue.push_back(parent_id);
                        }
                    }
                }
            }
            Err(e) if e.is_not_found() => {
                // We don't have this entry - mark as missing
                missing.push(entry_id);
                // Note: We can't traverse parents of missing entries
                // The peer will need to send parent info separately
            }
            Err(e) => {
                return Err(SyncError::BackendError(format!(
                    "Failed to check for entry {entry_id}: {e}"
                ))
                .into());
            }
        }
    }

    Ok(missing)
}

/// Collect ancestors that need to be sent with the given entries.
///
/// This function performs DAG traversal to find all entries that need to be
/// sent along with the given entry IDs, excluding entries that the peer
/// already has (based on their tips). The algorithm ensures that all necessary
/// parent entries are included for proper DAG reconstruction on the peer.
///
/// # Algorithm Complexity
/// * **Time**: O(V + E) where V is the number of visited entries and E is the number of parent relationships
/// * **Space**: O(V) for the visited set, queue storage, and result entries
///
/// # Arguments
/// * `backend` - Database backend to retrieve entries
/// * `entry_ids` - Starting entry IDs to collect ancestors for
/// * `their_tips` - Entry IDs that the peer already has
///
/// # Returns
/// Locally Verified entries that need to be sent (including ancestors).
/// Non-Verified seeds are excluded; a peer's tips are only traversal boundaries.
///
/// # Example
/// ```rust,ignore
/// use eidetica::sync::utils::collect_ancestors_to_send;
/// use eidetica::backend::database::InMemory;
///
/// let backend = InMemory::new();
/// let our_tips = vec![ID::from_bytes("tip1"), ID::from_bytes("tip2")];
/// let their_tips = vec![ID::from_bytes("common_ancestor")];
/// let to_send = collect_ancestors_to_send(&backend, &our_tips, &their_tips).await?;
/// // Returns entries that peer needs, excluding what they already have
/// ```
pub async fn collect_ancestors_to_send(
    backend: &dyn BackendImpl,
    entry_ids: &[ID],
    their_tips: &[ID],
) -> Result<Vec<Entry>> {
    let mut entries_to_send = HashMap::new();
    let mut checked = HashSet::new();
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    let their_tips_set: HashSet<&ID> = their_tips.iter().collect();

    // Start with the given entry IDs
    for id in entry_ids {
        queue.push_back(id.clone());
    }

    while let Some(entry_id) = queue.pop_front() {
        if visited.contains(&entry_id) || their_tips_set.contains(&entry_id) {
            continue; // Skip already visited or entries peer already has
        }
        visited.insert(entry_id.clone());

        // Selection is local trust, never the application's opt-in view. A
        // non-Verified seed must not smuggle itself or its branch onto the wire.
        if backend.get_verification_status(&entry_id).await? != VerificationStatus::Verified {
            continue;
        }

        match backend.get(&entry_id).await {
            Ok(entry) => {
                check_outgoing_tree(backend, &mut checked, &entry).await?;
                entries_to_send.insert(entry_id.clone(), entry.clone());

                // Add parents to queue if peer might not have them
                if let Ok(parents) = entry.parents() {
                    for parent_id in parents {
                        if !their_tips_set.contains(&parent_id) && !visited.contains(&parent_id) {
                            queue.push_back(parent_id);
                        }
                    }
                }
            }
            Err(e) => {
                return Err(SyncError::BackendError(format!(
                    "Failed to get entry {entry_id} to send: {e}"
                ))
                .into());
            }
        }
    }

    // Return entries without height sorting for now
    // Height-based ordering should be done by the sync_tree_with_peer method
    // when it has the tree context needed for height calculation
    let entries: Vec<Entry> = entries_to_send.into_values().collect();

    Ok(entries)
}

/// Recheck queued/retried payloads at the send boundary. A status may have
/// changed since enumeration, and callers can supply explicit entry bodies.
/// Refuse the whole batch rather than claiming a partial transfer succeeded.
pub(super) async fn require_verified_entries(
    backend: &dyn BackendImpl,
    entries: &[Entry],
) -> Result<()> {
    let mut checked = HashSet::new();
    for entry in entries {
        let status = backend.get_verification_status(&entry.id()).await?;
        if status != VerificationStatus::Verified {
            return Err(SyncError::InvalidEntry(format!(
                "outgoing entry {} is {status:?}, not Verified",
                entry.id()
            ))
            .into());
        }
        check_outgoing_tree(backend, &mut checked, entry).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::{Entry, backend::database::InMemory};

    fn create_test_backend() -> Arc<InMemory> {
        Arc::new(InMemory::new())
    }

    #[tokio::test]
    async fn test_collect_missing_ancestors_empty() {
        let backend = create_test_backend();
        let result = collect_missing_ancestors(backend.as_ref(), &[])
            .await
            .unwrap();
        assert!(result.is_empty());
    }

    #[tokio::test]
    async fn test_collect_missing_ancestors_not_found() {
        let backend = create_test_backend();
        let missing_id = ID::from_bytes("missing123");

        let result = collect_missing_ancestors(backend.as_ref(), std::slice::from_ref(&missing_id))
            .await
            .unwrap();
        assert_eq!(result, vec![missing_id]);
    }

    #[tokio::test]
    async fn test_collect_missing_ancestors_present() {
        let backend = create_test_backend();
        let entry = Entry::root_builder()
            .build()
            .expect("Root entry should build successfully");
        let entry_id = entry.id();

        // Store the entry
        backend.put(entry).await.unwrap();

        let result = collect_missing_ancestors(backend.as_ref(), &[entry_id])
            .await
            .unwrap();
        assert!(result.is_empty()); // Entry exists, so nothing missing
    }

    #[tokio::test]
    async fn test_collect_ancestors_to_send_empty() {
        let backend = create_test_backend();
        let result = collect_ancestors_to_send(backend.as_ref(), &[], &[])
            .await
            .unwrap();
        assert!(result.is_empty());
    }

    #[tokio::test]
    async fn test_collect_ancestors_to_send_single_entry() {
        let backend = create_test_backend();
        let entry = Entry::root_builder()
            .build()
            .expect("Root entry should build successfully");
        let entry_id = entry.id();

        // Store the entry
        backend.put(entry.clone()).await.unwrap();
        backend
            .update_verification_status(&entry_id, VerificationStatus::Verified)
            .await
            .unwrap();

        let result = collect_ancestors_to_send(backend.as_ref(), &[entry_id], &[])
            .await
            .unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].id(), entry.id());
    }

    #[tokio::test]
    async fn test_collect_ancestors_to_send_peer_already_has() {
        let backend = create_test_backend();
        let entry = Entry::root_builder()
            .build()
            .expect("Root entry should build successfully");
        let entry_id = entry.id();

        // Store the entry
        backend.put(entry).await.unwrap();

        // Peer already has this entry
        let result = collect_ancestors_to_send(
            backend.as_ref(),
            std::slice::from_ref(&entry_id),
            std::slice::from_ref(&entry_id),
        )
        .await
        .unwrap();
        assert!(result.is_empty());
    }
}
