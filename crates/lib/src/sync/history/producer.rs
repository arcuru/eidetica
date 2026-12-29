//! Parent-first current main history. The backend indexes tips, not forward
//! edges: after the root we trade a second bounded read for keeping only IDs
//! and heights, never a queue of payloads. No detached producer or prefetch.

use std::collections::HashMap;

use crate::{
    Entry, ID, Registered, Result, Snapshot,
    account::SyncSettings,
    auth::{Permission, crypto::PublicKey},
    backend::{
        BackendImpl, VerificationStatus,
        database::sorting::{sort_entries_by_store_height, sort_ids_by_height},
    },
    constants::{INDEX, SETTINGS},
    crdt::{Codec, Doc},
    database::fold_settings_entries,
    store::{DocStore, Registry},
    sync::{
        account_sync_manager::{
            DATABASE_USERS_SUBTREE, combined_settings_path, decode_combined_settings,
        },
        error::SyncError,
    },
    transaction::merge_store_entry,
};

/// Work allowance, not peer input. The caller sets the target allowance;
/// the two local policy Stores share a separate fixed allowance.
/// The main walk holds one decoded block plus its encoding; the policy fold
/// retains decoded blocks and merged state bounded by the aggregate encoded
/// bytes. `index_ids` caps logical ID slots across the visited map and pending
/// stack (apart from the backend's width-limited frontiers and current block).
#[derive(Clone, Copy)]
pub(in crate::sync) struct WalkLimits {
    pub reads: usize,
    pub bytes: usize,
    pub block_bytes: usize,
    pub edges: usize,
    pub index_ids: usize,
}

fn exhausted() -> SyncError {
    SyncError::SyncProtocolError("history work limit exceeded".into())
}

fn unavailable() -> SyncError {
    SyncError::PermissionDenied("history unavailable".into())
}

impl WalkLimits {
    async fn read(&mut self, backend: &dyn BackendImpl, tree: &ID, id: &ID) -> Result<Entry> {
        self.reads = self.reads.checked_sub(1).ok_or_else(exhausted)?;
        let (entry, size) = backend
            .get_bounded(id, self.block_bytes.min(self.bytes))
            .await?;
        self.bytes = self.bytes.checked_sub(size).ok_or_else(exhausted)?;
        if entry.id_ref() != id
            || !entry.in_tree(tree)
            || backend.get_verification_status(id).await? != VerificationStatus::Verified
        {
            return Err(unavailable().into());
        }
        Ok(entry)
    }

    fn queue_parents(
        &mut self,
        pending: &mut Vec<(ID, Option<u64>)>,
        visited: usize,
        parents: Vec<ID>,
        height: u64,
    ) -> Result<()> {
        self.edges = self
            .edges
            .checked_sub(parents.len())
            .ok_or_else(exhausted)?;
        if visited + pending.len() + 1 + parents.len() > self.index_ids {
            return Err(exhausted().into());
        }
        pending.extend(parents.into_iter().map(|parent| (parent, Some(height))));
        Ok(())
    }
}

pub(in crate::sync) async fn serve_main(
    backend: &dyn BackendImpl,
    tree: &ID,
    key: &PublicKey,
    mut limits: WalkLimits,
    mut sink: impl AsyncFnMut(&Snapshot, &ID, Vec<u8>) -> Result<()>,
) -> Result<Snapshot> {
    // One coherent, width-limited proof of the ancestor-closed Verified cut
    // and its Settings frontier. Verified Settings consume precisely their
    // causal predecessors. Only support unchanged genesis Settings here:
    // no full ancestry fallback, delegated floor walk or child acquisition.
    let (cut, settings) = backend
        .try_verified_store_boundary_bounded(tree, SETTINGS)
        .await?
        .ok_or_else(unavailable)?;
    if cut.is_empty() || settings.tips() != std::slice::from_ref(tree) {
        return Err(unavailable().into());
    }
    let root_height = {
        let root = limits.read(backend, tree, tree).await?;
        if !root.is_root() || !root.in_subtree(SETTINGS) {
            return Err(unavailable().into());
        }
        let auth = fold_settings_entries(std::slice::from_ref(&root))?;
        if !super::public_read(&auth)
            && !auth
                .find_all_sigkeys_for_pubkey(key)
                .iter()
                .any(|(_, p)| *p >= Permission::Read)
        {
            return Err(unavailable().into());
        }
        let height = root.height();
        let bytes = root.canonical_bytes()?;
        drop(root);
        sink(&cut, tree, bytes).await?;
        height
    };

    let mut heights = discover(backend, tree, &cut, root_height, &mut limits).await?;
    heights.remove(tree);
    let mut order: Vec<_> = heights.into_iter().collect();
    sort_ids_by_height(&mut order);
    for (id, _) in order {
        tokio::task::consume_budget().await;
        let bytes = limits.read(backend, tree, &id).await?.canonical_bytes()?;
        sink(&cut, &id, bytes).await?;
    }
    Ok(cut)
}

/// Open only the direct policy Store and its type declaration at one complete
/// Verified main cut. Never reopen a transaction or walk _sync main ancestry.
pub(in crate::sync) async fn direct_policy_settings(
    backend: &dyn BackendImpl,
    sync_tree: &ID,
    tree: &ID,
) -> Result<Option<SyncSettings>> {
    let (cut, policy_tips) = backend
        .try_verified_store_boundary_bounded(sync_tree, DATABASE_USERS_SUBTREE)
        .await?
        .ok_or_else(unavailable)?;
    let (index_cut, index_tips) = backend
        .try_verified_store_boundary_bounded(sync_tree, INDEX)
        .await?
        .ok_or_else(unavailable)?;
    if cut.is_empty() || cut != index_cut || policy_tips.is_empty() || index_tips.is_empty() {
        return Err(unavailable().into());
    }

    let mut limits = WalkLimits {
        reads: 256,
        edges: 1024,
        index_ids: 1024,
        bytes: 4 * 1024 * 1024,
        block_bytes: 1024 * 1024,
    };
    // A Doc payload is not sufficient: the native typed read rejects a
    // malformed or incompatible registration, even with readable old data.
    {
        let index = fold_store(backend, sync_tree, INDEX, index_tips, &mut limits).await?;
        let declaration = index.get(DATABASE_USERS_SUBTREE).ok_or_else(unavailable)?;
        let registration = Registry::decode_entry(INDEX, DATABASE_USERS_SUBTREE, declaration)?;
        if !DocStore::supports_type_id(&registration.type_id) {
            return Err(unavailable().into());
        }
    }

    let policy = fold_store(
        backend,
        sync_tree,
        DATABASE_USERS_SUBTREE,
        policy_tips,
        &mut limits,
    )
    .await?;
    policy
        .get(combined_settings_path(tree))
        .map(decode_combined_settings)
        .transpose()
}

async fn fold_store(
    backend: &dyn BackendImpl,
    tree: &ID,
    store: &str,
    tips: Snapshot,
    limits: &mut WalkLimits,
) -> Result<Doc> {
    if tips.len() > limits.index_ids {
        return Err(exhausted().into());
    }
    let mut pending: Vec<_> = tips.into_tips().into_iter().map(|id| (id, None)).collect();
    let mut visited: HashMap<ID, Entry> = HashMap::new();
    while let Some((id, child_height)) = pending.pop() {
        tokio::task::consume_budget().await;
        let height = if let Some(entry) = visited.get(&id) {
            entry.subtree_height(store)?
        } else {
            let entry = limits.read(backend, tree, &id).await?;
            // Both accessors require membership in the named Store.
            let height = entry.subtree_height(store)?;
            limits.queue_parents(
                &mut pending,
                visited.len(),
                entry.subtree_parents(store)?,
                height,
            )?;
            visited.insert(id, entry);
            height
        };
        if child_height.is_some_and(|child| height >= child) {
            return Err(unavailable().into());
        }
    }

    // Native Store folds are ordered by (Store height, CID). If native
    // multi-tip replay splits at a common dominator, strict Store heights
    // put its entire closure before the remaining entries in this order.
    let mut entries: Vec<_> = visited.into_values().collect();
    sort_entries_by_store_height(store, &mut entries);
    let mut state = Doc::default();
    for entry in entries {
        tokio::task::consume_budget().await;
        state = merge_store_entry(&state, &entry, store, Doc::decode)?;
    }
    Ok(state)
}

async fn discover(
    backend: &dyn BackendImpl,
    tree: &ID,
    cut: &Snapshot,
    root_height: u64,
    limits: &mut WalkLimits,
) -> Result<HashMap<ID, u64>> {
    // Check every edge, including repeated visits through a merge. Strictly
    // decreasing heights and no other leaves force every path to this root.
    if cut.len() >= limits.index_ids {
        return Err(exhausted().into());
    }
    let mut heights = HashMap::from([(tree.clone(), root_height)]);
    let mut pending: Vec<_> = cut.iter().cloned().map(|id| (id, None)).collect();
    while let Some((id, child_height)) = pending.pop() {
        // In-memory reads may all complete in one poll. Let cancellation and
        // other requests make progress even during a long reverse walk.
        tokio::task::consume_budget().await;
        let height = if let Some(height) = heights.get(&id) {
            *height
        } else {
            let entry = limits.read(backend, tree, &id).await?;
            let parents = entry.parents()?;
            if parents.is_empty() || entry.in_subtree(SETTINGS) {
                return Err(unavailable().into());
            }
            let height = entry.height();
            limits.queue_parents(&mut pending, heights.len(), parents, height)?;
            heights.insert(id, height);
            height
        };
        if child_height.is_some_and(|child| height >= child) {
            return Err(unavailable().into());
        }
    }
    Ok(heights)
}
