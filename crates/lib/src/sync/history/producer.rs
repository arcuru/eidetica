//! Parent-first current main history. The backend indexes tips, not forward
//! edges: after the root we trade a second bounded read for keeping only IDs
//! and heights, never a queue of payloads. No detached producer or prefetch.

use std::collections::HashMap;

use crate::{
    Entry, ID, Result, Snapshot,
    auth::{Permission, crypto::PublicKey},
    backend::{BackendImpl, VerificationStatus, database::sorting::sort_ids_by_height},
    constants::SETTINGS,
    database::fold_settings_entries,
    sync::error::SyncError,
};

/// Trusted caller's work allowance, not peer input. Charge the proof and both
/// traversal and output reads. One decoded block plus its encoding can be live;
/// `index_ids` caps logical ID slots across the height map and pending stack
/// (apart from the backend's width-limited frontier and current block).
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

/// Bound the separate local policy input *before* opening its ordinary typed
/// transaction. The policy database isn't the peer's archive, but its history
/// and dependency records aren't free. Refuse larger or pending policy cuts.
pub(in crate::sync) async fn policy_cut(
    backend: &dyn BackendImpl,
    sync_tree: &ID,
) -> Result<Snapshot> {
    let (cut, _) = backend
        .try_verified_store_boundary_bounded(
            sync_tree,
            crate::sync::account_sync_manager::DATABASE_USERS_SUBTREE,
        )
        .await?
        .ok_or_else(unavailable)?;
    let mut policy = WalkLimits {
        reads: 256,
        edges: 1024,
        index_ids: 1024,
        bytes: 4 * 1024 * 1024,
        block_bytes: 1024 * 1024,
    };
    let root = policy.read(backend, sync_tree, sync_tree).await?;
    if !root.is_root() || cut.is_empty() {
        return Err(unavailable().into());
    }
    let height = root.height();
    drop(root);
    discover(backend, sync_tree, &cut, height, &mut policy).await?;
    Ok(cut)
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
            limits.edges = limits
                .edges
                .checked_sub(parents.len())
                .ok_or_else(exhausted)?;
            if heights.len() + pending.len() + 1 + parents.len() > limits.index_ids {
                return Err(exhausted().into());
            }
            let height = entry.height();
            pending.extend(parents.into_iter().map(|parent| (parent, Some(height))));
            heights.insert(id, height);
            height
        };
        if child_height.is_some_and(|child| height >= child) {
            return Err(unavailable().into());
        }
    }
    Ok(heights)
}
