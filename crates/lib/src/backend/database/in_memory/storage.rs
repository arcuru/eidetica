//! Core storage operations for InMemory database

use std::collections::{BTreeSet, HashMap, HashSet, hash_map::Entry as MapEntry};

use super::{InMemoryInner, NonFailedState, VerifiedState};
use crate::{
    Result,
    backend::{VerificationStatus, errors::BackendError},
    constants::INDEX,
    entry::{Entry, ID},
    snapshot::Snapshot,
};

use crate::backend::database::sorting;

/// Retrieves an entry by ID from the internal `HashMap`.
/// Used internally by traversal functions.
pub(crate) fn get(inner: &InMemoryInner, id: &ID) -> Result<Entry> {
    inner
        .entries
        .get(id)
        .cloned()
        .ok_or_else(|| BackendError::EntryNotFound { id: id.clone() }.into())
}

/// Stores an entry in the database with the specified verification status.
///
/// IMPORTANT: `entry.validate()` must be called by the caller before this function.
/// Validation is separated to allow failing before acquiring the write lock.
///
/// # Storage Operations
/// 1. Stores the entry in the entries HashMap
/// 2. Records the verification status
/// 3. Updates tip tracking for efficient DAG traversal
///
/// # Tip Tracking
/// The function maintains tips (leaf nodes) for both the main tree and subtrees.
/// This is complicated by entries potentially arriving out of order during sync:
/// - A child entry might arrive before its parent
/// - The tip tracking is recalculated from scratch to handle this correctly
///
/// A *new* entry is stored as [`VerificationStatus::Unverified`]; the storage
/// path never accepts a caller-chosen status. Promotion to `Verified` is done
/// separately by the local validation pass via `update_verification_status`.
/// An entry already held is left untouched (content and status): a re-`put`
/// never demotes a prior local promotion.
///
/// # Arguments
/// * `inner` - Mutable reference to the core data
/// * `entry` - The entry to store (must already be validated)
///
/// # Returns
/// * `Ok(())` on successful storage
pub(crate) fn put(inner: &mut InMemoryInner, entry: Entry) -> Result<()> {
    let entry_id = entry.id();

    // Content-addressed and immutable: if we already hold this entry, a
    // re-`put` is a no-op. We do NOT reset `verification_status` —
    // re-receiving an entry on overlapping/bootstrap sync must not demote a
    // prior local `Verified` promotion. Status is owned by the local
    // validation pass. Tips already account for this entry, so skipping the
    // recalculation below is correct (mirrors the SQL backend).
    if inner.entries.contains_key(&entry_id) {
        return Ok(());
    }

    // For root entries, root() returns None, so tree_id is the entry's own ID.
    // For non-root entries, tree_id is the root entry's ID.
    let tree_id = entry.root().unwrap_or_else(|| entry_id.clone());

    // SPECIAL CASE: For root entries (entry.root() is None), we also need to update
    // tips for the tree whose ID is the entry's ID itself, since the root entry
    // becomes the root of a new tree.
    let additional_tree_id = if entry.is_root() {
        Some(entry_id.clone())
    } else {
        None
    };

    let parents = entry.parents()?;

    // New entry: store it Unverified. (An already-held entry returned early
    // above; its status is never touched by a re-`put`.)
    inner.entries.insert(entry_id.clone(), entry.clone());
    inner
        .verification_status
        .insert(entry_id.clone(), VerificationStatus::Unverified);

    let selected = inner.non_failed.entry(tree_id.clone()).or_default();
    for parent in parents {
        *selected.children.entry(parent.clone()).or_default() += 1;
        selected.frontier.remove(&parent);
    }
    if !selected.children.contains_key(&entry_id) {
        selected.frontier.insert(entry_id.clone());
    }

    // Tip tracking uses full recalculation to handle out-of-order entry arrival during sync.
    // This ensures correctness when entries arrive in any order, which is common during
    // sync operations between peers.

    // Update tips for the entry's declared tree (split borrows: &entries + &mut tips)
    update_tips_for_tree(&inner.entries, &mut inner.tips, &tree_id);

    // SPECIAL CASE: For root entries, also update tips for the tree named after the entry ID
    if let Some(ref additional_tree) = additional_tree_id {
        update_tips_for_tree(&inner.entries, &mut inner.tips, additional_tree);
    }

    // Update subtree tips - recalculate from scratch to handle out-of-order arrival
    // This mirrors the tree-level tip recalculation above
    let cache = inner.tips.entry(tree_id.clone()).or_default();
    for subtree_name in entry.subtrees() {
        // Recalculate tips for this store from scratch
        let subtree_tips = cache.subtree_tips.entry(subtree_name.clone()).or_default();
        subtree_tips.clear();

        // Get all entries in this store (split borrow: &entries while &mut tips held via cache)
        let store_entries: Vec<&Entry> = inner
            .entries
            .values()
            .filter(|e| e.in_tree(&tree_id) && e.subtrees().contains(&subtree_name))
            .collect();

        // An entry is a store tip if no other entry in the store has it as a store parent
        for store_entry in &store_entries {
            let store_entry_id = store_entry.id();
            let mut is_tip = true;

            for other_entry in &store_entries {
                if let Ok(parents) = other_entry.subtree_parents(&subtree_name)
                    && parents.contains(&store_entry_id)
                {
                    is_tip = false;
                    break;
                }
            }

            if is_tip {
                subtree_tips.insert(store_entry_id);
            }
        }
    }

    Ok(())
}

pub(super) fn verified_entry_in_tree<'a>(
    inner: &'a InMemoryInner,
    tree: &ID,
    id: &ID,
) -> Option<&'a Entry> {
    if inner.verification_status.get(id) != Some(&VerificationStatus::Verified) {
        return None;
    }
    // Entry::in_tree also accepts a non-root entry's own ID.
    inner
        .entries
        .get(id)
        .filter(|entry| entry.root().as_ref().unwrap_or(id) == tree)
}

fn nearest_index_parents(
    inner: &InMemoryInner,
    index: &HashMap<ID, Vec<ID>>,
    tree: &ID,
    parents: &[ID],
) -> Option<Vec<ID>> {
    let mut nearest = BTreeSet::new();
    for parent in parents {
        let entry = verified_entry_in_tree(inner, tree, parent)?;
        // Even an INDEX-writing parent must have complete verified ancestry.
        let inherited = index.get(parent)?;
        if entry.data(INDEX).is_ok() {
            nearest.insert(parent.clone());
        } else {
            nearest.extend(inherited.iter().cloned());
        }
    }
    Some(nearest.into_iter().collect())
}

/// Reconstruct parent-first from stored edges, not claimed heights or tips.
/// A gap (including an unverified root, missing/foreign parent, or cycle)
/// leaves its dependent region without an index entry.
pub(super) fn rebuild_index_parents<'a>(
    inner: &InMemoryInner,
    ids: impl IntoIterator<Item = &'a ID>,
) -> HashMap<ID, Vec<ID>> {
    let mut children: HashMap<ID, Vec<&ID>> = HashMap::new();
    let mut pending = HashMap::new();
    let mut ready = Vec::new();
    for id in ids {
        if inner.verification_status.get(id) != Some(&VerificationStatus::Verified) {
            continue;
        }
        let Some(entry) = inner.entries.get(id) else {
            continue;
        };
        if entry.id() != *id || entry.validate().is_err() {
            continue;
        }
        let Ok(parents) = entry.parents() else {
            continue;
        };
        if entry.is_root() {
            ready.push(id);
        } else {
            pending.insert(id, parents.len());
            for parent in parents {
                children.entry(parent).or_default().push(id);
            }
        }
    }

    let mut index = HashMap::new();
    while let Some(id) = ready.pop() {
        let entry = &inner.entries[id];
        let tree = entry.root().unwrap_or_else(|| id.clone());
        let Ok(parents) = entry.parents() else {
            continue;
        };
        let Some(nearest) = nearest_index_parents(inner, &index, &tree, &parents) else {
            continue;
        };
        index.insert(id.clone(), nearest);
        if let Some(kids) = children.remove(id) {
            for kid in kids {
                let remaining = pending.get_mut(&kid).expect("child has pending parents");
                *remaining -= 1;
                if *remaining == 0 {
                    ready.push(kid);
                }
            }
        }
    }
    index
}

/// Status, frontier and INDEX ancestry publication share the caller's write lock.
pub(crate) fn update_verification_status(
    inner: &mut InMemoryInner,
    id: &ID,
    status: VerificationStatus,
) -> Result<()> {
    let entry = inner
        .entries
        .get(id)
        .ok_or_else(|| BackendError::EntryNotFound { id: id.clone() })?;
    let tree = entry.root().unwrap_or_else(|| id.clone());
    let current = inner
        .verification_status
        .get(id)
        .copied()
        .unwrap_or(VerificationStatus::Unverified);
    if current == status {
        return Ok(());
    }
    if current == VerificationStatus::Failed {
        return Err(BackendError::EntryValidationFailed {
            entry_id: id.clone(),
            reason: "Failed verification is terminal; use an offline trust reset".into(),
        }
        .into());
    }
    let parents = entry.parents()?;
    if status == VerificationStatus::Verified {
        entry.validate()?;
        let Some(nearest) =
            nearest_index_parents(inner, &inner.verified_index_parents, &tree, &parents)
        else {
            return Err(BackendError::EntryValidationFailed {
                entry_id: id.clone(),
                reason: "parents must be Verified in the same tree with complete INDEX ancestry"
                    .into(),
            }
            .into());
        };
        // Collect every edge before publishing any part of the promotion.
        let stores = entry
            .subtrees()
            .into_iter()
            .map(|store| {
                let parents = entry.subtree_parents(&store)?;
                Ok((store, parents))
            })
            .collect::<Result<Vec<_>>>()?;
        let genesis = entry.is_root();
        inner.verified_index_parents.insert(id.clone(), nearest);
        inner.verification_status.insert(id.clone(), status);
        let state = inner
            .verified
            .entry(tree.clone())
            .or_insert_with(|| VerifiedState {
                store_state: genesis.then(Default::default),
                ..VerifiedState::default()
            });
        if let Some(frontiers) = &mut state.store_state {
            for (store, consumed) in stores {
                let tips = frontiers.entry(store).or_default();
                for parent in consumed {
                    tips.remove(&parent);
                }
                tips.insert(id.clone());
            }
        }
        for parent in &parents {
            state.frontier.remove(parent);
        }
        state.frontier.insert(id.clone());
    } else if current == VerificationStatus::Verified {
        // Build the entire repair plan before modifying the live maps, so a
        // structural error cannot publish a partial demotion.
        let mut entries = tree_entries(inner, &tree);
        for (entry, held_status) in &mut entries {
            if entry.id() == *id {
                *held_status = status;
            }
        }
        let plan = super::super::verification::repair_plan(&tree, &entries)?;
        inner.verification_status.insert(id.clone(), status);
        apply_repair(inner, &tree, &entries, plan);
    } else {
        inner.verification_status.insert(id.clone(), status);
    }
    if status == VerificationStatus::Failed {
        let selected = inner.non_failed.entry(tree.clone()).or_default();
        selected.frontier.remove(id);
        for parent in parents {
            // Each non-Failed child contributes exactly once, including when
            // its parent has not arrived yet. Failure removes only that edge.
            let count = selected
                .children
                .get_mut(&parent)
                .expect("held non-Failed child");
            *count -= 1;
            if *count == 0 {
                selected.children.remove(&parent);
                if inner
                    .entries
                    .get(&parent)
                    .is_some_and(|entry| entry.root().unwrap_or_else(|| parent.clone()) == tree)
                    && inner.verification_status.get(&parent) != Some(&VerificationStatus::Failed)
                {
                    selected.frontier.insert(parent);
                }
            }
        }
    }
    Ok(())
}

/// Boundary-only reconstruction for migration, offline reset and explicit repair.
/// Normal put/failure maintenance touches only the entry and its direct parents.
fn non_failed_state(entries: &[(Entry, VerificationStatus)]) -> Result<NonFailedState> {
    let mut state = NonFailedState::default();
    for (entry, status) in entries {
        if *status != VerificationStatus::Failed {
            state.frontier.insert(entry.id());
            for parent in entry.parents()? {
                *state.children.entry(parent).or_default() += 1;
            }
        }
    }
    state.frontier.retain(|id| !state.children.contains_key(id));
    Ok(state)
}

pub(crate) fn rebuild_all_non_failed(
    inner: &InMemoryInner,
    reset: bool,
) -> Result<HashMap<ID, NonFailedState>> {
    let mut trees: HashMap<ID, Vec<(Entry, VerificationStatus)>> = HashMap::new();
    for entry in inner.entries.values() {
        let status = if reset {
            VerificationStatus::Unverified
        } else {
            inner
                .verification_status
                .get(&entry.id())
                .copied()
                .unwrap_or(VerificationStatus::Unverified)
        };
        trees
            .entry(entry.root().unwrap_or_else(|| entry.id()))
            .or_default()
            .push((entry.clone(), status));
    }
    trees
        .into_iter()
        .map(|(tree, entries)| Ok((tree, non_failed_state(&entries)?)))
        .collect()
}

fn tree_entries(inner: &InMemoryInner, tree: &ID) -> Vec<(Entry, VerificationStatus)> {
    inner
        .entries
        .values()
        // `in_tree` also accepts an Entry's own ID, including non-roots.
        // Maintenance must select only the canonical storage namespace.
        .filter(|entry| entry.root().unwrap_or_else(|| entry.id()) == *tree)
        .map(|entry| {
            (
                entry.clone(),
                inner
                    .verification_status
                    .get(&entry.id())
                    .copied()
                    .unwrap_or(VerificationStatus::Unverified),
            )
        })
        .collect()
}

fn apply_repair(
    inner: &mut InMemoryInner,
    tree: &ID,
    entries: &[(Entry, VerificationStatus)],
    plan: super::super::verification::RepairPlan,
) -> crate::backend::VerificationRepair {
    for id in &plan.demoted {
        inner
            .verification_status
            .insert(id.clone(), VerificationStatus::Unverified);
    }
    let ids: Vec<_> = entries.iter().map(|(entry, _)| entry.id()).collect();
    for id in &ids {
        inner.verified_index_parents.remove(id);
    }
    let rebuilt = rebuild_index_parents(inner, &ids);
    inner.verified_index_parents.extend(rebuilt);
    inner.verified.insert(
        tree.clone(),
        VerifiedState {
            frontier: plan.snapshot.tips().iter().cloned().collect(),
            store_state: Some(plan.store_tips),
        },
    );
    crate::backend::VerificationRepair {
        demoted: plan.demoted.len(),
        snapshot: plan.snapshot,
    }
}

/// Read retained tips; no ancestry scan or repair on reads.
pub(crate) fn verified_snapshot(inner: &InMemoryInner, tree: &ID) -> Snapshot {
    inner
        .verified
        .get(tree)
        .map(|state| Snapshot::new(state.frontier.iter().cloned().collect()))
        .unwrap_or(Snapshot::EMPTY)
}

pub(crate) fn repair_verification(
    inner: &mut InMemoryInner,
    tree: &ID,
) -> Result<crate::backend::VerificationRepair> {
    let entries = tree_entries(inner, tree);
    let plan = super::super::verification::repair_plan(tree, &entries)?;
    let selected = non_failed_state(&entries)?;
    let report = apply_repair(inner, tree, &entries, plan);
    inner.non_failed.insert(tree.clone(), selected);
    Ok(report)
}

/// Helper function to update tips for a given tree ID.
///
/// Takes split borrows on entries (read) and tips (write) to avoid
/// needing a mutable reference to the entire InMemoryInner.
fn update_tips_for_tree(
    entries: &HashMap<ID, Entry>,
    tips_cache: &mut HashMap<ID, super::TreeTipsCache>,
    target_tree_id: &ID,
) {
    let cache = tips_cache.entry(target_tree_id.clone()).or_default();

    // IMPORTANT: Recalculate tips from scratch after adding any entry
    //
    // Why full recalculation is necessary:
    // During sync operations, entries can arrive out of order. For example:
    // 1. A child entry arrives first and is marked as a tip
    // 2. Its parent arrives later
    // 3. The parent should not be a tip (it has a child)
    // 4. The child should remain a tip
    //
    // Incremental updates would miss removing the parent from tips in step 3.
    // Full recalculation ensures correctness at the cost of performance.
    //
    // TODO: Optimize with proper DAG-aware incremental updates that handle
    // out-of-order arrival by checking if new entries are parents of existing tips
    cache.tree_tips.clear();

    // Get all entries in this tree and recalculate which ones are actually tips
    let tree_entries: Vec<&Entry> = entries
        .values()
        .filter(|e| e.in_tree(target_tree_id))
        .collect();

    // An entry is a tip if no other entry in the same tree has it as a parent
    for entry in &tree_entries {
        let entry_id = entry.id();
        let mut is_tip = true;

        for other_entry in &tree_entries {
            if let Ok(parents) = other_entry.parents()
                && parents.contains(&entry_id)
            {
                is_tip = false;
                break;
            }
        }

        if is_tip {
            cache.tree_tips.insert(entry_id);
        }
    }
}

/// Helper function to check if an entry is a tip within its tree.
///
/// An entry is a tip if no other entry in the same tree lists it as a parent.
pub(crate) fn is_tip(entries: &HashMap<ID, Entry>, tree: &ID, entry_id: &ID) -> bool {
    // Check if any other entry has this entry as its parent
    for other_entry in entries.values() {
        if other_entry.in_tree(tree) && other_entry.parents().unwrap_or_default().contains(entry_id)
        {
            return false;
        }
    }
    true
}

/// Helper function to check if an entry is a tip within a specific subtree.
///
/// An entry is a subtree tip if no other entry in the same subtree lists it as a subtree parent.
pub(crate) fn is_subtree_tip(
    entries: &HashMap<ID, Entry>,
    tree: &ID,
    subtree: &str,
    entry_id: &ID,
) -> bool {
    for other_entry in entries.values() {
        if other_entry.in_tree(tree)
            && other_entry.subtrees().contains(&subtree.to_string())
            && let Ok(store_parents) = other_entry.subtree_parents(subtree)
            && store_parents.contains(entry_id)
        {
            return false;
        }
    }
    true
}

/// Retrieves all entries belonging to a specific tree, sorted topologically.
pub(crate) fn get_tree(inner: &InMemoryInner, tree: &ID) -> Result<Vec<Entry>> {
    let mut tree_entries: Vec<Entry> = inner
        .entries
        .values()
        .filter(|entry| entry.in_tree(tree))
        .cloned()
        .collect();

    sorting::sort_entries_by_height(&mut tree_entries);
    Ok(tree_entries)
}

/// Retrieves all entries belonging to a specific subtree within a tree, sorted topologically.
pub(crate) fn get_store(inner: &InMemoryInner, tree: &ID, subtree: &str) -> Result<Vec<Entry>> {
    let mut subtree_entries: Vec<Entry> = inner
        .entries
        .values()
        .filter(|entry| entry.in_tree(tree) && entry.in_subtree(subtree))
        .cloned()
        .collect();

    sorting::sort_entries_by_store_height(subtree, &mut subtree_entries);
    Ok(subtree_entries)
}

/// Retrieves all entries belonging to a specific tree up to the given tips, sorted topologically.
pub(crate) fn get_tree_from_tips(
    inner: &InMemoryInner,
    tree: &ID,
    tips: &[ID],
) -> Result<Vec<Entry>> {
    if tips.is_empty() {
        return Ok(vec![]);
    }
    #[cfg(feature = "testing")]
    inner
        .main_ancestry_walks
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

    // Use breadth-first search to collect all entries reachable from tips
    let mut result = Vec::new();
    let mut to_process = std::collections::VecDeque::new();
    let mut processed = std::collections::HashSet::new();

    // Initialize with tips
    for tip in tips {
        if let Some(entry) = inner.entries.get(tip) {
            // Only include entries that are part of the specified tree
            if entry.in_tree(tree) {
                to_process.push_back(tip.clone());
            } else {
                return Err(BackendError::EntryNotInTree {
                    entry_id: tip.clone(),
                    tree_id: tree.clone(),
                }
                .into());
            }
        } else {
            return Err(BackendError::EntryNotFound { id: tip.clone() }.into());
        }
    }

    // Process entries in breadth-first order
    while let Some(current_id) = to_process.pop_front() {
        // Skip if already processed
        if processed.contains(&current_id) {
            continue;
        }

        let entry = inner
            .entries
            .get(&current_id)
            .ok_or_else(|| BackendError::EntryNotFound {
                id: current_id.clone(),
            })?;
        // A foreign parent is not a partial tree: it invalidates the proof.
        if !entry.in_tree(tree) {
            return Err(BackendError::EntryNotInTree {
                entry_id: current_id,
                tree_id: tree.clone(),
            }
            .into());
        }
        // Add parents to be processed
        if let Ok(parents) = entry.parents() {
            for parent in parents {
                if !processed.contains(&parent) {
                    to_process.push_back(parent);
                }
            }
        }

        // Include this entry in the result
        result.push(entry.clone());
        processed.insert(current_id);
    }

    // Sort the result by height
    sorting::sort_entries_by_height(&mut result);

    Ok(result)
}

/// Canonical tree-namespace membership, matching SQL's `entries.tree_id`.
///
/// Unlike [`Entry::in_tree`], this does not match a non-root entry against its
/// own ID.
pub(super) fn entry_in_tree(entry: &Entry, tree: &ID) -> bool {
    match entry.root() {
        Some(root) => root == *tree,
        None => entry.id_ref() == tree,
    }
}

/// Resolve an existing entry belonging to both `tree` and `subtree` without
/// cloning it.
pub(crate) fn require_store_entry<'a>(
    inner: &'a InMemoryInner,
    tree: &ID,
    subtree: &str,
    entry_id: &ID,
) -> Result<&'a Entry> {
    let entry = inner
        .entries
        .get(entry_id)
        .ok_or_else(|| BackendError::EntryNotFound {
            id: entry_id.clone(),
        })?;
    if !entry_in_tree(entry, tree) {
        return Err(BackendError::EntryNotInTree {
            entry_id: entry_id.clone(),
            tree_id: tree.clone(),
        }
        .into());
    }
    if !entry.in_subtree(subtree) {
        return Err(BackendError::EntryNotInSubtree {
            entry_id: entry_id.clone(),
            tree_id: tree.clone(),
            subtree: subtree.to_string(),
        }
        .into());
    }
    Ok(entry)
}

/// Retrieves all entries belonging to a specific subtree within a tree up to the given tips, sorted topologically.
pub(crate) fn store_at(
    inner: &InMemoryInner,
    tree: &ID,
    subtree: &str,
    tips: &[ID],
) -> Result<Vec<Entry>> {
    if tips.is_empty() {
        return Ok(vec![]);
    }

    // Use breadth-first search to collect all entries reachable from tips within the subtree
    let mut result = Vec::new();
    let mut to_process = std::collections::VecDeque::new();
    let mut visited = std::collections::HashSet::new();

    // Every requested tip must exist; known foreign or non-Store seeds are ignored
    // as tips but still rejected if they appear as named Store parents.
    for tip in tips {
        let entry = inner
            .entries
            .get(tip)
            .ok_or_else(|| BackendError::EntryNotFound { id: tip.clone() })?;
        if entry_in_tree(entry, tree) && entry.in_subtree(subtree) && visited.insert(tip.clone()) {
            to_process.push_back(entry);
        }
    }

    // Process entries in breadth-first order. Every named Store parent edge must
    // resolve to an existing entry in the same tree and Store.
    while let Some(entry) = to_process.pop_front() {
        for parent_id in entry.subtree_parents(subtree)? {
            if !visited.insert(parent_id.clone()) {
                continue;
            }
            to_process.push_back(require_store_entry(inner, tree, subtree, &parent_id)?);
        }

        // Include this entry in the result
        result.push(entry.clone());
    }

    // Sort the result by subtree height
    sorting::sort_entries_by_store_height(subtree, &mut result);

    Ok(result)
}

// === Blob Storage (content-addressed, durable) ===

/// Store a blob under its content address. Idempotent: re-inserting identical
/// bytes leaves the same content. CID verification happens in the trait impl
/// before this is called.
pub(crate) fn put_blob(inner: &mut InMemoryInner, cid: &ID, data: Vec<u8>) {
    inner.blobs.insert(cid.clone(), data);
}

/// Fetch a blob's bytes by content address, or `None` if not held.
pub(crate) fn get_blob(inner: &InMemoryInner, cid: &ID) -> Option<Vec<u8>> {
    inner.blobs.get(cid).cloned()
}

/// Read a clamped byte range of a held blob, or `None` if not held. The bytes
/// are already in RAM here, so this slices; the method exists to match the
/// `BackendImpl` surface the SQL backend uses for true windowed reads.
pub(crate) fn get_blob_range(
    inner: &InMemoryInner,
    cid: &ID,
    range: std::ops::Range<u64>,
) -> Option<Vec<u8>> {
    inner.blobs.get(cid).map(|data| {
        let len = data.len() as u64;
        let start = range.start.min(len);
        let end = range.end.clamp(start, len);
        data[start as usize..end as usize].to_vec()
    })
}

/// `(size, pre-order bao outboard)` for a held blob, or `None`. The outboard is
/// derived on demand from the in-RAM bytes — InMemory holds the whole blob, so
/// there is no whole-load cost to avoid (unlike the SQL backend, which persists
/// the outboard so a serve need not re-read the blob).
pub(crate) fn get_blob_header(inner: &InMemoryInner, cid: &ID) -> Option<(u64, Vec<u8>)> {
    inner
        .blobs
        .get(cid)
        .map(|data| (data.len() as u64, crate::blob::bao::compute_outboard(data)))
}

/// Cheap existence check for a blob.
pub(crate) fn has_blob(inner: &InMemoryInner, cid: &ID) -> bool {
    inner.blobs.contains_key(cid)
}

/// Stamp a blob's last-access time (epoch ms); return whether it was present.
pub(crate) fn stamp_blob_accessed(inner: &mut InMemoryInner, cid: &ID, now_ms: i64) -> bool {
    if !inner.blobs.contains_key(cid) {
        return false;
    }
    inner.blob_accessed.insert(cid.clone(), now_ms);
    true
}

/// Delete a blob outright (complete-only deletion). Returns whether it existed.
/// Does not touch pins.
pub(crate) fn delete_blob(inner: &mut InMemoryInner, cid: &ID) -> bool {
    inner.blob_accessed.remove(cid);
    inner.blobs.remove(cid).is_some()
}

/// `(cid, size, last_accessed)` for every held blob — GC sweep input.
pub(crate) fn all_blob_meta(inner: &InMemoryInner) -> Vec<crate::backend::BlobMeta> {
    inner
        .blobs
        .iter()
        .map(|(cid, data)| crate::backend::BlobMeta {
            cid: cid.clone(),
            size: data.len() as u64,
            last_accessed: inner.blob_accessed.get(cid).copied().unwrap_or(0),
            generation: None,
        })
        .collect()
}

/// Pin a blob for `(user, database)`. Idempotent.
pub(crate) fn pin_blob(inner: &mut InMemoryInner, user_id: &str, database_id: &str, blob_cid: &ID) {
    inner
        .blob_pins
        .entry((user_id.to_owned(), database_id.to_owned()))
        .or_default()
        .insert(blob_cid.clone());
}

/// Remove a `(user, database, blob)` pin. Returns whether it existed.
pub(crate) fn unpin_blob(
    inner: &mut InMemoryInner,
    user_id: &str,
    database_id: &str,
    blob_cid: &ID,
) -> bool {
    let MapEntry::Occupied(mut pins) = inner
        .blob_pins
        .entry((user_id.to_owned(), database_id.to_owned()))
    else {
        return false;
    };
    let removed = pins.get_mut().remove(blob_cid);
    if pins.get().is_empty() {
        pins.remove();
    }
    removed
}

pub(crate) fn blob_pins_for<'a>(
    inner: &'a InMemoryInner,
    user_id: &str,
    database_id: &str,
) -> Option<&'a BTreeSet<ID>> {
    inner
        .blob_pins
        .get(&(user_id.to_owned(), database_id.to_owned()))
}

/// Flatten the grouped roots for the engine inventory and the v5 snapshot format.
pub(crate) fn all_blob_pins(
    inner: &InMemoryInner,
) -> impl Iterator<Item = (String, String, ID)> + '_ {
    inner.blob_pins.iter().flat_map(|((user, database), pins)| {
        pins.iter()
            .map(move |cid| (user.clone(), database.clone(), cid.clone()))
    })
}

/// The GC root set: every distinct blob CID with at least one live pin.
pub(crate) fn pinned_cids(inner: &InMemoryInner) -> HashSet<ID> {
    inner.blob_pins.values().flatten().cloned().collect()
}

/// Total bytes of the distinct blobs pinned by `user_id` (a blob counts once
/// even if pinned under several databases for that user).
pub(crate) fn pinned_size_by_user(inner: &InMemoryInner, user_id: &str) -> u64 {
    inner
        .blob_pins
        .iter()
        .filter(|((user, _), _)| user == user_id)
        .flat_map(|(_, pins)| pins)
        .collect::<HashSet<_>>()
        .into_iter()
        .filter_map(|cid| inner.blobs.get(cid).map(|d| d.len() as u64))
        .sum()
}
