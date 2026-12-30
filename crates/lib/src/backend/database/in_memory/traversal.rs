//! Database traversal and pathfinding for InMemory database
//!
//! This module handles navigation through the DAG structure of trees,
//! including path building, merge base computation, parent-child
//! relationships, and tip finding.

use std::collections::{HashSet, VecDeque};

use super::{
    InMemoryInner,
    storage::{entry_in_tree, require_store_entry},
};
use crate::{Result, backend::database::sorting, backend::errors::BackendError, entry::ID};

impl super::super::CaptureFrontiers for super::InMemory {
    async fn capture_frontiers(
        &self,
        tree: &ID,
        max_tips: usize,
    ) -> Result<Option<(crate::Snapshot, crate::Snapshot)>> {
        let inner = self.inner.read().unwrap();
        let Some(state) = inner
            .verified
            .get(tree)
            .filter(|state| !state.frontier.is_empty())
        else {
            return Ok(None);
        };
        let stores = state
            .store_state
            .as_ref()
            .ok_or(BackendError::BoundedVerifiedFrontierUnsupported)?;
        let settings = stores.get(crate::constants::SETTINGS);
        if state.frontier.len() > max_tips || settings.is_some_and(|tips| tips.len() > max_tips) {
            return Err(BackendError::VerifiedFrontierTooLarge { max_tips }.into());
        }
        Ok(Some((
            crate::Snapshot::new(state.frontier.iter().cloned().collect()),
            crate::Snapshot::new(settings.into_iter().flatten().cloned().collect()),
        )))
    }
}

/// Never give an unresolved Store parent a synthetic height.
fn ids_with_subtree_heights(
    inner: &InMemoryInner,
    tree: &ID,
    subtree: &str,
    ids: impl IntoIterator<Item = ID>,
) -> Result<Vec<(ID, u64)>> {
    ids.into_iter()
        .map(|id| {
            let entry = require_store_entry(inner, tree, subtree, &id)?;
            Ok((id, entry.subtree_height(subtree)?))
        })
        .collect()
}

/// Get all entry IDs on paths from a specific entry to multiple target entries
///
/// This function performs a breadth-first search backwards from the target entries
/// to find all entries that lie on paths between the `from_id` and any of the `to_ids`.
///
/// # Arguments
/// * `inner` - Reference to the core data
/// * `tree_id` - The ID of the tree containing all entries
/// * `subtree` - The name of the subtree to search within
/// * `from_id` - The starting entry ID, or `None` to walk the full ancestry
/// * `to_ids` - The target entry IDs to find paths to
///
/// # Returns
/// A `Result` containing a vector of entry IDs on paths from `from_id` to any `to_ids`,
/// sorted by height then ID for deterministic ordering.
pub(crate) fn get_path_from_to(
    inner: &InMemoryInner,
    tree_id: &ID,
    subtree: &str,
    from_id: Option<&ID>,
    to_ids: &[ID],
) -> Result<Vec<ID>> {
    let path = collect_ancestors(inner, tree_id, subtree, to_ids, from_id)?;
    let mut rows = ids_with_subtree_heights(inner, tree_id, subtree, path)?;
    sorting::sort_ids_by_height(&mut rows);

    Ok(rows.into_iter().map(|(id, _)| id).collect())
}

/// Get the subtree parent IDs for a specific entry and subtree, sorted by height then ID
///
/// This function retrieves the parent entries of a given entry within a specific subtree
/// context and sorts them by their height (ascending) and then by ID for determinism.
///
/// # Arguments
/// * `inner` - Reference to the core data
/// * `tree_id` - The ID of the tree containing the entry
/// * `entry_id` - The ID of the entry to get parents for
/// * `subtree` - The name of the subtree context
///
/// # Returns
/// A `Result` containing a vector of parent entry IDs, sorted by height then ID.
pub(crate) fn get_sorted_store_parents(
    inner: &InMemoryInner,
    tree_id: &ID,
    entry_id: &ID,
    subtree: &str,
) -> Result<Vec<ID>> {
    let entry = inner
        .entries
        .get(entry_id)
        .ok_or_else(|| BackendError::EntryNotFound {
            id: entry_id.clone(),
        })?;

    if !entry_in_tree(entry, tree_id) || !entry.in_subtree(subtree) {
        return Ok(Vec::new());
    }

    let parents = entry.subtree_parents(subtree)?;

    // Sort parents by height (ascending), then by ID for determinism
    // Heights are embedded in entries, so we read them directly
    let mut rows = ids_with_subtree_heights(inner, tree_id, subtree, parents)?;
    sorting::sort_ids_by_height(&mut rows);

    Ok(rows.into_iter().map(|(id, _)| id).collect())
}

/// Find the merge base (common dominator) of multiple entries within a tree/subtree.
///
/// The merge base is the lowest ancestor that ALL paths from ALL tips must pass through.
///
/// # Arguments
/// * `inner` - Reference to the core data
/// * `tree` - The ID of the tree containing all entries
/// * `subtree` - The name of the subtree to search within
/// * `entry_ids` - The entry IDs to find the merge base for
///
/// # Returns
/// A `Result` containing `Some(id)` for the merge base, or `None` when the
/// entries share no common ancestor and must merge from the empty base.
pub(crate) fn find_merge_base(
    inner: &InMemoryInner,
    tree: &ID,
    subtree: &str,
    entry_ids: &[ID],
) -> Result<Option<ID>> {
    if entry_ids.is_empty() {
        return Err(BackendError::EmptyEntryList {
            operation: "find_merge_base".to_string(),
        }
        .into());
    }

    if entry_ids.len() == 1 {
        require_store_entry(inner, tree, subtree, &entry_ids[0])?;
        return Ok(Some(entry_ids[0].clone()));
    }

    tracing::debug!(
        tree_id = %tree,
        subtree = subtree,
        entry_count = entry_ids.len(),
        entry_ids = ?entry_ids,
        "Starting merge base algorithm"
    );

    for entry_id in entry_ids {
        let entry = require_store_entry(inner, tree, subtree, entry_id)?;
        entry
            .validate()
            .map_err(|err| BackendError::EntryValidationFailed {
                entry_id: entry_id.clone(),
                reason: err.to_string(),
            })?;
    }

    // Step 1: Collect all ancestors for each entry
    // FIXME(perf): Improve this, it's correct but leaves optimizations on the table.
    let mut ancestor_sets: Vec<HashSet<ID>> = Vec::with_capacity(entry_ids.len());
    for entry_id in entry_ids {
        let ancestors =
            collect_ancestors(inner, tree, subtree, std::slice::from_ref(entry_id), None)?;
        ancestor_sets.push(ancestors);
    }

    // Step 2: Find common ancestors (intersection of all ancestor sets)
    let mut common_ancestors: HashSet<ID> = ancestor_sets[0].clone();
    for ancestor_set in &ancestor_sets[1..] {
        common_ancestors.retain(|a| ancestor_set.contains(a));
    }

    if common_ancestors.is_empty() {
        if tracing::enabled!(tracing::Level::DEBUG) {
            let (walked_entry_count, multiple_roots) =
                empty_base_topology(inner, subtree, &ancestor_sets);
            tracing::debug!(
                subtree = subtree,
                common_ancestor_count = 0,
                walked_entry_count,
                multiple_roots,
                "No common ancestors found; merging from the empty base"
            );
        }
        return Ok(None);
    }

    // Step 3: Get heights for sorting (we want highest height first = closest to tips)
    let common_ancestor_count = common_ancestors.len();
    let mut candidates = ids_with_subtree_heights(inner, tree, subtree, common_ancestors)?;
    // Sort by height descending (highest first = closest to tips)
    candidates.sort_by_key(|b| std::cmp::Reverse(b.1));

    tracing::trace!(
        candidate_count = candidates.len(),
        "Checking candidates for merge base"
    );

    // Step 4: Find the first candidate where ALL paths from ALL entries pass through it
    for (candidate, height) in candidates {
        let mut all_paths_pass = true;
        for entry_id in entry_ids {
            if !all_paths_pass_through(inner, tree, subtree, entry_id, &candidate)? {
                all_paths_pass = false;
                break;
            }
        }
        if all_paths_pass {
            tracing::debug!(
                merge_base = %candidate,
                height = height,
                "Found merge base"
            );
            return Ok(Some(candidate));
        }
    }

    // Common ancestors exist but none dominates every path: the histories
    // rejoin without a single cut point, so materialize from the empty base.
    if tracing::enabled!(tracing::Level::DEBUG) {
        let (walked_entry_count, multiple_roots) =
            empty_base_topology(inner, subtree, &ancestor_sets);
        tracing::debug!(
            subtree = subtree,
            common_ancestor_count,
            walked_entry_count,
            multiple_roots,
            "No common ancestor dominates all entries; merging from the empty base"
        );
    }
    Ok(None)
}

/// Summarise the topology a merge-base walk covered, for the empty-base debug events.
///
/// The count sums each tip's ancestor memberships (shared entries count once per tip).
/// Multiple roots means distinct store roots within the queried ancestry, not the tree.
/// Both are read from the ancestor sets the walk already built,
/// so no additional traversal is performed.
fn empty_base_topology(
    inner: &InMemoryInner,
    subtree: &str,
    ancestor_sets: &[HashSet<ID>],
) -> (usize, bool) {
    let walked_entry_count = ancestor_sets.iter().map(|set| set.len()).sum();

    let mut roots: HashSet<&ID> = HashSet::new();
    for id in ancestor_sets.iter().flatten() {
        let is_root = inner.entries.get(id).is_some_and(|entry| {
            entry
                .subtree_parents(subtree)
                .is_ok_and(|parents| parents.is_empty())
        });
        if is_root {
            roots.insert(id);
        }
    }

    (walked_entry_count, roots.len() > 1)
}

/// Follow Store parents from every tip. Validate an exclusive boundary if
/// reached, but neither include it in the result nor walk beyond it.
fn collect_ancestors(
    inner: &InMemoryInner,
    tree: &ID,
    subtree: &str,
    tips: &[ID],
    stop: Option<&ID>,
) -> Result<HashSet<ID>> {
    let mut ancestors = HashSet::new();
    let mut queue = VecDeque::from(tips.to_vec());
    while let Some(current) = queue.pop_front() {
        if ancestors.contains(&current) {
            continue;
        }
        let entry = require_store_entry(inner, tree, subtree, &current)?;
        if Some(&current) != stop {
            queue.extend(entry.subtree_parents(subtree)?);
            ancestors.insert(current);
        }
    }
    Ok(ancestors)
}

/// Check if ALL paths from entry to root pass through candidate.
///
/// This works by trying to reach a root (entry with no parents) while avoiding
/// the candidate. If we can reach a root, there's a bypass path and the candidate
/// is not on all paths.
fn all_paths_pass_through(
    inner: &InMemoryInner,
    tree: &ID,
    subtree: &str,
    entry: &ID,
    candidate: &ID,
) -> Result<bool> {
    // Trivial case: entry is the candidate
    if entry == candidate {
        return Ok(true);
    }

    // Try to reach a root while avoiding the candidate
    let mut visited: HashSet<ID> = HashSet::new();
    visited.insert(candidate.clone()); // Block the candidate
    let mut queue: VecDeque<ID> = VecDeque::new();
    queue.push_back(entry.clone());

    while let Some(current) = queue.pop_front() {
        if visited.contains(&current) {
            continue;
        }
        visited.insert(current.clone());

        let entry = require_store_entry(inner, tree, subtree, &current)?;
        let parents = entry.subtree_parents(subtree)?;
        if parents.is_empty() {
            // Reached a root while avoiding the candidate.
            return Ok(false);
        }
        queue.extend(parents);
    }

    // Couldn't reach any root without going through the candidate
    Ok(true)
}

/// Find the tip entries for the specified tree
///
/// Uses lazy cached tips for O(1) performance after first computation.
/// A tip is an entry that has no children within the tree.
///
/// Takes `&mut InMemoryInner` because it may update the tips cache.
///
/// # Arguments
/// * `inner` - Mutable reference to the core data (for cache updates)
/// * `tree` - The ID of the tree to find tips for
///
/// # Returns
/// A `Result` containing a vector of entry IDs that are tips in the tree.
pub(crate) fn snapshot(inner: &mut InMemoryInner, tree: &ID) -> Result<Vec<ID>> {
    // Check if we have cached tree tips
    if let Some(cache) = inner.tips.get(tree) {
        return Ok(cache.tree_tips.iter().cloned().collect());
    }

    // Compute tips lazily
    let entry_info: Vec<_> = inner
        .entries
        .iter()
        .filter(|(_, entry)| entry.in_tree(tree))
        .map(|(id, entry)| (id.clone(), entry.is_root()))
        .collect();

    let mut tips = Vec::new();
    for (id, is_root) in entry_info {
        if super::storage::is_tip(&inner.entries, tree, &id) && (!is_root || id == *tree) {
            tips.push(id);
        }
    }

    // Cache the result
    let tips_set: HashSet<ID> = tips.iter().cloned().collect();
    let cache = inner.tips.entry(tree.clone()).or_default();
    cache.tree_tips = tips_set;

    Ok(tips)
}

/// Compute store tips by scanning all entries in the tree.
///
/// This is a helper function that avoids recursion between store_snapshot
/// and store_snapshot_at.
fn compute_store_tips_from_all_entries(
    inner: &InMemoryInner,
    tree: &ID,
    subtree: &str,
) -> Result<Vec<ID>> {
    let entry_info: Vec<_> = inner
        .entries
        .iter()
        .filter(|(_, entry)| entry.in_tree(tree) && entry.in_subtree(subtree))
        .map(|(id, _)| id.clone())
        .collect();

    let mut tips = Vec::new();
    for id in entry_info {
        if super::storage::is_subtree_tip(&inner.entries, tree, subtree, &id) {
            tips.push(id);
        }
    }
    Ok(tips)
}

/// Find the tip entries for the specified subtree
///
/// Uses lazy cached subtree tips for O(1) performance after first computation.
/// A subtree tip is an entry that has no children within the specific subtree.
///
/// # Arguments
/// * `inner` - Mutable reference to the core data (for cache updates)
/// * `tree` - The ID of the tree containing the subtree
/// * `subtree` - The name of the subtree to find tips for
///
/// # Returns
/// A `Result` containing a vector of entry IDs that are tips in the subtree.
pub(crate) fn store_snapshot(
    inner: &mut InMemoryInner,
    tree: &ID,
    subtree: &str,
) -> Result<Vec<ID>> {
    // Check if we have cached subtree tips
    if let Some(cache) = inner.tips.get(tree)
        && let Some(subtree_tips) = cache.subtree_tips.get(subtree)
    {
        return Ok(subtree_tips.iter().cloned().collect());
    }

    // Compute subtree tips (using helper to avoid recursion)
    let subtree_tips = compute_store_tips_from_all_entries(&*inner, tree, subtree)?;

    // Cache the result
    let tips_set: HashSet<ID> = subtree_tips.iter().cloned().collect();
    let cache = inner.tips.entry(tree.clone()).or_default();
    cache.subtree_tips.insert(subtree.to_string(), tips_set);

    Ok(subtree_tips)
}

/// Find subtree tips up to specific main tree entries
///
/// This function finds all entries that are tips within a subtree scope, considering
/// only entries reachable from the specified main tree entries.
///
/// # Arguments
/// * `inner` - Mutable reference to the core data (for cache updates)
/// * `tree` - The ID of the tree containing the subtree
/// * `subtree` - The name of the subtree to search within
/// * `main_entries` - The main tree entries to consider as the scope
///
/// # Returns
/// A `Result` containing a vector of entry IDs that are subtree tips within the scope.
pub(crate) fn store_snapshot_at(
    inner: &mut InMemoryInner,
    tree: &ID,
    subtree: &str,
    main_entries: &[ID],
) -> Result<Vec<ID>> {
    if main_entries.is_empty() {
        return Ok(Vec::new());
    }

    let requested: HashSet<_> = main_entries.iter().collect();
    // Only the complete Verified cut represents exactly the entries indexed
    // here. A partial or historical cut still needs its own traversal.
    if let Some(state) = inner.verified.get(tree)
        && let Some(stores) = &state.store_state
        && state.frontier.len() == main_entries.len()
        && state.frontier.iter().all(|tip| requested.contains(tip))
    {
        if subtree.is_empty() {
            return Ok(main_entries.to_vec());
        }
        return Ok(stores
            .get(subtree)
            .map(|tips| tips.iter().cloned().collect())
            .unwrap_or_default());
    }

    let current_tree_tips = snapshot(inner, tree)?;
    // The cached frontier has no stable order; compare the cuts as sets.
    let is_current_cut = main_entries.len() == current_tree_tips.len()
        && current_tree_tips.iter().all(|tip| requested.contains(tip));

    // The empty store name denotes the main tree, not an entry subtree.
    if subtree.is_empty() {
        if is_current_cut {
            return Ok(current_tree_tips);
        }
        let entries = super::storage::get_tree_from_tips(&*inner, tree, main_entries)?;
        return sorting::tree_tips_from_entries(&entries);
    }

    // This raw tip cache is not an ancestry proof. Auth validation separately
    // checks complete main/delegated history before promoting signed entries;
    // low-level status injection or old labels without a reset are not covered.
    // Fast path: if main_entries represents current tree tips, use cached subtree tips
    if is_current_cut {
        // Check cache first - O(1) lookup
        if let Some(cache) = inner.tips.get(tree)
            && let Some(subtree_tips) = cache.subtree_tips.get(subtree)
        {
            return Ok(subtree_tips.iter().cloned().collect());
        }

        // Cache miss - compute tips and cache them
        let computed_tips = compute_store_tips_from_all_entries(&*inner, tree, subtree)?;

        // Cache the result
        let tips_set: HashSet<ID> = computed_tips.iter().cloned().collect();
        let cache = inner.tips.entry(tree.clone()).or_default();
        cache.subtree_tips.insert(subtree.to_string(), tips_set);

        return Ok(computed_tips);
    }

    // For custom tips: Get all tree entries reachable from the main entries,
    // then filter to those that are in the specified subtree
    let all_tree_entries = super::storage::get_tree_from_tips(&*inner, tree, main_entries)?;
    let subtree_entries: Vec<_> = all_tree_entries
        .into_iter()
        .filter(|entry| entry.in_subtree(subtree))
        .collect();

    // If no subtree entries found, return empty
    if subtree_entries.is_empty() {
        return Ok(Vec::new());
    }

    // Find which of these are tips within the subtree scope
    // O(n) algorithm: collect all parents first, then filter
    let subtree_entry_ids: HashSet<ID> = subtree_entries.iter().map(|e| e.id()).collect();

    // Step 1: Collect all IDs that are parents of any entry in the scope
    let mut all_parents: HashSet<ID> = HashSet::new();
    for entry in &subtree_entries {
        if let Ok(parents) = entry.subtree_parents(subtree) {
            for parent in parents {
                if subtree_entry_ids.contains(&parent) {
                    all_parents.insert(parent);
                }
            }
        }
    }

    // Step 2: Tips = entries that are NOT parents of anything in the scope
    let tips: Vec<ID> = subtree_entry_ids
        .into_iter()
        .filter(|id| !all_parents.contains(id))
        .collect();

    Ok(tips)
}

#[cfg(test)]
mod tests {
    use super::{super::InMemory, snapshot, store_snapshot_at};
    use crate::{Snapshot, backend::BackendImpl as _, entry::Entry};

    #[tokio::test]
    async fn current_store_snapshot_ignores_main_tip_order() {
        let backend = InMemory::new();
        let store = "data";
        let root = Entry::root_builder()
            .set_subtree_data(store, b"root")
            .build()
            .unwrap();
        let tree = root.id();
        backend.put(root).await.unwrap();

        let missing = Entry::builder(tree.clone())
            .add_parent(tree.clone())
            .build()
            .unwrap();
        let child = Entry::builder(tree.clone())
            .add_parent(missing.id())
            .add_subtree_parent(store, tree.clone())
            .set_subtree_data(store, b"child")
            .build()
            .unwrap();
        let sibling = Entry::builder(tree.clone())
            .add_parent(tree.clone())
            .add_subtree_parent(store, tree.clone())
            .set_subtree_data(store, b"sibling")
            .build()
            .unwrap();
        let other_store = Entry::builder(tree.clone())
            .add_parent(tree.clone())
            .set_subtree_data("other", b"other store")
            .build()
            .unwrap();
        let incomplete = [child.id(), sibling.id(), tree.clone()];
        let store_tips = Snapshot::from([child.id(), sibling.id()]);
        for entry in [child, sibling, other_store] {
            backend.put(entry).await.unwrap();
        }

        assert!(
            backend
                .try_verified_store_boundary(&tree, store)
                .await
                .unwrap()
                .is_none()
        );
        let mut inner = backend.inner.write().unwrap();
        let mut main_tips = snapshot(&mut inner, &tree).unwrap();
        assert_eq!(main_tips.len(), 3);
        let main_cut = Snapshot::from(main_tips.clone());
        // Start in cache order, then try the other five permutations of the same cut.
        for _ in 0..2 {
            for _ in 0..3 {
                for (name, expected) in [(store, &store_tips), ("", &main_cut)] {
                    let tips = store_snapshot_at(&mut inner, &tree, name, &main_tips)
                        .unwrap_or_else(|err| panic!("current cut for {name:?}: {err}"));
                    assert_eq!(&Snapshot::from(tips), expected);
                }
                main_tips.rotate_left(1);
            }
            main_tips.reverse();
        }

        for name in [store, ""] {
            let tips =
                store_snapshot_at(&mut inner, &tree, name, std::slice::from_ref(&tree)).unwrap();
            assert_eq!(tips, std::slice::from_ref(&tree));
            let err = store_snapshot_at(&mut inner, &tree, name, &incomplete)
                .expect_err("a different cut with incomplete ancestry must not use current tips");
            assert!(err.is_not_found(), "{err}");
        }
    }
}
