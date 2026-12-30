//! DAG traversal operations for SQL backends.
//!
//! This module implements graph traversal operations like finding tips,
//! computing merge bases, and collecting paths through the DAG using sqlx.

use std::collections::HashSet;

use crate::backend::{
    MAX_OBSERVED_MAIN_TIPS, MAX_OBSERVED_STORE_TIPS, VerificationStatus, errors::BackendError,
};
use crate::entry::{Entry, ID};
use crate::{Result, Snapshot};

use super::{SqlxBackend, SqlxResultExt, StoreTipMemo};
use crate::backend::database::sorting;

/// Recursive step that follows Store parent edges from each row `a` of `cte`.
///
/// Only entries in `tree` with membership in `store` are expanded. Missing and
/// foreign entries stay in the CTE so the caller can report them.
///
/// The joins are `CROSS JOIN`s with their conditions in `WHERE` because SQLite
/// never reorders a `CROSS JOIN`. Each step therefore starts from the entry it
/// reached and probes the other tables by key. Without `ANALYZE` statistics,
/// SQLite otherwise drives from an index keyed only by Store name and visits
/// every same-name edge in every tree for each ancestor. PostgreSQL plans this
/// form like an ordinary inner join.
fn store_parent_step(cte: &str, tree: &str, store: &str) -> String {
    format!(
        "FROM {cte} a
            CROSS JOIN entries child
            CROSS JOIN subtrees cs
            CROSS JOIN store_parents sp
            WHERE child.id = a.id AND child.tree_id = {tree}
              AND cs.entry_id = a.id AND cs.store_name = {store} AND cs.tree_id = {tree}
              AND sp.child_id = a.id AND sp.store_name = {store}"
    )
}

#[cfg(test)]
type SnapshotPause = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);
#[cfg(test)]
static SNAPSHOT_PAUSE: std::sync::OnceLock<std::sync::Mutex<Option<(ID, SnapshotPause)>>> =
    std::sync::OnceLock::new();

#[cfg(test)]
async fn pause_before_store_snapshot(tree: &ID) {
    let pause = SNAPSHOT_PAUSE
        .get_or_init(Default::default)
        .lock()
        .unwrap()
        .take_if(|(paused_tree, _)| paused_tree == tree);
    if let Some((_, (entered, resume))) = pause {
        let _ = entered.send(());
        let _ = resume.await;
    }
}

#[cfg(test)]
static AFTER_TIPS_PAUSE: std::sync::OnceLock<std::sync::Mutex<Option<(ID, SnapshotPause)>>> =
    std::sync::OnceLock::new();

#[cfg(test)]
async fn pause_after_tips_query(tree: &ID) {
    let pause = AFTER_TIPS_PAUSE
        .get_or_init(Default::default)
        .lock()
        .unwrap()
        .take_if(|(paused_tree, _)| paused_tree == tree);
    if let Some((_, (entered, resume))) = pause {
        let _ = entered.send(());
        let _ = resume.await;
    }
}

/// Get tree tips (entries with no children in the main tree).
pub async fn snapshot(backend: &SqlxBackend, tree: &ID) -> Result<Vec<ID>> {
    // Find a store with empty string name, used for tree-level tips
    store_snapshot(backend, tree, "").await
}

/// Get store tips (entries with no children in a specific store).
pub async fn store_snapshot(backend: &SqlxBackend, tree: &ID, store: &str) -> Result<Vec<ID>> {
    let pool = backend.pool();

    let rows: Vec<(String,)> =
        sqlx::query_as("SELECT entry_id FROM tips WHERE tree_id = $1 AND store_name = $2")
            .bind(tree.to_string())
            .bind(store)
            .fetch_all(pool)
            .await
            .sql_context("Failed to get store tips")?;

    rows.into_iter().map(|(id,)| ID::parse(&id)).collect()
}

pub async fn try_verified_store_boundary(
    backend: &SqlxBackend,
    tree: &ID,
    store: &str,
    bounded: bool,
) -> Result<Option<(Snapshot, Snapshot)>> {
    // One statement snapshot covers both main frontiers and the named Store.
    // Separate reads could accept tips added while verification is behind.
    let query = if bounded {
        // A sentinel row per arm detects overflow independently, even if a
        // wide raw and verified frontier happen to share the same prefix.
        sqlx::query_as(
            "SELECT 0, entry_id FROM (
                 SELECT entry_id FROM tips WHERE tree_id = $1 AND store_name = '' LIMIT $3
             ) AS raw_main
             UNION ALL
             SELECT 1, entry_id FROM (
                 SELECT entry_id FROM verified_tips WHERE tree_id = $1 LIMIT $3
             ) AS verified_main
             UNION ALL
             SELECT 2, entry_id FROM (
                 SELECT entry_id FROM tips WHERE tree_id = $1 AND store_name = $2 LIMIT $4
             ) AS named_store",
        )
        .bind(tree.to_string())
        .bind(store)
        .bind((MAX_OBSERVED_MAIN_TIPS + 1) as i64)
        .bind((MAX_OBSERVED_STORE_TIPS + 1) as i64)
    } else {
        sqlx::query_as(
            "SELECT 0, entry_id FROM tips WHERE tree_id = $1 AND store_name = ''
             UNION ALL
             SELECT 1, entry_id FROM verified_tips WHERE tree_id = $1
             UNION ALL
             SELECT 2, entry_id FROM tips WHERE tree_id = $1 AND store_name = $2",
        )
        .bind(tree.to_string())
        .bind(store)
    };
    let rows: Vec<(i32, String)> = query
        .fetch_all(backend.pool())
        .await
        .sql_context("Failed to read indexed verified Store tips")?;
    #[cfg(test)]
    {
        let mut counts = [0; 3];
        for (kind, _) in &rows {
            counts[*kind as usize] += 1;
        }
        backend.boundary_rows.lock().unwrap().push(counts);
    }
    let (mut raw, mut verified, mut store_tips) = (HashSet::new(), HashSet::new(), Vec::new());
    for (kind, id) in rows {
        match kind {
            0 => {
                raw.insert(id);
            }
            1 => {
                verified.insert(id);
            }
            _ => store_tips.push(id),
        }
    }
    if bounded
        && (raw.len() > MAX_OBSERVED_MAIN_TIPS
            || verified.len() > MAX_OBSERVED_MAIN_TIPS
            || store_tips.len() > MAX_OBSERVED_STORE_TIPS)
    {
        return Ok(None);
    }
    if raw.is_empty() || raw != verified || store_tips.is_empty() {
        return Ok(None);
    }
    let parse = |id: String| ID::parse(&id);
    Ok(Some((
        Snapshot::new(verified.into_iter().map(parse).collect::<Result<_>>()?),
        Snapshot::new(store_tips.into_iter().map(parse).collect::<Result<_>>()?),
    )))
}

fn store_snapshot_at_sql(start_count: usize) -> String {
    let start_selects: Vec<String> = (1..=start_count)
        .map(|i| format!("SELECT ${} AS id", i + 2)) // $1 store, $2 tree
        .collect();
    let starts_union = start_selects.join(" UNION ALL ");

    // CTE query that:
    // 1. Recursively traverses ancestors via tree_parents
    // 2. Joins with subtrees to find entries in the store
    // 3. Finds tips by excluding entries that are parents of other reachable entries
    format!(
        "WITH RECURSIVE reachable AS (
            -- Start from main_entries
            {starts_union}

            UNION

            -- Follow tree parents
            SELECT tp.parent_id AS id
            FROM reachable r
            JOIN tree_parents tp ON tp.child_id = r.id
        ),
        -- Filter to entries that are in the store, probing each reached entry
        -- (see store_parent_step for why this is a CROSS JOIN)
        store_entries AS (
            SELECT DISTINCT r.id
            FROM reachable r
            CROSS JOIN subtrees s
            WHERE s.entry_id = r.id AND s.store_name = $1
        ),
        -- Find entries that are parents of other store entries
        non_tips AS (
            SELECT DISTINCT sp.parent_id AS id
            FROM store_entries se
            JOIN store_parents sp ON sp.child_id = se.id AND sp.store_name = $1
            WHERE sp.parent_id IN (SELECT id FROM store_entries)
        )
        -- Return both tips and any incomplete or foreign ancestry. A single
        -- statement snapshot makes the completeness check and tip result agree.
        SELECT se.id, CAST(NULL AS TEXT), CAST(NULL AS INTEGER)
        FROM store_entries se
        WHERE se.id NOT IN (SELECT id FROM non_tips)

        UNION ALL

        SELECT CAST(NULL AS TEXT), r.id,
               CASE WHEN e.id IS NULL THEN 0 ELSE 1 END
        FROM reachable r
        LEFT JOIN entries e ON e.id = r.id
        WHERE e.id IS NULL OR e.tree_id <> $2"
    )
}

const VERIFIED_STORE_TIPS_SQL: &str = "SELECT 0, entry_id FROM verified_tips WHERE tree_id = $1
     UNION ALL
     SELECT 1, entry_id FROM verified_store_tips WHERE tree_id = $1 AND store_name = $2";

fn verified_store_tips_sql(proof_width: usize) -> String {
    if proof_width == 0 {
        return VERIFIED_STORE_TIPS_SQL.to_owned();
    }
    let binds = (4..4 + proof_width)
        .map(|i| format!("${i}"))
        .collect::<Vec<_>>()
        .join(", ");
    // Use the same tree/status/closure predicate as index_parents::get. Only
    // row presence matters here, not the contents of the INDEX summaries.
    // The sentinel proves the whole exact cut in the same statement snapshot
    // as the retained Verified tips, without a second round trip on that path.
    format!(
        "{VERIFIED_STORE_TIPS_SQL}
         UNION ALL
         SELECT 2, '' WHERE (
             SELECT COUNT(*) FROM verified_index_parents p CROSS JOIN entries e
             WHERE p.tree_id = $1 AND e.verification_status = $3 AND p.entry_id IN ({binds})
               AND e.id = p.entry_id AND e.tree_id = p.tree_id
         ) = {proof_width}"
    )
}

/// Get store tips that are reachable from the given main tree entries.
pub async fn store_snapshot_at(
    backend: &SqlxBackend,
    tree: &ID,
    store: &str,
    main_entries: &[ID],
) -> Result<Vec<ID>> {
    if main_entries.is_empty() {
        return Ok(Vec::new());
    }

    #[cfg(test)]
    pause_before_store_snapshot(tree).await;
    let pool = backend.pool();

    // Match the whole Verified cut, not the raw frontier: a pending child
    // can already have consumed a Verified Store parent in the raw index.
    // Even an absent Store is conclusive only in this same statement view.
    let candidate =
        StoreTipMemo::eligible(store, main_entries).then(|| Snapshot::from(main_entries));
    // SAFETY: only numbered placeholders and a bounded count are generated.
    // All tree, Store and tip values remain bound.
    let sql = verified_store_tips_sql(candidate.as_ref().map_or(0, Snapshot::len));
    let mut query = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(tree.to_string())
        .bind(store);
    if let Some(main) = &candidate {
        query = query.bind(VerificationStatus::Verified.as_db_int());
        for tip in main.tips() {
            query = query.bind(tip.to_string());
        }
    }
    let rows: Vec<(i32, String)> = query
        .fetch_all(pool)
        .await
        .sql_context("Failed to read verified main and Store tips")?;
    let mut verified = HashSet::new();
    let mut named = Vec::new();
    let mut proven = false;
    for (kind, entry_id) in rows {
        match kind {
            0 => {
                verified.insert(ID::parse(&entry_id)?);
            }
            2 => proven = true,
            _ => named.push(ID::parse(&entry_id)?),
        }
    }
    let proven_cut = candidate.filter(|_| proven);
    let requested: HashSet<_> = main_entries.iter().cloned().collect();
    if verified == requested {
        #[cfg(test)]
        pause_after_tips_query(tree).await;
        if store.is_empty() {
            return Ok(main_entries.to_vec());
        }
        remember_store_tips(backend, tree, store, proven_cut, &named);
        return Ok(named);
    }

    // Preserve diagnostic reads of the raw current cut, even when incomplete.
    // Compare both tip sets in one statement, and never memoize raw results.
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT store_name, entry_id FROM tips
         WHERE tree_id = $1 AND store_name IN ('', $2)",
    )
    .bind(tree.to_string())
    .bind(store)
    .fetch_all(pool)
    .await
    .sql_context("Failed to get current tree and store tips")?;
    let mut current_tree_tips = HashSet::new();
    let mut current_store_tips = Vec::new();
    for (name, entry_id) in rows {
        let id = ID::parse(&entry_id)?;
        if name.is_empty() {
            current_tree_tips.insert(id.clone());
        }
        if name == store {
            current_store_tips.push(id);
        }
    }
    #[cfg(test)]
    pause_after_tips_query(tree).await;
    if current_tree_tips == requested {
        return Ok(current_store_tips);
    }
    if store.is_empty() {
        // The empty store name denotes the main tree. Complete ancestry must
        // be present before deriving its historical frontier.
        let entries = get_tree_from_tips(backend, tree, main_entries).await?;
        return sorting::tree_tips_from_entries(&entries);
    }
    if let Some(main) = &proven_cut
        && let Some(tips) = backend
            .store_tip_memo
            .lock()
            .unwrap()
            .get(tree, store, main)
    {
        return Ok(tips.clone().into_tips());
    }
    // Proven ancestry is immutable even if verification changes before this
    // query. Unproven cuts still run the full completeness check.
    let tips = historical_store_snapshot(backend, tree, store, main_entries).await?;
    remember_store_tips(backend, tree, store, proven_cut, &tips);
    Ok(tips)
}

fn remember_store_tips(
    backend: &SqlxBackend,
    tree: &ID,
    store: &str,
    proven_cut: Option<Snapshot>,
    tips: &[ID],
) {
    if let Some(main) = proven_cut {
        backend
            .store_tip_memo
            .lock()
            .unwrap()
            .remember(tree, store, main, tips);
    }
}

async fn historical_store_snapshot(
    backend: &SqlxBackend,
    tree: &ID,
    store: &str,
    main_entries: &[ID],
) -> Result<Vec<ID>> {
    // Historical boundaries traverse immutable ancestry. Report a missing or
    // foreign ancestor instead of silently materializing partial settings.
    #[cfg(feature = "testing")]
    backend
        .main_ancestry_walks
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let sql = store_snapshot_at_sql(main_entries.len());

    // SAFETY: the only generated fragment is a sequence of numbered bind
    // placeholders derived from `main_entries.len()`; all values remain bound.
    let mut query = sqlx::query_as::<_, (Option<String>, Option<String>, Option<i32>)>(
        sqlx::AssertSqlSafe(sql),
    )
    .bind(store)
    .bind(tree.to_string());
    for entry in main_entries {
        query = query.bind(entry.to_string());
    }

    let rows = query
        .fetch_all(backend.pool())
        .await
        .sql_context("Failed to get store tips up to entries")?;

    let mut tips = Vec::new();
    for (tip, invalid_id, wrong_tree) in rows {
        if let Some(id) = invalid_id {
            let id = ID::parse(&id)?;
            return if wrong_tree == Some(1) {
                Err(BackendError::EntryNotInTree {
                    entry_id: id,
                    tree_id: tree.clone(),
                }
                .into())
            } else {
                Err(BackendError::EntryNotFound { id }.into())
            };
        }
        if let Some(id) = tip {
            tips.push(ID::parse(&id)?);
        }
    }
    Ok(tips)
}

/// Depth limit for ancestor traversal in find_merge_base.
/// For typical shallow divergence (< 100 commits), this captures the merge base.
const MERGE_BASE_DEPTH_LIMIT: usize = 100;

/// Find the merge base (common dominator) of the given entries in a store.
///
/// The merge base is the lowest ancestor that ALL paths from ALL entries must pass through.
///
/// This implementation uses depth-bounded ancestor collection with multi-batch continuation
/// to avoid pulling entire history for deep DAGs. For typical shallow divergence, the merge
/// base is found in a single batch. For deeper divergence, additional batches are pulled
/// until a common ancestor is found or roots are reached.
/// Returns `Some(id)` for the merge base, or `None` when the entries share no
/// common ancestor and must merge from the empty base.
pub async fn find_merge_base(
    backend: &SqlxBackend,
    tree: &ID,
    store: &str,
    entry_ids: &[ID],
) -> Result<Option<ID>> {
    if entry_ids.is_empty() {
        return Err(BackendError::EmptyEntryList {
            operation: "find_merge_base".to_string(),
        }
        .into());
    }

    if entry_ids.len() == 1 {
        // A singleton is its own base, but must still name a Store entry.
        collect_ancestors_from_frontier(backend, tree, store, entry_ids, 0, false).await?;
        return Ok(Some(entry_ids[0].clone()));
    }

    // Track all known ancestors per tip and their frontiers for continuation
    let mut ancestor_sets: Vec<HashSet<ID>> = vec![HashSet::new(); entry_ids.len()];
    let mut frontiers: Vec<Vec<ID>> = entry_ids.iter().map(|id| vec![id.clone()]).collect();
    let mut all_with_heights: Vec<(ID, i64)> = Vec::new();
    // Store roots within the queried ancestry only; collected with the existing walk query.
    let mut walked_roots: HashSet<ID> = HashSet::new();
    let trace_topology = tracing::enabled!(tracing::Level::DEBUG);
    // Common ancestors seen on the most recent intersection. The frontiers can drain
    // either because no common ancestor exists or because none of them dominates every
    // path, and the empty-base event below distinguishes the two.
    let mut common_ancestor_count = 0usize;

    loop {
        // Check if all frontiers are exhausted (reached roots without finding a usable base)
        if frontiers.iter().all(|f| f.is_empty()) {
            if trace_topology {
                tracing::debug!(
                    store = store,
                    common_ancestor_count,
                    // Each tip's ancestor membership counts, including shared entries per tip.
                    walked_entry_count = all_with_heights.len(),
                    multiple_roots = walked_roots.len() > 1,
                    "Frontiers reached the store roots with no dominating common ancestor; \
                     merging from the empty base"
                );
            }
            return Ok(None);
        }

        // Pull next batch from each non-empty frontier
        for (i, frontier) in frontiers.iter_mut().enumerate() {
            if frontier.is_empty() {
                continue;
            }

            let (ancestors, new_frontier, roots) = collect_ancestors_from_frontier(
                backend,
                tree,
                store,
                frontier,
                MERGE_BASE_DEPTH_LIMIT,
                trace_topology,
            )
            .await?;
            walked_roots.extend(roots);

            // Add to known ancestors (filtering duplicates)
            for (id, height) in ancestors {
                if ancestor_sets[i].insert(id.clone()) {
                    all_with_heights.push((id, height));
                }
            }

            // Update frontier for next batch - boundary entries are the starting points
            // Note: We don't filter against ancestor_sets because boundary entries
            // were just added to ancestors in this batch, but we need them as
            // starting points for the next batch. The SQL UNION handles deduplication.
            *frontier = new_frontier;
        }

        // Intersect to find common ancestors
        let mut common = ancestor_sets[0].clone();
        for set in &ancestor_sets[1..] {
            common.retain(|id| set.contains(id));
        }
        common_ancestor_count = common.len();

        if common.is_empty() {
            // No common ancestor yet, continue with next batch
            continue;
        }

        // Get heights for common ancestors, sorted DESC (highest first)
        let mut candidates: Vec<(ID, i64)> = all_with_heights
            .iter()
            .filter(|(id, _)| common.contains(id))
            .cloned()
            .collect();
        candidates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        candidates.dedup_by(|a, b| a.0 == b.0);

        // Find the first candidate where ALL paths from ALL entries pass through it
        for (candidate, _height) in candidates {
            let mut all_paths_pass = true;
            for entry_id in entry_ids {
                if !is_dominator_cte(backend, tree, store, entry_id, &candidate).await? {
                    all_paths_pass = false;
                    break;
                }
            }
            if all_paths_pass {
                return Ok(Some(candidate));
            }
        }

        // Found common ancestors but none were dominators, continue searching
    }
}

fn collect_ancestors_sql(frontier_len: usize) -> String {
    let start_selects: Vec<String> = (1..=frontier_len)
        .map(|i| {
            format!(
                "SELECT CAST(${} AS TEXT) AS id, CAST(0 AS BIGINT) AS depth",
                i + 2
            )
        })
        .collect();
    let starts_union = start_selects.join(" UNION ALL ");
    let step = store_parent_step("ancestors", "$2", "$1");

    // Recursive CTE that tracks depth and collects ancestors
    // We return both the ancestors and which entries are at max depth (new frontier)
    format!(
        "WITH RECURSIVE ancestors AS (
            {starts_union}
            UNION
            SELECT sp.parent_id AS id, a.depth + 1
            {step}
              AND a.depth < ${depth_param}
        )
        SELECT a.id, CASE WHEN e.tree_id = $2 THEN 1 WHEN e.id IS NOT NULL THEN 0 END,
               s.height, a.depth,
               CASE WHEN ${trace_param} = 1 AND NOT EXISTS (
                   SELECT 1 FROM store_parents sp
                   WHERE sp.child_id = a.id AND sp.store_name = $1
               ) THEN 1 ELSE 0 END AS is_root
        FROM ancestors a
        LEFT JOIN entries e ON e.id = a.id
        LEFT JOIN subtrees s ON s.entry_id = a.id AND s.store_name = $1 AND s.tree_id = $2
        ORDER BY s.height DESC",
        depth_param = frontier_len + 3,
        trace_param = frontier_len + 4
    )
}

/// Collect ancestors starting from a frontier of entries, up to a depth limit.
///
/// Returns (ancestors with heights, new frontier entries, walked store roots).
/// The new frontier contains entries at exactly `depth_limit` depth whose parents
/// were not included - these can be used to continue traversal in the next batch.
/// Root detection is part of this query and is evaluated only when tracing is enabled.
async fn collect_ancestors_from_frontier(
    backend: &SqlxBackend,
    tree: &ID,
    store: &str,
    frontier: &[ID],
    depth_limit: usize,
    trace_topology: bool,
) -> Result<(Vec<(ID, i64)>, Vec<ID>, HashSet<ID>)> {
    if frontier.is_empty() {
        return Ok((Vec::new(), Vec::new(), HashSet::new()));
    }

    let pool = backend.pool();
    let sql = collect_ancestors_sql(frontier.len());

    // SAFETY: generated fragments contain only numbered bind placeholders whose
    // positions derive from slice lengths; no values are interpolated.
    let mut query =
        sqlx::query_as::<_, (String, Option<i32>, Option<i64>, i64, i32)>(sqlx::AssertSqlSafe(sql))
            .bind(store)
            .bind(tree.to_string());
    for id in frontier {
        query = query.bind(id.to_string());
    }
    query = query
        .bind(depth_limit as i64)
        .bind(i32::from(trace_topology));

    let rows = query
        .fetch_all(pool)
        .await
        .sql_context("Failed to collect ancestors from frontier")?;

    // Separate ancestors and identify new frontier (entries at max depth with parents)
    let mut ancestors: Vec<(ID, i64)> = Vec::with_capacity(rows.len());
    let mut at_boundary: HashSet<ID> = HashSet::new();
    let mut roots: HashSet<ID> = HashSet::new();

    for (id_str, in_tree, height, depth, is_root) in rows {
        let id = ID::parse(&id_str)?;
        let height = validate_store_height(&id, tree, store, in_tree, height)?;
        if is_root != 0 {
            roots.insert(id.clone());
        }
        ancestors.push((id.clone(), height));

        // Entries at max depth are candidates for the new frontier
        if depth as usize == depth_limit {
            at_boundary.insert(id);
        }
    }

    // The new frontier is entries at the boundary that have parents not yet visited
    // For simplicity, we just return all boundary entries - the caller will filter
    // based on what's already been visited
    let new_frontier: Vec<ID> = at_boundary.into_iter().collect();

    Ok((ancestors, new_frontier, roots))
}

fn is_dominator_sql() -> String {
    let step = store_parent_step("bypass", "$4", "$3");
    format!(
        "WITH RECURSIVE bypass AS (
            SELECT CAST($1 AS TEXT) AS id

            UNION

            -- Follow parents, blocking the candidate
            SELECT sp.parent_id AS id
            {step}
              AND sp.parent_id != $2
        )
        SELECT b.id, CASE WHEN e.tree_id = $4 THEN 1 WHEN e.id IS NOT NULL THEN 0 END, s.height
        FROM bypass b
        LEFT JOIN entries e ON e.id = b.id
        LEFT JOIN subtrees s ON s.entry_id = b.id AND s.store_name = $3 AND s.tree_id = $4
        WHERE e.id IS NULL OR e.tree_id <> $4 OR s.height IS NULL OR NOT EXISTS (
            SELECT 1 FROM store_parents sp
            WHERE sp.child_id = b.id AND sp.store_name = $3
        )"
    )
}

/// Check if candidate is a dominator (all paths pass through it) using recursive CTE.
///
/// Returns true if ALL paths from entry to root pass through candidate.
/// This works by trying to reach a root while avoiding the candidate using a CTE.
async fn is_dominator_cte(
    backend: &SqlxBackend,
    tree: &ID,
    store: &str,
    entry: &ID,
    candidate: &ID,
) -> Result<bool> {
    // Trivial case: entry is the candidate
    if entry == candidate {
        return Ok(true);
    }

    let pool = backend.pool();

    // Return roots reached without crossing the candidate, and report any
    // incomplete edges rather than mistaking them for roots or dead ends.
    let sql = is_dominator_sql();
    // SAFETY: the only generated fragment is the fixed Store parent step with
    // numbered placeholders; all values remain bound.
    let rows: Vec<(String, Option<i32>, Option<i64>)> = sqlx::query_as(sqlx::AssertSqlSafe(sql))
        .bind(entry.to_string())
        .bind(candidate.to_string())
        .bind(store)
        .bind(tree.to_string())
        .fetch_all(pool)
        .await
        .sql_context("Failed to check dominator")?;

    for (id, in_tree, height) in &rows {
        validate_store_height(&ID::parse(id)?, tree, store, *in_tree, *height)?;
    }
    Ok(rows.is_empty())
}

/// Validate a Store traversal row: `in_tree` is NULL for a missing entry and
/// the height is NULL when there is no matching Store membership.
fn validate_store_height(
    id: &ID,
    tree: &ID,
    store: &str,
    in_tree: Option<i32>,
    height: Option<i64>,
) -> Result<i64> {
    let Some(in_tree) = in_tree else {
        return Err(BackendError::EntryNotFound { id: id.clone() }.into());
    };
    if in_tree == 0 {
        return Err(BackendError::EntryNotInTree {
            entry_id: id.clone(),
            tree_id: tree.clone(),
        }
        .into());
    }
    height.ok_or_else(|| {
        BackendError::EntryNotInSubtree {
            entry_id: id.clone(),
            tree_id: tree.clone(),
            subtree: store.to_string(),
        }
        .into()
    })
}

/// Validate that every ID exists and belongs to `tree`, in one batch query.
///
/// Returns `EntryNotFound` for an ID with no entry row at all, and
/// `EntryNotInTree` for one that exists under a different tree.
async fn validate_tips_in_tree(backend: &SqlxBackend, tree: &ID, tips: &[ID]) -> Result<()> {
    if tips.is_empty() {
        return Ok(());
    }

    let pool = backend.pool();

    // Build UNION ALL clause for tip IDs (works in both SQLite and PostgreSQL)
    let start_selects: Vec<String> = (1..=tips.len())
        .map(|i| format!("SELECT ${} AS id", i + 1)) // +1 because $1 is tree_id
        .collect();
    let starts_union = start_selects.join(" UNION ALL ");

    // For each tip, check: does it exist? is it in the right tree?
    // Uses CASE expressions returning 1/0 for SQLite compatibility (no native bool)
    let validation_sql = format!(
        "SELECT s.id,
                CASE WHEN e_any.id IS NOT NULL THEN 1 ELSE 0 END AS exists_at_all,
                CASE WHEN e_tree.id IS NOT NULL THEN 1 ELSE 0 END AS in_tree
         FROM ({starts_union}) AS s
         LEFT JOIN entries e_any ON e_any.id = s.id
         LEFT JOIN entries e_tree ON e_tree.id = s.id AND e_tree.tree_id = $1"
    );

    // SAFETY: `starts_union` contains only numbered bind placeholders generated
    // from `tips.len()`; tree and tip identifiers remain bind parameters.
    let mut validation_query =
        sqlx::query_as::<_, (String, i32, i32)>(sqlx::AssertSqlSafe(validation_sql))
            .bind(tree.to_string());

    for tip in tips {
        validation_query = validation_query.bind(tip.to_string());
    }

    let validation_rows = validation_query
        .fetch_all(pool)
        .await
        .sql_context("Failed to validate tips")?;

    for (tip_id_str, exists_at_all, in_tree) in &validation_rows {
        if *exists_at_all == 0 {
            return Err(BackendError::EntryNotFound {
                id: ID::parse(tip_id_str)?,
            }
            .into());
        }
        if *in_tree == 0 {
            return Err(BackendError::EntryNotInTree {
                entry_id: ID::parse(tip_id_str)?,
                tree_id: tree.clone(),
            }
            .into());
        }
    }

    Ok(())
}

/// Get entries in a tree reachable from the given tips.
///
/// Returns an error if any tip doesn't exist locally (`EntryNotFound`) or
/// belongs to a different tree (`EntryNotInTree`).
pub async fn get_tree_from_tips(
    backend: &SqlxBackend,
    tree: &ID,
    tips: &[ID],
) -> Result<Vec<Entry>> {
    if tips.is_empty() {
        return Ok(Vec::new());
    }

    let pool = backend.pool();

    #[cfg(feature = "testing")]
    backend
        .main_ancestry_walks
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // Step 1: Validate all tips
    validate_tips_in_tree(backend, tree, tips).await?;

    // Build UNION ALL clause for tip IDs (works in both SQLite and PostgreSQL)
    let start_selects: Vec<String> = (1..=tips.len())
        .map(|i| format!("SELECT ${} AS id", i + 1)) // +1 because $1 is tree_id
        .collect();
    let starts_union = start_selects.join(" UNION ALL ");

    // Step 2: Single recursive CTE query to traverse tree and fetch entries
    let sql = format!(
        "WITH RECURSIVE ancestors AS (
            -- Start from tips that are in this tree
            SELECT s.id
            FROM ({starts_union}) AS s
            JOIN entries e ON e.id = s.id AND e.tree_id = $1

            UNION

            -- Follow tree parents
            SELECT tp.parent_id AS id
            FROM ancestors a
            JOIN tree_parents tp ON tp.child_id = a.id
        )
        SELECT a.id, e.entry_cbor, e.height
        FROM ancestors a
        LEFT JOIN entries e ON e.id = a.id"
    );

    // SAFETY: `starts_union` contains only numbered bind placeholders generated
    // from `tips.len()`; entry identifiers remain bind parameters.
    let mut query =
        sqlx::query_as::<_, (String, Option<Vec<u8>>, Option<i64>)>(sqlx::AssertSqlSafe(sql))
            .bind(tree.to_string());

    for tip in tips {
        query = query.bind(tip.to_string());
    }

    let rows: Vec<(String, Option<Vec<u8>>, Option<i64>)> = query
        .fetch_all(pool)
        .await
        .sql_context("Failed to get tree entries from tips")?;

    let mut entries = Vec::with_capacity(rows.len());
    for (id, bytes, _height) in rows {
        let Some(bytes) = bytes else {
            return Err(BackendError::EntryNotFound {
                id: ID::parse(&id)?,
            }
            .into());
        };
        #[cfg(all(test, unix, feature = "sqlite", feature = "service-read-v1"))]
        super::test_loads::body(bytes.len());
        let entry: Entry =
            serde_ipld_dagcbor::from_slice(&bytes).map_err(|e| BackendError::SqlxError {
                reason: format!("CBOR deserialization failed: {e}"),
                source: None,
            })?;
        if !entry.in_tree(tree) {
            return Err(BackendError::EntryNotInTree {
                entry_id: entry.id(),
                tree_id: tree.clone(),
            }
            .into());
        }
        entries.push(entry);
    }

    sorting::sort_entries_by_height(&mut entries);

    Ok(entries)
}

fn store_at_sql(tip_count: usize) -> String {
    // Build UNION ALL clause for starting entries (works in both SQLite and PostgreSQL)
    let start_selects: Vec<String> = (1..=tip_count)
        .map(|i| format!("SELECT CAST(${} AS TEXT) AS id", i + 2)) // $1 tree, $2 store
        .collect();
    let starts_union = start_selects.join(" UNION ALL ");
    let step = store_parent_step("ancestors", "$1", "$2");

    // Keep missing tips and malformed parents in the result for validation,
    // but only expand parents of entries that belong to this Store and tree.
    format!(
        "WITH RECURSIVE ancestors AS (
            SELECT s.id
            FROM ({starts_union}) AS s
            LEFT JOIN entries e ON e.id = s.id
            LEFT JOIN subtrees st ON st.entry_id = s.id AND st.store_name = $2 AND st.tree_id = $1
            WHERE e.id IS NULL OR (e.tree_id = $1 AND st.entry_id IS NOT NULL)

            UNION

            -- Follow store parents
            SELECT sp.parent_id AS id
            {step}
        )
        SELECT a.id, CASE WHEN e.tree_id = $1 THEN 1 WHEN e.id IS NOT NULL THEN 0 END,
               st.height, CASE WHEN e.tree_id = $1 AND st.entry_id IS NOT NULL THEN e.entry_cbor END
        FROM ancestors a
        LEFT JOIN entries e ON e.id = a.id
        LEFT JOIN subtrees st ON st.entry_id = a.id AND st.store_name = $2 AND st.tree_id = $1"
    )
}

/// Get entries in a store reachable from the given tips.
///
/// Only includes entries that belong to the specified tree and store. Tips that don't
/// belong to the tree or store are ignored, but missing tips and invalid parents error.
pub async fn store_at(
    backend: &SqlxBackend,
    tree: &ID,
    store: &str,
    tips: &[ID],
) -> Result<Vec<Entry>> {
    if tips.is_empty() {
        return Ok(Vec::new());
    }

    let pool = backend.pool();
    let sql = store_at_sql(tips.len());

    // SAFETY: only numbered placeholders and the fixed Store parent step are
    // generated; tree, store, and tip values remain bind parameters.
    let mut query = sqlx::query_as::<_, (String, Option<i32>, Option<i64>, Option<Vec<u8>>)>(
        sqlx::AssertSqlSafe(sql),
    )
    .bind(tree.to_string())
    .bind(store);

    for tip in tips {
        query = query.bind(tip.to_string());
    }

    let rows = query
        .fetch_all(pool)
        .await
        .sql_context("Failed to get store entries from tips")?;

    let mut entries = Vec::with_capacity(rows.len());
    for (id, in_tree, height, bytes) in rows {
        let id = ID::parse(&id)?;
        validate_store_height(&id, tree, store, in_tree, height)?;
        let bytes = bytes.ok_or(BackendError::EntryNotFound { id })?;
        #[cfg(all(test, unix, feature = "sqlite", feature = "service-read-v1"))]
        super::test_loads::body(bytes.len());
        let entry: Entry =
            serde_ipld_dagcbor::from_slice(&bytes).map_err(|e| BackendError::SqlxError {
                reason: format!("CBOR deserialization failed: {e}"),
                source: None,
            })?;
        entries.push(entry);
    }

    sorting::sort_entries_by_store_height(store, &mut entries);

    Ok(entries)
}

/// Get parents of an entry in a store, sorted by height then ID.
///
/// Uses a single query joining store_parents with subtrees to get heights efficiently.
pub async fn get_sorted_store_parents(
    backend: &SqlxBackend,
    tree: &ID,
    entry_id: &ID,
    store: &str,
) -> Result<Vec<ID>> {
    let pool = backend.pool();

    // Only a missing child yields no rows. A known nonmember or Store root
    // has a row with no parent; a dangling edge still has its parent ID.
    let rows = sqlx::query_as::<_, (Option<String>, Option<i32>, Option<i64>)>(
        "SELECT sp.parent_id,
                CASE WHEN p.tree_id = $3 THEN 1 WHEN p.id IS NOT NULL THEN 0 END, s.height
         FROM entries e
         LEFT JOIN subtrees cs ON cs.entry_id = e.id AND cs.store_name = $2 AND cs.tree_id = $3
         LEFT JOIN store_parents sp ON sp.child_id = cs.entry_id AND sp.store_name = $2
                                   AND e.tree_id = $3
         LEFT JOIN entries p ON p.id = sp.parent_id
         LEFT JOIN subtrees s ON s.entry_id = sp.parent_id AND s.store_name = $2 AND s.tree_id = $3
         WHERE e.id = $1",
    )
    .bind(entry_id.to_string())
    .bind(store)
    .bind(tree.to_string())
    .fetch_all(pool)
    .await
    .sql_context("Failed to get sorted store parents")?;

    if rows.is_empty() {
        return Err(BackendError::EntryNotFound {
            id: entry_id.clone(),
        }
        .into());
    }
    let mut parents = Vec::with_capacity(rows.len());
    for (parent, in_tree, height) in rows {
        if let Some(id) = parent {
            let id = ID::parse(&id)?;
            let height = validate_store_height(&id, tree, store, in_tree, height)?;
            parents.push((id, height));
        }
    }

    sorting::sort_ids_by_height(&mut parents);

    Ok(parents.into_iter().map(|(id, _)| id).collect())
}

fn get_path_sql(to_count: usize) -> String {
    // Build UNION ALL clause for starting entries (works in both SQLite and PostgreSQL)
    let start_selects: Vec<String> = (1..=to_count)
        .map(|i| format!("SELECT CAST(${} AS TEXT) AS id", i + 3)) // $1 tree, $2 store, $3 from_id
        .collect();
    let starts_union = start_selects.join(" UNION ALL ");
    let step = store_parent_step("path_entries", "$1", "$2");

    // Stop expanding at the exclusive boundary, but validate it if reached.
    // Without a base the traversal runs to the Store roots.
    format!(
        "WITH RECURSIVE path_entries AS (
            {starts_union}

            UNION

            -- Follow parents back, stopping at from_id
            SELECT sp.parent_id AS id
            {step}
              AND (CAST($3 AS TEXT) IS NULL OR a.id <> $3)
        )
        SELECT p.id, CASE WHEN e.tree_id = $1 THEN 1 WHEN e.id IS NOT NULL THEN 0 END, s.height
        FROM path_entries p
        LEFT JOIN entries e ON e.id = p.id
        LEFT JOIN subtrees s ON s.entry_id = p.id AND s.store_name = $2 AND s.tree_id = $1"
    )
}

/// Get all entries between from_id and to_ids in a store.
///
/// This correctly handles diamond patterns by finding ALL entries reachable
/// from to_ids by following parents back to from_id.
///
/// Uses a recursive CTE for efficient single-query traversal.
pub async fn get_path_from_to(
    backend: &SqlxBackend,
    tree: &ID,
    store: &str,
    from_id: Option<&ID>,
    to_ids: &[ID],
) -> Result<Vec<ID>> {
    if to_ids.is_empty() {
        return Ok(Vec::new());
    }

    let pool = backend.pool();
    let sql = get_path_sql(to_ids.len());

    // SAFETY: only numbered placeholders and the fixed Store parent step are
    // generated; all values remain bound.
    let mut query =
        sqlx::query_as::<_, (String, Option<i32>, Option<i64>)>(sqlx::AssertSqlSafe(sql))
            .bind(tree.to_string())
            .bind(store)
            .bind(from_id.map(ToString::to_string));

    for to_id in to_ids {
        query = query.bind(to_id.to_string());
    }

    let rows = query
        .fetch_all(pool)
        .await
        .sql_context("Failed to get path from to")?;

    let mut path = Vec::with_capacity(rows.len());
    for (id, in_tree, height) in rows {
        let id = ID::parse(&id)?;
        let height = validate_store_height(&id, tree, store, in_tree, height)?;
        if Some(&id) != from_id {
            path.push((id, height));
        }
    }

    sorting::sort_ids_by_height(&mut path);

    Ok(path.into_iter().map(|(id, _)| id).collect())
}

#[cfg(test)]
async fn concurrent_snapshot_test_backend() -> std::sync::Arc<SqlxBackend> {
    #[cfg(feature = "postgres")]
    if std::env::var("TEST_BACKEND").as_deref() == Ok("postgres") {
        let url = std::env::var("TEST_POSTGRES_URL").expect("Postgres test URL is required");
        return std::sync::Arc::new(SqlxBackend::connect_postgres_isolated(&url).await.unwrap());
    }
    std::sync::Arc::new(SqlxBackend::sqlite_in_memory().await.unwrap())
}

#[cfg(test)]
mod snapshot_race_tests {
    use super::*;
    use crate::backend::{BackendImpl, VerificationStatus};
    use std::sync::Arc;

    #[tokio::test]
    async fn fixed_parent_store_snapshot_ignores_concurrent_live_write() {
        let backend = concurrent_snapshot_test_backend().await;
        let root = Entry::root_builder()
            .set_subtree_data("race_store", b"root")
            .build()
            .unwrap();
        let root_id = root.id();
        backend.put(root).await.unwrap();
        backend
            .update_verification_status(&root_id, VerificationStatus::Verified)
            .await
            .unwrap();

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
        *SNAPSHOT_PAUSE.get_or_init(Default::default).lock().unwrap() =
            Some((root_id.clone(), (entered_tx, resume_rx)));

        let reader_backend = Arc::clone(&backend);
        let reader_root = root_id.clone();
        let read_task = tokio::spawn(async move {
            store_snapshot_at(
                &reader_backend,
                &reader_root,
                "race_store",
                std::slice::from_ref(&reader_root),
            )
            .await
        });
        entered_rx.await.unwrap();

        let child = Entry::builder(root_id.clone())
            .add_parent(root_id.clone())
            .set_subtree_data("race_store", b"child")
            .add_subtree_parent("race_store", root_id.clone())
            .build()
            .unwrap();
        let child_id = child.id();
        backend.put(child).await.unwrap();
        backend
            .update_verification_status(&child_id, VerificationStatus::Verified)
            .await
            .unwrap();
        resume_tx.send(()).unwrap();

        assert_eq!(read_task.await.unwrap().unwrap(), vec![root_id]);
    }
}

#[cfg(test)]
mod atomic_tips_tests {
    use super::*;
    use crate::backend::{BackendImpl, VerificationStatus};
    use std::sync::Arc;

    #[tokio::test]
    async fn current_tips_query_returns_its_own_snapshot_after_concurrent_write() {
        check_current_cut(false).await;
        check_current_cut(true).await;
    }

    async fn check_current_cut(verified: bool) {
        let backend = concurrent_snapshot_test_backend().await;
        let store = "post_query_race";
        let root = Entry::root_builder()
            .set_subtree_data(store, b"post_root")
            .build()
            .unwrap();
        let root_id = root.id();
        backend.put(root).await.unwrap();
        if verified {
            backend
                .update_verification_status(&root_id, VerificationStatus::Verified)
                .await
                .unwrap();
        }

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
        *AFTER_TIPS_PAUSE
            .get_or_init(Default::default)
            .lock()
            .unwrap() = Some((root_id.clone(), (entered_tx, resume_rx)));
        let reader_backend = Arc::clone(&backend);
        let reader_root = root_id.clone();
        let read_task = tokio::spawn(async move {
            store_snapshot_at(
                &reader_backend,
                &reader_root,
                store,
                std::slice::from_ref(&reader_root),
            )
            .await
        });
        entered_rx.await.unwrap();

        let child = Entry::builder(root_id.clone())
            .add_parent(root_id.clone())
            .set_subtree_data(store, b"post_child")
            .add_subtree_parent(store, root_id.clone())
            .build()
            .unwrap();
        let child_id = child.id();
        backend.put(child).await.unwrap();
        if verified {
            backend
                .update_verification_status(&child_id, VerificationStatus::Verified)
                .await
                .unwrap();
        }
        resume_tx.send(()).unwrap();

        assert_eq!(read_task.await.unwrap().unwrap(), vec![root_id.clone()]);
        assert_eq!(
            store_snapshot(&backend, &root_id, store).await.unwrap(),
            vec![child_id]
        );
    }
}

#[cfg(test)]
mod plan_tests {
    use super::*;

    /// SQLite query plan rows as `(id, parent, detail)`.
    async fn sqlite_plan(sql: String, params: usize) -> Vec<(i64, i64, String)> {
        let backend = SqlxBackend::sqlite_in_memory().await.unwrap();
        // SAFETY: a fixed EXPLAIN prefix over production SQL with numbered binds.
        let sql = format!("EXPLAIN QUERY PLAN {sql}");
        let mut query = sqlx::query_as::<_, (i64, i64, i64, String)>(sqlx::AssertSqlSafe(sql));
        for _ in 0..params {
            query = query.bind(Option::<String>::None);
        }
        let rows = query.fetch_all(backend.pool()).await.unwrap();
        rows.into_iter()
            .map(|(id, parent, _, d)| (id, parent, d))
            .collect()
    }

    /// The fresh databases SQLite traversals run on have no `ANALYZE`
    /// statistics. Every traversal must start each step from the entries it
    /// reached and must never search an index by Store name alone, which would
    /// visit the matching rows of every tree.
    #[tokio::test]
    async fn sqlite_traversals_probe_by_entry_without_statistics() {
        let proof = sqlite_plan(verified_store_tips_sql(2), 5).await;
        assert!(
            proof
                .iter()
                .any(|(_, _, d)| d.starts_with("SEARCH p ")
                    && d.contains("tree_id=? AND entry_id=?")),
            "{proof:#?}"
        );
        assert!(
            proof
                .iter()
                .any(|(_, _, d)| d.starts_with("SEARCH e ") && d.contains("(id=?)")),
            "{proof:#?}"
        );
        let queries = [
            ("store_snapshot_at", store_snapshot_at_sql(2), 4),
            ("collect_ancestors", collect_ancestors_sql(2), 6),
            ("is_dominator", is_dominator_sql(), 4),
            ("store_at", store_at_sql(2), 4),
            ("get_path", get_path_sql(2), 5),
        ];
        for (name, sql, params) in queries {
            let plan = sqlite_plan(sql, params).await;
            for (_, _, detail) in &plan {
                assert!(
                    !detail.contains("(store_name=?)"),
                    "{name} searches by Store name alone: {plan:#?}"
                );
            }
            for (step, _, _) in plan.iter().filter(|(_, _, d)| d == "RECURSIVE STEP") {
                let first = plan.iter().find(|(_, parent, _)| parent == step);
                assert!(
                    first.is_some_and(|(_, _, d)| d.starts_with("SCAN ")),
                    "{name} recursive step does not start from reached entries: {plan:#?}"
                );
            }
        }
    }
}
