//! Derived nearest INDEX contributors in verified main ancestry, not Store edges.

use std::collections::{BTreeSet, HashMap};

use sqlx::{Any, Executor, Transaction};

use super::{SqlxBackend, SqlxResultExt, verified};
use crate::{
    Result,
    backend::{VerificationStatus, errors::BackendError},
    constants::INDEX,
    entry::{Entry, ID},
};

struct Summary {
    has_index: bool,
    nearest: BTreeSet<ID>,
}

impl Summary {
    fn contribute(&self, id: &ID, target: &mut BTreeSet<ID>) {
        if self.has_index {
            target.insert(id.clone());
        } else {
            target.extend(self.nearest.iter().cloned());
        }
    }
}

pub(super) async fn get(backend: &SqlxBackend, tree: &ID, id: &ID) -> Result<Option<Vec<ID>>> {
    Ok(load(backend.pool(), tree, id)
        .await?
        .map(|summary| summary.nearest.into_iter().collect()))
}

// Read status and summary in one statement, so a concurrent demotion cannot
// produce a verdict from one committed view and ancestry from another.
async fn load<'e>(
    executor: impl Executor<'e, Database = Any>,
    tree: &ID,
    id: &ID,
) -> Result<Option<Summary>> {
    let row: Option<(i64, Vec<u8>)> = sqlx::query_as(
        "SELECT p.has_index, p.nearest_parents
         FROM verified_index_parents p JOIN entries e ON e.id = p.entry_id AND e.tree_id = p.tree_id
         WHERE p.tree_id = $1 AND p.entry_id = $2 AND e.verification_status = $3",
    )
    .bind(tree.to_string())
    .bind(id.to_string())
    .bind(VerificationStatus::Verified.as_db_int())
    .fetch_optional(executor)
    .await
    .sql_context("Failed to read verified INDEX ancestry")?;
    let Some((has_index, bytes)) = row else {
        return Ok(None);
    };
    let nearest: BTreeSet<ID> =
        serde_ipld_dagcbor::from_slice(&bytes).map_err(|error| BackendError::SqlxError {
            reason: format!("Invalid verified INDEX ancestry: {error}"),
            source: None,
        })?;
    if !matches!(has_index, 0 | 1) || nearest.contains(id) || nearest.iter().any(ID::is_empty) {
        return Err(BackendError::StateInconsistency {
            reason: format!("Invalid verified INDEX ancestry for {id}"),
        }
        .into());
    }
    Ok(Some(Summary {
        has_index: has_index == 1,
        nearest,
    }))
}

pub(super) async fn promote(
    tx: &mut Transaction<'_, Any>,
    tree: &ID,
    id: &ID,
    entry: &Entry,
    parents: &[ID],
) -> Result<()> {
    if entry.is_root() != (id == tree) {
        return Err(BackendError::EntryValidationFailed {
            entry_id: id.clone(),
            reason: "entry does not terminate at its declared tree root".into(),
        }
        .into());
    }
    let mut summary = Summary {
        has_index: entry.data(INDEX).is_ok(),
        nearest: BTreeSet::new(),
    };
    for parent in parents {
        let Some(parent_summary) = load(&mut **tx, tree, parent).await? else {
            return Err(BackendError::EntryValidationFailed {
                entry_id: id.clone(),
                reason: format!(
                    "parent {parent} must be Verified in the same tree with complete INDEX ancestry"
                ),
            }
            .into());
        };
        parent_summary.contribute(parent, &mut summary.nearest);
    }
    insert(tx, tree, id, &summary).await
}

async fn insert(
    tx: &mut Transaction<'_, Any>,
    tree: &ID,
    id: &ID,
    summary: &Summary,
) -> Result<()> {
    let bytes =
        serde_ipld_dagcbor::to_vec(&summary.nearest).map_err(|error| BackendError::SqlxError {
            reason: format!("Failed to encode verified INDEX ancestry: {error}"),
            source: None,
        })?;
    sqlx::query(
        "INSERT INTO verified_index_parents (tree_id, entry_id, has_index, nearest_parents)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(tree.to_string())
    .bind(id.to_string())
    .bind(i64::from(summary.has_index))
    .bind(bytes)
    .execute(&mut **tx)
    .await
    .sql_context("Failed to persist verified INDEX ancestry")?;
    Ok(())
}

/// Rebuild from immutable main edges, never stored heights or Store edges.
/// Only the actual root seeds this walk; a vertex is ready only when all its
/// parents were processed. A gap leaves the affected region without rows.
pub(super) async fn rebuild_in_tx<'a>(
    tx: &mut Transaction<'_, Any>,
    tree: &ID,
    verified_entries: impl Iterator<Item = &'a Entry>,
) -> Result<()> {
    sqlx::query("DELETE FROM verified_index_parents WHERE tree_id = $1")
        .bind(tree.to_string())
        .execute(&mut **tx)
        .await
        .sql_context("Failed to clear verified INDEX ancestry for repair")?;

    let mut children: HashMap<ID, Vec<ID>> = HashMap::new();
    let mut pending = HashMap::new();
    let mut ready = Vec::new();
    for entry in verified_entries {
        let id = entry.id();
        let parents = entry.parents()?;
        let count = parents.len();
        for parent in parents {
            children.entry(parent).or_default().push(id.clone());
        }
        if &id == tree && entry.is_root() {
            ready.push(id.clone());
        }
        pending.insert(
            id,
            (
                count,
                Summary {
                    has_index: entry.data(INDEX).is_ok(),
                    nearest: BTreeSet::new(),
                },
            ),
        );
    }
    while let Some(id) = ready.pop() {
        let (_, summary) = pending.remove(&id).expect("ready entry is pending");
        insert(tx, tree, &id, &summary).await?;
        for child in children.remove(&id).into_iter().flatten() {
            let (remaining, accumulated) = pending.get_mut(&child).expect("child is pending");
            summary.contribute(&id, &mut accumulated.nearest);
            *remaining -= 1;
            if *remaining == 0 {
                ready.push(child);
            }
        }
    }
    Ok(())
}

pub(super) async fn migrate_in_tx(
    tx: &mut Transaction<'_, Any>,
    repair_legacy: bool,
) -> Result<()> {
    let trees: Vec<(String,)> = sqlx::query_as("SELECT DISTINCT tree_id FROM entries")
        .fetch_all(&mut **tx)
        .await
        .sql_context("Failed to list migration trees")?;
    for (tree,) in trees {
        let tree = ID::parse(&tree)?;
        // v0 predates verification closure and already requires trust repair.
        // For later formats this is a derived-only backfill, not a trust reset.
        if repair_legacy {
            verified::repair_in_tx(tx, &tree).await?;
            continue;
        }
        let rows: Vec<(String, Vec<u8>)> = sqlx::query_as(
            "SELECT id, entry_cbor FROM entries WHERE tree_id = $1 AND verification_status = $2",
        )
        .bind(tree.to_string())
        .bind(VerificationStatus::Verified.as_db_int())
        .fetch_all(&mut **tx)
        .await
        .sql_context("Failed to load verified entries for backfill")?;
        let entries = rows
            .into_iter()
            .map(|(id, bytes)| verified::decode_entry(&ID::parse(&id)?, &tree, &bytes))
            .collect::<Result<Vec<_>>>()?;
        rebuild_in_tx(tx, &tree, entries.iter()).await?;
    }
    Ok(())
}
