//! Local decisions share a CAS generation with every trust reset. Neither
//! legacy demotion nor a reset may leave decisions transitively depending on
//! an older source tree's trust generation.

use std::collections::{BTreeMap, BTreeSet};

use futures_util::TryStreamExt;

use super::{SqlxBackend, SqlxResultExt};
use crate::{
    ID, Result, Snapshot,
    database::scoped::{Decision, ScopedEntry, ScopedError},
};

pub(super) async fn generation(backend: &SqlxBackend) -> Result<i64> {
    sqlx::query_scalar("SELECT generation FROM scoped_generation WHERE singleton = 1")
        .fetch_one(backend.pool())
        .await
        .sql_context("Failed to read scoped trust generation")
}

pub(super) async fn snapshot(
    backend: &SqlxBackend,
    tree: &ID,
    generation: i64,
    required: bool,
) -> Result<Snapshot> {
    let query = if required {
        "SELECT g.generation, t.entry_id FROM scoped_generation g
         LEFT JOIN scoped_required_tips t ON t.tree_id = $1 WHERE g.singleton = 1"
    } else {
        "SELECT g.generation, t.entry_id FROM scoped_generation g
         LEFT JOIN scoped_shared_tips t ON t.tree_id = $1 WHERE g.singleton = 1"
    };
    let rows: Vec<(i64, Option<String>)> = sqlx::query_as(query)
        .bind(tree.to_string())
        .fetch_all(backend.pool())
        .await
        .sql_context("Read retained shared authority tips")?;
    if rows.first().map(|row| row.0) != Some(generation) {
        return Err(ScopedError::StaleView.into());
    }
    Ok(Snapshot::new(
        rows.iter()
            .filter_map(|row| row.1.as_deref())
            .map(ID::parse)
            .collect::<Result<_>>()?,
    ))
}

pub(super) async fn decision(
    backend: &SqlxBackend,
    id: &ID,
    generation: i64,
) -> Result<Option<ScopedEntry>> {
    let (actual, decision): (i64, Option<String>) = sqlx::query_as(
        "SELECT g.generation, d.decision FROM scoped_generation g
         LEFT JOIN scoped_decisions d ON d.entry_id = $1 WHERE g.singleton = 1",
    )
    .bind(id.to_string())
    .fetch_one(backend.pool())
    .await
    .sql_context("Failed to read scoped decision")?;
    if actual != generation {
        return Err(ScopedError::StaleView.into());
    }
    Ok(decision.as_deref().map(serde_json::from_str).transpose()?)
}

pub(super) async fn publish(
    backend: &SqlxBackend,
    generation: i64,
    entries: &[(ID, ScopedEntry)],
) -> Result<()> {
    let mut tx = backend
        .pool()
        .begin()
        .await
        .sql_context("Begin scoped publication")?;
    lock_generation(&mut tx, generation).await?;
    write_decisions(&mut tx, entries).await?;
    tx.commit().await.sql_context("Commit scoped decisions")
}

pub(super) async fn lock_generation(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    generation: i64,
) -> Result<()> {
    // Acquire the writer boundary before reading or writing decisions, on
    // both engines. No borrowed authorization proof can cross this CAS.
    let locked = sqlx::query(
        "UPDATE scoped_generation SET generation = generation WHERE singleton = 1 AND generation = $1",
    )
    .bind(generation)
    .execute(&mut **tx)
    .await
    .sql_context("Lock scoped publication")?;
    if locked.rows_affected() != 1 {
        return Err(ScopedError::StaleView.into());
    }
    Ok(())
}

pub(super) async fn write_decisions(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    entries: &[(ID, ScopedEntry)],
) -> Result<()> {
    let mut removed: BTreeMap<String, BTreeSet<ID>> = BTreeMap::new();
    for (id, entry) in entries {
        let previous: Option<String> =
            sqlx::query_scalar("SELECT decision FROM scoped_decisions WHERE entry_id = $1")
                .bind(id.to_string())
                .fetch_optional(&mut **tx)
                .await
                .sql_context("Read latest scoped decision")?;
        let previous: Option<ScopedEntry> =
            previous.as_deref().map(serde_json::from_str).transpose()?;
        let old_accepted = previous
            .as_ref()
            .is_some_and(|old| old.shared == Decision::Accepted);
        let entry = if let Some(mut old) = previous {
            let sources = old.sources.clone();
            old.extend(entry.clone());
            if !sources.is_subset(&old.sources) {
                let tree: String = sqlx::query_scalar("SELECT tree_id FROM entries WHERE id = $1")
                    .bind(id.to_string())
                    .fetch_one(&mut **tx)
                    .await
                    .sql_context("Read scoped dependent tree")?;
                removed
                    .entry(tree)
                    .or_default()
                    .extend(sources.difference(&old.sources).cloned());
            }
            old
        } else {
            entry.clone()
        };
        for source in &entry.sources {
            sqlx::query(
                "INSERT INTO scoped_dependencies (source_tree, dependent_tree)
                         SELECT $1, tree_id FROM entries WHERE id = $2
                         ON CONFLICT (source_tree, dependent_tree) DO NOTHING",
            )
            .bind(source.to_string())
            .bind(id.to_string())
            .execute(&mut **tx)
            .await
            .sql_context("Record scoped proof dependency")?;
        }
        if !old_accepted && entry.shared == Decision::Accepted {
            sqlx::query("DELETE FROM scoped_required_tips WHERE tree_id = (SELECT tree_id FROM entries WHERE id = $1) AND entry_id = $1")
                .bind(id.to_string()).execute(&mut **tx).await.sql_context("Discharge rebuilt shared tip")?;
            sqlx::query("DELETE FROM scoped_shared_tips WHERE entry_id IN (SELECT parent_id FROM tree_parents WHERE child_id = $1)")
                .bind(id.to_string()).execute(&mut **tx).await.sql_context("Retire accepted shared parent tips")?;
            sqlx::query("INSERT INTO scoped_shared_tips (tree_id, entry_id) SELECT tree_id, id FROM entries WHERE id = $1")
                .bind(id.to_string()).execute(&mut **tx).await.sql_context("Publish accepted shared tip")?;
        }
        sqlx::query(
            "INSERT INTO scoped_decisions (entry_id, decision) VALUES ($1, $2)
             ON CONFLICT (entry_id) DO UPDATE SET decision = excluded.decision",
        )
        .bind(id.to_string())
        .bind(serde_json::to_string(&entry)?)
        .execute(&mut **tx)
        .await
        .sql_context("Write scoped verification decision")?;
    }
    // Edges belong to the tree, not the replaced decision. Scan each
    // affected tree once against the final batch, under the generation lock.
    for (tree, mut sources) in removed {
        let mut rows = sqlx::query_scalar::<_, String>(
            "SELECT d.decision FROM scoped_decisions d JOIN entries e ON e.id = d.entry_id
             WHERE e.tree_id = $1",
        )
        .bind(&tree)
        .fetch(&mut **tx);
        while let Some(row) = rows
            .try_next()
            .await
            .sql_context("Read scoped proof dependencies")?
        {
            let decision: ScopedEntry = serde_json::from_str(&row)?;
            for source in &decision.sources {
                sources.remove(source);
            }
            if sources.is_empty() {
                break;
            }
        }
        drop(rows);
        for source in sources {
            sqlx::query(
                "DELETE FROM scoped_dependencies WHERE source_tree = $1 AND dependent_tree = $2",
            )
            .bind(source.to_string())
            .bind(&tree)
            .execute(&mut **tx)
            .await
            .sql_context("Remove obsolete scoped proof dependency")?;
        }
    }
    Ok(())
}

pub(super) async fn invalidate(
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    source: Option<&ID>,
) -> Result<()> {
    sqlx::query("UPDATE scoped_generation SET generation = generation + 1 WHERE singleton = 1")
        .execute(&mut **tx)
        .await
        .sql_context("Advance scoped trust generation")?;
    // A previous shared cut may have removed a live grant. Dropping its
    // proof must not let a stale legacy prefix grant that access again.
    // UNION (not ALL) terminates even with mutual historical delegation.
    // Resolve the entire closure before removing any of its edges.
    let trees: Vec<String> = if let Some(source) = source {
        sqlx::query_scalar(
            "WITH RECURSIVE affected(tree_id) AS (
            SELECT CAST($1 AS TEXT) UNION
            SELECT d.dependent_tree FROM scoped_dependencies d
            JOIN affected a ON d.source_tree = a.tree_id
        ) SELECT tree_id FROM affected",
        )
        .bind(source.to_string())
        .fetch_all(&mut **tx)
        .await
        .sql_context("Resolve scoped proof dependents")?
    } else {
        sqlx::query_scalar(
            "SELECT DISTINCT e.tree_id FROM entries e JOIN scoped_decisions d ON e.id = d.entry_id",
        )
        .fetch_all(&mut **tx)
        .await
        .sql_context("List scoped trees for reset")?
    };
    for tree in trees {
        for statement in [
            // A future proof of an outstanding tip already entails every
            // ancestor. A reset during prefix rebuild adds no redundant debt.
            "WITH RECURSIVE covered(id) AS (
                SELECT entry_id FROM scoped_required_tips WHERE tree_id = $1
                UNION SELECT p.parent_id FROM tree_parents p JOIN covered c ON p.child_id = c.id
             ) INSERT INTO scoped_required_tips (tree_id, entry_id)
             SELECT tree_id, entry_id FROM scoped_shared_tips WHERE tree_id = $1
             AND entry_id NOT IN (SELECT id FROM covered)",
            "DELETE FROM scoped_shared_tips WHERE tree_id = $1",
            "DELETE FROM scoped_decisions WHERE entry_id IN (SELECT id FROM entries WHERE tree_id = $1)",
            "DELETE FROM scoped_dependencies WHERE dependent_tree = $1",
        ] {
            sqlx::query(statement)
                .bind(&tree)
                .execute(&mut **tx)
                .await
                .sql_context("Invalidate scoped authority evidence")?;
        }
    }
    Ok(())
}
