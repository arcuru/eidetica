//! Local decisions share a CAS generation with every trust reset. Neither
//! legacy demotion nor a reset may leave decisions transitively depending on
//! an older source tree's trust generation.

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
            old.extend(entry.clone());
            old
        } else {
            entry.clone()
        };
        if !old_accepted && entry.shared == Decision::Accepted {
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
    Ok(())
}

pub(super) async fn invalidate(tx: &mut sqlx::Transaction<'_, sqlx::Any>) -> Result<()> {
    sqlx::query("UPDATE scoped_generation SET generation = generation + 1 WHERE singleton = 1")
        .execute(&mut **tx)
        .await
        .sql_context("Advance scoped trust generation")?;
    // A previous shared cut may have removed a live grant. Dropping its
    // proof must not let a stale legacy prefix grant that access again.
    sqlx::query(
        "INSERT INTO scoped_required_tips (tree_id, entry_id)
                 SELECT tree_id, entry_id FROM scoped_shared_tips WHERE TRUE
                 ON CONFLICT (tree_id, entry_id) DO NOTHING",
    )
    .execute(&mut **tx)
    .await
    .sql_context("Retain shared authority rebuild requirements")?;
    sqlx::query("DELETE FROM scoped_shared_tips")
        .execute(&mut **tx)
        .await
        .sql_context("Discard shared authority tips")?;
    sqlx::query("DELETE FROM scoped_decisions")
        .execute(&mut **tx)
        .await
        .sql_context("Discard scoped decisions")?;
    Ok(())
}
