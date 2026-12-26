//! SQL schema definitions and migrations.
//!
//! This module contains the database schema used by SQL backends.
//! The schema is designed to be portable between SQLite and Postgres.
//!
//! Mainline v0 migrates directly to v10 in one transaction. v6 rebuilds raw
//! tips from the existing tree and Store edges; v7 backfills verified INDEX
//! ancestry; v9 backfills the verified Store frontier; v10 adds blob storage.
//! Versions 1 and 8 were unsupported drafts and are refused before schema
//! writes. Ordinary opens do not reconstruct history.

use crate::Result;
use crate::backend::errors::BackendError;
use crate::entry::ID;

use super::{SqlxBackend, SqlxResultExt};

#[cfg(test)]
mod tests;

/// Internal SQL format revision counter, independent of release versions and
/// the InMemory persistence counter. Increment for changes requiring migration,
/// with an explicit forward path from each supported stored format.
pub const SCHEMA_VERSION: i64 = 10;

pub(super) const CREATE_STORE_STATE_TABLES: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS store_state_namespaces (
        namespace_id TEXT PRIMARY KEY NOT NULL,
        database_id TEXT NOT NULL,
        store_name TEXT NOT NULL,
        lifecycle BIGINT NOT NULL,
        status BIGINT NOT NULL,
        scope_user_uuid TEXT NOT NULL,
        projection_name TEXT NOT NULL,
        projection_version BIGINT NOT NULL,
        source_key BYTEA NOT NULL,
        created_revision BIGINT,
        -- Total record bytes (key plus value) of the published namespace.
        -- Computed atomically in the publish transaction; bounds the cache
        -- by bytes without scanning records on every eviction check.
        size_bytes BIGINT NOT NULL DEFAULT 0,
        -- Last-access tick for durable approximate LRU. Assigned from a
        -- per-backend monotonic clock, touched in memory on every hit and
        -- flushed in batches (never one write per hit). A crash loses only
        -- recent recency metadata, never cached values. Rows predating this
        -- column read as 0 and sort as coldest.
        last_access_tick BIGINT NOT NULL DEFAULT 0,
        UNIQUE (database_id, store_name, lifecycle, status, scope_user_uuid,
                projection_name, projection_version, source_key)
    )",
    "CREATE TABLE IF NOT EXISTS store_state_records (
        namespace_id TEXT NOT NULL,
        record_key BYTEA NOT NULL,
        record_value BYTEA,
        PRIMARY KEY (namespace_id, record_key),
        -- Dropping a namespace drops its records. SQLite enforces this because
        -- sqlx sets `PRAGMA foreign_keys = ON` on every connection it opens;
        -- it is off in a bare sqlite3 session, which makes this look inert.
        FOREIGN KEY (namespace_id) REFERENCES store_state_namespaces(namespace_id)
            ON DELETE CASCADE
    )",
];

/// SQL statements to create the schema tables.
///
/// Each statement uses portable SQL that works on both SQLite and PostgreSQL.
pub const CREATE_TABLES: &[&str] = &[
    // Schema version tracking
    // BIGINT (64-bit) used for portability between SQLite and PostgreSQL
    "CREATE TABLE IF NOT EXISTS schema_version (
        version BIGINT PRIMARY KEY
    )",
    // Core entry storage
    // Entries are content-addressable via hash of entry content
    "CREATE TABLE IF NOT EXISTS entries (
        id TEXT PRIMARY KEY NOT NULL,
        tree_id TEXT NOT NULL,
        is_root BIGINT NOT NULL DEFAULT 0,
        verification_status BIGINT NOT NULL DEFAULT 0,
        height BIGINT NOT NULL DEFAULT 0,
        entry_cbor BYTEA NOT NULL
    )",
    // Tree parent relationships (main tree DAG edges)
    // Each entry can have multiple parents for merge commits
    "CREATE TABLE IF NOT EXISTS tree_parents (
        child_id TEXT NOT NULL,
        parent_id TEXT NOT NULL,
        PRIMARY KEY (child_id, parent_id)
    )",
    // Subtrees - denormalized subtree data for efficient queries
    // Replaces store_memberships with additional columns for height and data.
    // `data` is the opaque payload bytes for each store (format chosen by the store).
    "CREATE TABLE IF NOT EXISTS subtrees (
        tree_id TEXT NOT NULL,
        entry_id TEXT NOT NULL,
        store_name TEXT NOT NULL,
        height BIGINT NOT NULL,
        data BLOB,
        PRIMARY KEY (entry_id, store_name)
    )",
    // Store parent relationships (per-store DAG edges)
    // Parents within a specific store context
    "CREATE TABLE IF NOT EXISTS store_parents (
        child_id TEXT NOT NULL,
        parent_id TEXT NOT NULL,
        store_name TEXT NOT NULL,
        PRIMARY KEY (child_id, parent_id, store_name)
    )",
    // Tips cache - maintained incrementally
    // Tips are entries with no children in their tree/store context
    // store_name uses empty string for tree-level tips (PostgreSQL disallows NULL in PK)
    "CREATE TABLE IF NOT EXISTS tips (
        entry_id TEXT NOT NULL,
        tree_id TEXT NOT NULL,
        store_name TEXT NOT NULL DEFAULT '',
        PRIMARY KEY (entry_id, tree_id, store_name)
    )",
    // Only frontier-width verification state; statuses prove interior membership.
    "CREATE TABLE IF NOT EXISTS verified_tips (
        tree_id TEXT NOT NULL,
        entry_id TEXT NOT NULL,
        PRIMARY KEY (tree_id, entry_id)
    )",
    // One frontier per Store, without pending or failed children consuming tips.
    "CREATE TABLE IF NOT EXISTS verified_store_tips (
        tree_id TEXT NOT NULL,
        store_name TEXT NOT NULL,
        entry_id TEXT NOT NULL,
        PRIMARY KEY (tree_id, store_name, entry_id)
    )",
    // One complete summary per admitted entry, including empty parent sets.
    "CREATE TABLE IF NOT EXISTS verified_index_parents (
        tree_id TEXT NOT NULL,
        entry_id TEXT NOT NULL,
        has_index BIGINT NOT NULL CHECK (has_index IN (0, 1)),
        nearest_parents BYTEA NOT NULL,
        PRIMARY KEY (tree_id, entry_id)
    )",
    // Selected Unverified/Verified vertices, independent of ancestor closure.
    "CREATE TABLE IF NOT EXISTS non_failed_tips (
        tree_id TEXT NOT NULL,
        entry_id TEXT NOT NULL,
        PRIMARY KEY (tree_id, entry_id)
    )",
    // Instance metadata (singleton row pattern)
    // Contains device key and system database IDs.
    // Uses singleton=1 constraint to ensure only one row exists.
    "CREATE TABLE IF NOT EXISTS instance_metadata (
        singleton BIGINT PRIMARY KEY DEFAULT 1 CHECK (singleton = 1),
        data TEXT NOT NULL
    )",
    // Local credential and operational records are not Entry/Store data.
    "CREATE TABLE IF NOT EXISTS local_accounts (
        name TEXT PRIMARY KEY NOT NULL,
        data BYTEA NOT NULL
    )",
    // Instance secrets (singleton row pattern)
    // Contains device signing key. Stored separately from metadata.
    "CREATE TABLE IF NOT EXISTS instance_secrets (
        singleton BIGINT PRIMARY KEY DEFAULT 1 CHECK (singleton = 1),
        data TEXT NOT NULL
    )",
    // Content-addressed blob storage (durable, out-of-band from the entry DAG).
    //
    // A blob is keyed by `cid` (the raw-codec `0x55` BLAKE3 CIDv1 of its
    // bytes), giving dedup within a database. `size` caches the byte length so
    // callers don't have to materialize the blob to learn how big it is.
    // Inline rows store the payload in `data`. Disk rows use a unique `file_id`
    // and store its 16 UUID bytes in `data` as an independent witness. The CID
    // alone cannot establish file ownership when databases share a directory.
    //
    // `last_accessed` (epoch ms) drives LRU eviction in `gc_blobs`. It is
    // stamped on Instance puts and successful reads. Blob bytes are removed
    // only by an explicit GC pass, and even then
    // only when it is not pinned (see `blob_pins`). This column is part of the
    // v10 additive blob tables; earlier supported layouts gain them atomically.
    //
    // `outboard` holds the pre-order bao hash tree — the interior BLAKE3
    // nodes, ~0.4% of `size` at the 16 KiB block size. Persisting it means a
    // verified range *serve* reads only the requested window of `data` (via a
    // ranged read) plus this small sidecar, instead of whole-loading and
    // re-hashing the blob. The blob's CID is the bao root, so `outboard` needs
    // no address of its own.
    "CREATE TABLE IF NOT EXISTS blobs (
        cid           TEXT PRIMARY KEY,
        size          BIGINT NOT NULL,
        file_id       TEXT,
        last_accessed BIGINT NOT NULL DEFAULT 0,
        data          BLOB,
        outboard      BLOB NOT NULL
    )",
    // Trusted engine retention roots; not a separate application registry.
    // Any row naming a CID keeps it alive. The legacy `user_id` column is an
    // opaque owner key, not a login label. Empty database_id denotes a root
    // without a database (PostgreSQL disallows NULL in a primary key).
    "CREATE TABLE IF NOT EXISTS blob_pins (
        user_id      TEXT NOT NULL,
        database_id  TEXT NOT NULL DEFAULT '',
        blob_cid     TEXT NOT NULL,
        PRIMARY KEY (user_id, database_id, blob_cid)
    )",
];

/// SQL statements to create indexes.
pub const CREATE_INDEXES: &[&str] = &[
    // Entry lookups and filtering
    "CREATE INDEX IF NOT EXISTS idx_entries_tree_id ON entries(tree_id)",
    "CREATE INDEX IF NOT EXISTS idx_entries_tree_height ON entries(tree_id, height DESC, id)",
    "CREATE INDEX IF NOT EXISTS idx_entries_verification ON entries(verification_status)",
    "CREATE INDEX IF NOT EXISTS idx_entries_is_root ON entries(is_root)",
    // Parent relationship traversal
    "CREATE INDEX IF NOT EXISTS idx_tree_parents_parent ON tree_parents(parent_id)",
    "CREATE INDEX IF NOT EXISTS idx_tree_parents_child ON tree_parents(child_id)",
    // Store-specific queries
    "CREATE INDEX IF NOT EXISTS idx_subtrees_tree_store_height ON subtrees(tree_id, store_name, height DESC, entry_id)",
    "CREATE INDEX IF NOT EXISTS idx_subtrees_store_height ON subtrees(store_name, height DESC, entry_id)",
    "CREATE INDEX IF NOT EXISTS idx_store_parents_parent ON store_parents(store_name, parent_id)",
    "CREATE INDEX IF NOT EXISTS idx_store_parents_child ON store_parents(store_name, child_id)",
    // Tip lookups
    "CREATE INDEX IF NOT EXISTS idx_tips_tree_store ON tips(tree_id, store_name)",
    // Blob pin reverse lookups (DISTINCT blob_cid for the GC root set; the
    // PK prefix already covers per-user queries).
    "CREATE INDEX IF NOT EXISTS idx_blob_pins_cid ON blob_pins(blob_cid)",
];

/// Initialize the database schema.
///
/// Creates tables and indexes if they don't exist, and handles migrations
/// if the schema version has changed. Refuses newer schemas before initialization DDL.
pub async fn initialize(backend: &SqlxBackend) -> Result<()> {
    let pool = backend.pool();

    // A fresh database has no version table. Inspect existing markers before any
    // schema DDL so an unsupported database is not modified by initialization.
    let exists_query = if backend.is_sqlite() {
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'schema_version'"
    } else {
        "SELECT COUNT(*) FROM pg_catalog.pg_class WHERE oid = to_regclass('schema_version')"
    };
    let (exists,): (i64,) = sqlx::query_as(exists_query)
        .fetch_one(pool)
        .await
        .sql_context("Failed to check schema version table")?;
    let versions: Vec<(i64,)> = if exists > 0 {
        sqlx::query_as("SELECT version FROM schema_version")
            .fetch_all(pool)
            .await
            .sql_context("Failed to check schema version")?
    } else {
        Vec::new()
    };
    if versions.len() > 1 {
        return Err(malformed("multiple schema version markers"));
    }
    let row = versions.first().copied();
    if let Some((stored_version,)) = row
        && stored_version > SCHEMA_VERSION
    {
        return Err(BackendError::SqlxError {
            reason: format!(
                "Unsupported SQL schema version {stored_version}; supported version is {SCHEMA_VERSION}"
            ),
            source: None,
        }
        .into());
    }
    if row == Some((8,)) {
        return Err(BackendError::SqlxError {
            reason: "Unsupported SQL schema version 8; reserved for a conflicting scoped draft"
                .into(),
            source: None,
        }
        .into());
    }

    // Version 1 was an unreleased prefix-tracking candidate, not mainline.
    // Never reinterpret it or silently erase its data. A trust reset is not a migration.
    let prefix_query = if backend.is_sqlite() {
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'verified_prefix'"
    } else {
        "SELECT COUNT(*) FROM pg_catalog.pg_class WHERE oid = to_regclass('verified_prefix')"
    };
    let (prefix_tables,): (i64,) = sqlx::query_as(prefix_query)
        .fetch_one(pool)
        .await
        .sql_context("Failed to inspect legacy verification storage")?;
    if row == Some((1,)) || prefix_tables != 0 {
        return Err(BackendError::SqlxError {
            reason: "Unsupported prefix-tracking candidate format; back up and recreate with a supported format (trust reset does not convert schemas)".into(),
            source: None,
        }.into());
    }
    if let Some((version,)) = row
        && version < 0
    {
        return Err(BackendError::SqlxError {
            reason: format!("Unknown migration path: v{version} to v{}", version + 1),
            source: None,
        }
        .into());
    }

    if backend.is_sqlite() {
        let (identity_tables,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'history_identity'",
        )
        .fetch_one(pool)
        .await
        .sql_context("Failed to inspect unsupported SQLite candidate layout")?;
        if identity_tables != 0 {
            return Err(malformed(
                "unsupported unreleased history_identity layout; preserve history and reopen with its matching candidate binary, not a mainline migration",
            ));
        }
    }

    // Experimental blob builds reused mainline markers. Refuse their
    // authoritative tables, including empty ones, before any migration DDL.
    if row != Some((SCHEMA_VERSION,)) {
        let query = if backend.is_sqlite() {
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN ('blobs', 'blob_pins')"
        } else {
            "SELECT COUNT(*) FROM pg_catalog.pg_class c
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = current_schema() AND c.relname IN ('blobs', 'blob_pins')"
        };
        let (blob_tables,): (i64,) = sqlx::query_as(query)
            .fetch_one(pool)
            .await
            .sql_context("Failed to inspect experimental blob storage")?;
        if blob_tables != 0 {
            return Err(malformed("unsupported experimental blob layout"));
        }
    }

    validate_layout(backend, row.map(|(v,)| v)).await?;

    // Schema, repair, cache-column backfill, and version publication roll back
    // together. Backend ownership excludes other instances during open.
    let mut tx = pool
        .begin()
        .await
        .sql_context("Failed to begin schema initialization")?;
    if backend.is_sqlite() {
        sqlx::query("COMMIT; BEGIN IMMEDIATE")
            .execute(&mut *tx)
            .await
            .sql_context("Failed to lock schema initialization")?;
    }
    let blob_type = if backend.is_sqlite() { "BLOB" } else { "BYTEA" };
    for statement in CREATE_TABLES.iter().chain(CREATE_STORE_STATE_TABLES) {
        // SAFETY: schema statements and dialect replacements are constants.
        let statement = statement
            .replace("BYTEA", blob_type)
            .replace("BLOB", blob_type);
        sqlx::query(sqlx::AssertSqlSafe(statement))
            .execute(&mut *tx)
            .await
            .sql_context("Schema creation failed")?;
    }
    if matches!(row, None | Some((0 | 2,))) {
        ensure_store_state_cache_columns(backend, &mut tx).await?;
    }
    for statement in CREATE_INDEXES {
        sqlx::query(*statement)
            .execute(&mut *tx)
            .await
            .sql_context("Index creation failed")?;
    }
    if matches!(row, Some((0 | 2 | 3 | 4 | 5 | 6,))) {
        super::index_parents::migrate_in_tx(&mut tx, row == Some((0,))).await?;
    }
    if matches!(row, Some((0 | 2 | 3 | 4,))) {
        super::non_failed::rebuild_all_in_tx(&mut tx).await?;
    }
    if matches!(row, Some((0 | 2 | 3 | 4 | 5,))) {
        rebuild_raw_tips(&mut tx).await?;
    }
    if matches!(row, Some((0 | 2..=7,))) {
        rebuild_verified_store_tips(&mut tx).await?;
    }
    if matches!(row, Some((0 | 2..=7 | 9,))) {
        sqlx::query("UPDATE schema_version SET version = $1")
            .bind(SCHEMA_VERSION)
            .execute(&mut *tx)
            .await
            .sql_context("Failed to publish schema migration")?;
    } else if row.is_none() {
        sqlx::query("INSERT INTO schema_version (version) VALUES ($1)")
            .bind(SCHEMA_VERSION)
            .execute(&mut *tx)
            .await
            .sql_context("Failed to initialize schema version")?;
    }
    tx.commit()
        .await
        .sql_context("Failed to commit schema initialization")
}

async fn rebuild_verified_store_tips(tx: &mut sqlx::Transaction<'_, sqlx::Any>) -> Result<()> {
    // Clear stale rows even for trees no longer present in entries.
    sqlx::query("DELETE FROM verified_store_tips")
        .execute(&mut **tx)
        .await
        .sql_context("Failed to clear verified Store tips")?;
    let trees: Vec<(String,)> = sqlx::query_as(
        "SELECT tree_id FROM entries UNION SELECT tree_id FROM verified_tips ORDER BY tree_id",
    )
    .fetch_all(&mut **tx)
    .await
    .sql_context("Failed to list trees for verified Store tip migration")?;
    for (tree,) in trees {
        super::verified::backfill_store_tips(tx, &ID::parse(&tree)?).await?;
    }
    Ok(())
}

/// Rebuild once under exclusive backend ownership. Older writers could omit
/// tips on out-of-order insertion; reading only their retained rows cannot
/// distinguish a complete frontier from one missing a Settings branch.
async fn rebuild_raw_tips(tx: &mut sqlx::Transaction<'_, sqlx::Any>) -> Result<()> {
    sqlx::query("DELETE FROM tips")
        .execute(&mut **tx)
        .await
        .sql_context("Failed to clear raw tips")?;
    sqlx::query(
        "INSERT INTO tips (tree_id, entry_id, store_name)
         SELECT e.tree_id, e.id, '' FROM entries e
         WHERE NOT EXISTS (
             SELECT 1 FROM tree_parents p JOIN entries child ON child.id = p.child_id
             WHERE p.parent_id = e.id AND child.tree_id = e.tree_id)
         UNION ALL
         SELECT s.tree_id, s.entry_id, s.store_name FROM subtrees s
         WHERE NOT EXISTS (
             SELECT 1 FROM store_parents p JOIN entries child ON child.id = p.child_id
             WHERE p.parent_id = s.entry_id AND p.store_name = s.store_name
               AND child.tree_id = s.tree_id)",
    )
    .execute(&mut **tx)
    .await
    .sql_context("Failed to rebuild raw tips")?;
    Ok(())
}

fn malformed(reason: &str) -> crate::Error {
    BackendError::SqlxError {
        reason: format!("Malformed SQL layout: {reason}"),
        source: None,
    }
    .into()
}

async fn columns(backend: &SqlxBackend, table: &str) -> Result<Vec<(String,)>> {
    let query = if backend.is_sqlite() {
        "SELECT name FROM pragma_table_info($1)"
    } else {
        "SELECT column_name::text FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1"
    };
    sqlx::query_as(query)
        .bind(table)
        .fetch_all(backend.pool())
        .await
        .sql_context("Failed to inspect SQL layout")
}

/// A marker is not permission to silently create missing authoritative tables.
/// Check supported layouts before any schema writes; v2 alone may lack the two
/// additive cache counters. An empty fresh marker table is harmless.
async fn validate_layout(backend: &SqlxBackend, version: Option<i64>) -> Result<()> {
    let tables: &[(&str, &[&str])] = &[
        (
            "entries",
            &[
                "id",
                "tree_id",
                "is_root",
                "verification_status",
                "height",
                "entry_cbor",
            ],
        ),
        ("tree_parents", &["child_id", "parent_id"]),
        (
            "subtrees",
            &["tree_id", "entry_id", "store_name", "height", "data"],
        ),
        ("store_parents", &["child_id", "parent_id", "store_name"]),
        ("tips", &["entry_id", "tree_id", "store_name"]),
        ("instance_metadata", &["singleton", "data"]),
        ("instance_secrets", &["singleton", "data"]),
        ("local_accounts", &["name", "data"]),
        ("verified_tips", &["tree_id", "entry_id"]),
        (
            "verified_store_tips",
            &["tree_id", "store_name", "entry_id"],
        ),
        (
            "verified_index_parents",
            &["tree_id", "entry_id", "has_index", "nearest_parents"],
        ),
        ("non_failed_tips", &["tree_id", "entry_id"]),
        (
            "store_state_namespaces",
            &[
                "namespace_id",
                "database_id",
                "store_name",
                "lifecycle",
                "status",
                "scope_user_uuid",
                "projection_name",
                "projection_version",
                "source_key",
                "created_revision",
            ],
        ),
        (
            "store_state_records",
            &["namespace_id", "record_key", "record_value"],
        ),
        (
            "blobs",
            &[
                "cid",
                "size",
                "file_id",
                "last_accessed",
                "data",
                "outboard",
            ],
        ),
        ("blob_pins", &["user_id", "database_id", "blob_cid"]),
    ];
    for (table, required) in tables {
        let existing = columns(backend, table).await?;
        if version.is_none() {
            if !existing.is_empty() {
                return Err(malformed("unversioned application tables"));
            }
            continue;
        }
        // Earlier supported formats have no native account table. Adding it
        // empty does not migrate or delete their legacy keys.
        if (*table == "local_accounts" && version.is_some_and(|v| v < 4))
            || (*table == "non_failed_tips" && version.is_some_and(|v| v < 5))
            || (*table == "verified_index_parents" && version.is_some_and(|v| v < 7))
            || (*table == "verified_store_tips" && version.is_some_and(|v| v < 9))
        {
            continue;
        }
        if matches!(*table, "blobs" | "blob_pins") && version.is_some_and(|v| v < SCHEMA_VERSION) {
            continue;
        }
        if version == Some(0)
            && matches!(
                *table,
                "verified_tips" | "store_state_namespaces" | "store_state_records"
            )
        {
            continue;
        }
        if required
            .iter()
            .any(|column| !existing.iter().any(|(name,)| name == column))
        {
            return Err(malformed(&format!("missing columns in {table}")));
        }
        if *table == "store_state_namespaces"
            && version.is_some_and(|v| v >= 3)
            && ["size_bytes", "last_access_tick"]
                .iter()
                .any(|column| !existing.iter().any(|(name,)| name == column))
        {
            return Err(malformed("v3 cache counters missing"));
        }
    }
    Ok(())
}

/// Add/backfill cache accounting once, during a supported migration. Existing
/// durable access ticks are preserved; ordinary current reopen never backfills.
async fn ensure_store_state_cache_columns(
    backend: &SqlxBackend,
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
) -> Result<()> {
    let existing: Vec<(String,)> = if backend.is_sqlite() {
        sqlx::query_as("SELECT name FROM pragma_table_info('store_state_namespaces')")
            .fetch_all(&mut **tx)
            .await
            .sql_context("Failed to inspect Store-state columns")?
    } else {
        sqlx::query_as(
            "SELECT column_name::text FROM information_schema.columns
             WHERE table_schema = current_schema()
               AND table_name = 'store_state_namespaces'",
        )
        .fetch_all(&mut **tx)
        .await
        .sql_context("Failed to inspect Store-state columns")?
    };
    for (column, ddl) in [
        (
            "size_bytes",
            "ALTER TABLE store_state_namespaces ADD COLUMN size_bytes BIGINT NOT NULL DEFAULT 0",
        ),
        (
            "last_access_tick",
            "ALTER TABLE store_state_namespaces ADD COLUMN last_access_tick BIGINT NOT NULL DEFAULT 0",
        ),
    ] {
        if !existing.iter().any(|(name,)| name == column) {
            sqlx::query(ddl)
                .execute(&mut **tx)
                .await
                .sql_context("Failed to add Store-state cache column")?;
        }
    }
    // Backfill sizes for ready rows that predate the column. Staging rows
    // get their true size in the publish transaction; recomputing them here
    // would only be overwritten.
    let key_len = if backend.is_sqlite() {
        "length(r.record_key)"
    } else {
        "octet_length(r.record_key)"
    };
    let value_len = if backend.is_sqlite() {
        "length(r.record_value)"
    } else {
        "octet_length(r.record_value)"
    };
    // SAFETY: both length expressions are dialect constants; no external
    // data is interpolated into the backfill statement.
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE store_state_namespaces AS n SET size_bytes = COALESCE(
             (SELECT SUM({key_len} + {value_len}) FROM store_state_records AS r
              WHERE r.namespace_id = n.namespace_id), 0)
         WHERE n.size_bytes = 0 AND n.status IN (1, 2, 3)"
    )))
    .execute(&mut **tx)
    .await
    .sql_context("Failed to backfill Store-state sizes")?;
    Ok(())
}

#[cfg(all(test, feature = "sqlite"))]
mod migration_tests {
    use super::*;
    use crate::entry::Entry;

    fn test_chain() -> Vec<Entry> {
        let root = Entry::root_builder().build().expect("root builds");
        let root_id = root.id();
        let a = Entry::builder(root_id.clone())
            .set_height(1)
            .add_parent(root_id.clone())
            .set_subtree_data("test", b"a")
            .build()
            .expect("child a builds");
        let b = Entry::builder(root_id.clone())
            .set_height(2)
            .add_parent(a.id())
            .set_subtree_data("test", b"b")
            .build()
            .expect("child b builds");
        vec![root, a, b]
    }

    /// Reopening a current database reads the persisted frontier without
    /// rebuilding: wiping the table without resetting the version leaves the
    /// (now empty) retained state in place rather than resurrecting it.
    #[tokio::test]
    async fn current_reopen_reads_persisted_state_without_rebuilding() {
        use crate::backend::VerificationStatus;

        let backend = super::super::Sqlite::in_memory()
            .await
            .expect("sqlite backend");
        let entries = test_chain();
        let tree = entries[0].id();
        for entry in &entries {
            super::super::storage::put(&backend, entry.clone())
                .await
                .unwrap();
            super::super::verified::update_verification_status(
                &backend,
                &entry.id(),
                VerificationStatus::Verified,
            )
            .await
            .unwrap();
        }
        // Wipe retained rows but keep the current version: a plain open must not
        // rescan history to fill them back in.
        sqlx::query("DELETE FROM verified_tips")
            .execute(backend.pool())
            .await
            .unwrap();
        initialize(&backend).await.unwrap();
        let snapshot = super::super::verified::verified_snapshot(&backend, &tree)
            .await
            .unwrap();
        assert!(snapshot.is_empty());
        // Explicit repair restores the frontier without demoting valid labels.
        let repaired = super::super::verified::repair_verification(&backend, &tree)
            .await
            .unwrap();
        assert_eq!(repaired.demoted, 0);
        assert_eq!(repaired.snapshot.tips(), &[entries[2].id()]);
    }
}
