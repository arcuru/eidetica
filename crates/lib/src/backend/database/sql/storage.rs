//! Entry storage operations for SQL backends.
//!
//! This module implements the core CRUD operations for entries using sqlx.

use crate::Result;
use crate::backend::errors::BackendError;
use crate::backend::{
    CacheScope, InstanceMetadata, InstanceSecrets, RecordMutations, RecordPage, RecordRange,
    RecordView, StagingToken, StoreStateLifecycle, StoreStateRequest, VerificationStatus,
    private_cache,
};
use crate::entry::{Entry, ID};

use super::{SqlxBackend, SqlxResultExt};
use crate::backend::database::sorting;

fn store_state_scope(scope: &CacheScope) -> &str {
    match scope {
        CacheScope::Shared => "",
        CacheScope::Login(user) => user,
    }
}

/// Canonical identity of a Store-state target, for cross-transaction locking.
fn store_state_target_key(target: &StoreStateRequest) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}|{}",
        target.database,
        target.store,
        target.lifecycle.as_db_int(),
        store_state_scope(&target.scope),
        target.projection.name,
        target.projection.version,
        hex::encode(&target.source_key),
    )
}

/// Serialize a stage/publish critical section on PostgreSQL.
///
/// SQLite serializes writers through `BEGIN IMMEDIATE`, so this is a no-op
/// there. PostgreSQL allows concurrent writers: without a shared lock, a
/// publish can slip between another task's stage validation and its writes,
/// or two publishers can interleave validation and publication, leaving a
/// ready namespace that gains records afterwards or holds unvalidated
/// deletes. Both paths lock the target first and the staging namespace
/// second, so concurrent holders always acquire in one order. The locks are
/// transaction-scoped and release on commit or rollback.
async fn lock_store_state_namespace(
    backend: &SqlxBackend,
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    target: &StoreStateRequest,
    namespace_id: &str,
) -> Result<()> {
    if backend.is_sqlite() {
        return Ok(());
    }
    for key in [store_state_target_key(target), namespace_id.to_string()] {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(key)
            .execute(&mut **tx)
            .await
            .sql_context("Failed to lock Store-state namespace")?;
    }
    Ok(())
}

pub async fn resolve_store_state(
    backend: &SqlxBackend,
    request: &StoreStateRequest,
) -> Result<Option<RecordView>> {
    let row: Option<(String,)> = sqlx::query_as(
        "SELECT namespace_id FROM store_state_namespaces
         WHERE database_id = $1 AND store_name = $2 AND lifecycle = $3 AND status = 1
           AND scope_user_uuid = $4 AND projection_name = $5
           AND projection_version = $6 AND source_key = $7",
    )
    .bind(request.database.to_string())
    .bind(&request.store)
    .bind(request.lifecycle.as_db_int())
    .bind(store_state_scope(&request.scope))
    .bind(&request.projection.name)
    .bind(i64::from(request.projection.version))
    .bind(&request.source_key)
    .fetch_optional(backend.state_pool(request.lifecycle)?)
    .await
    .sql_context("Failed to resolve Store-state namespace")?;
    let view = row.map(|(namespace_id,)| RecordView { namespace_id });
    if let Some(view) = &view
        && request.lifecycle == StoreStateLifecycle::Derived
    {
        super::cache::touch(backend, &view.namespace_id).await?;
    }
    Ok(view)
}

pub async fn begin_store_state_staging(
    backend: &SqlxBackend,
    request: StoreStateRequest,
) -> Result<StagingToken> {
    if request.lifecycle == StoreStateLifecycle::Staging {
        return Err(BackendError::InvalidStoreStateStagingToken.into());
    }
    if request.lifecycle == StoreStateLifecycle::Derived && !backend.cache_policy().admits(0) {
        return Err(BackendError::StoreStateNotRetained {
            reason: "derived retention disabled".into(),
        }
        .into());
    }
    let pool = backend.state_pool(request.lifecycle)?;
    let namespace_id = uuid::Uuid::new_v4().to_string();
    #[cfg(feature = "sqlite")]
    let namespace_id = if backend.is_sqlite() && request.lifecycle == StoreStateLifecycle::Derived {
        format!("{}{namespace_id}", super::sqlite_cache::NAMESPACE_PREFIX)
    } else {
        namespace_id
    };
    if let Some(login) = private_cache::login(&request) {
        private_cache::check_target(&request)?;
        let mut tx = pool
            .begin()
            .await
            .sql_context("Failed to begin private staging transaction")?;
        if backend.is_sqlite() {
            sqlx::query("COMMIT; BEGIN IMMEDIATE")
                .execute(&mut *tx)
                .await
                .sql_context("Failed to lock private staging transaction")?;
        }
        super::cache::lock_maintenance(backend, &mut tx).await?;
        super::cache::check_private_staging(&mut tx, login, 1, 0).await?;
        insert_staging(&mut *tx, &request, &namespace_id).await?;
        tx.commit()
            .await
            .sql_context("Failed to commit private staging transaction")?;
    } else {
        insert_staging(pool, &request, &namespace_id).await?;
    }
    Ok(StagingToken {
        namespace_id,
        target: request,
    })
}

async fn insert_staging<'e>(
    executor: impl sqlx::Executor<'e, Database = sqlx::Any>,
    request: &StoreStateRequest,
    namespace_id: &str,
) -> Result<()> {
    let staging_source = namespace_id.as_bytes();
    sqlx::query(
        "INSERT INTO store_state_namespaces
         (namespace_id, database_id, store_name, lifecycle, status, scope_user_uuid,
          projection_name, projection_version, source_key, created_revision)
         VALUES ($1, $2, $3, $4, 0, $5, $6, $7, $8, NULL)",
    )
    .bind(namespace_id)
    .bind(request.database.to_string())
    .bind(&request.store)
    .bind(StoreStateLifecycle::Staging.as_db_int())
    .bind(store_state_scope(&request.scope))
    .bind(&request.projection.name)
    .bind(i64::from(request.projection.version))
    .bind(staging_source)
    .execute(executor)
    .await
    .sql_context("Failed to begin Store-state staging")?;
    Ok(())
}

pub async fn stage_store_state_records(
    backend: &SqlxBackend,
    token: &StagingToken,
    records: RecordMutations,
) -> Result<()> {
    let mut tx = backend
        .token_pool(token)?
        .begin()
        .await
        .sql_context("Failed to stage Store-state records")?;
    if backend.is_sqlite() {
        sqlx::query("COMMIT; BEGIN IMMEDIATE")
            .execute(&mut *tx)
            .await
            .sql_context("Failed to lock Store-state staging transaction")?;
    }
    let private_login = private_cache::login(&token.target);
    if private_login.is_some() {
        super::cache::lock_maintenance(backend, &mut tx).await?;
    }
    lock_store_state_namespace(backend, &mut tx, &token.target, &token.namespace_id).await?;
    let staging: Option<(i64,)> = sqlx::query_as(
        "SELECT lifecycle FROM store_state_namespaces WHERE namespace_id = $1 AND status = 0
         AND database_id = $2 AND store_name = $3 AND scope_user_uuid = $4
         AND projection_name = $5 AND projection_version = $6",
    )
    .bind(&token.namespace_id)
    .bind(token.target.database.to_string())
    .bind(&token.target.store)
    .bind(store_state_scope(&token.target.scope))
    .bind(&token.target.projection.name)
    .bind(i64::from(token.target.projection.version))
    .fetch_optional(&mut *tx)
    .await
    .sql_context("Failed to validate Store-state staging token")?;
    if staging != Some((StoreStateLifecycle::Staging.as_db_int(),)) {
        return Err(BackendError::InvalidStoreStateStagingToken.into());
    }
    if let Some(login) = private_login {
        let charge = private_cache::chunk_charge(&records);
        super::cache::check_private_staging(&mut tx, login, 0, charge).await?;
        // The charge and its records share a commit; disconnected/uncertain
        // builds stay charged until storage actually reclaims the namespace.
        sqlx::query(
            "UPDATE store_state_namespaces SET size_bytes = size_bytes + $2
                     WHERE namespace_id = $1 AND status = 0",
        )
        .bind(&token.namespace_id)
        .bind(charge as i64)
        .execute(&mut *tx)
        .await
        .sql_context("Failed to charge private staged records")?;
    }
    #[cfg(feature = "testing")]
    super::fire_store_state_stage_pause(&token.namespace_id).await;
    for (key, value) in records {
        sqlx::query(
            "INSERT INTO store_state_records (namespace_id, record_key, record_value)
             VALUES ($1, $2, $3)
             ON CONFLICT (namespace_id, record_key)
             DO UPDATE SET record_value = EXCLUDED.record_value",
        )
        .bind(&token.namespace_id)
        .bind(key)
        .bind(value)
        .execute(&mut *tx)
        .await
        .sql_context("Failed to stage Store-state record")?;
    }
    tx.commit()
        .await
        .sql_context("Failed to commit Store-state record chunk")
}

/// Publish, admission and eviction commit together. No fallible maintenance
/// runs after commit, and arbitrary errors never turn into winner adoption.
pub async fn publish_store_state(backend: &SqlxBackend, token: StagingToken) -> Result<RecordView> {
    let mut tx = backend
        .token_pool(&token)?
        .begin()
        .await
        .sql_context("Failed to publish Store-state")?;
    if backend.is_sqlite() {
        sqlx::query("COMMIT; BEGIN IMMEDIATE")
            .execute(&mut *tx)
            .await
            .sql_context("Failed to lock Store-state publish transaction")?;
    }
    super::cache::lock_maintenance(backend, &mut tx).await?;
    lock_store_state_namespace(backend, &mut tx, &token.target, &token.namespace_id).await?;
    let prepared = prepare_publication(backend, &mut tx, &token).await;
    let (view, tick, newly_published) = match prepared {
        Ok(result) => result,
        Err(error) => {
            tx.rollback()
                .await
                .sql_context("Store-state rollback outcome uncertain")?;
            let _ = discard_staging_namespace(backend, &token.namespace_id).await;
            return Err(error);
        }
    };
    let maintenance = if newly_published && token.target.lifecycle == StoreStateLifecycle::Derived {
        match super::cache::evict_in_tx(backend, &mut tx, Some(&view.namespace_id)).await {
            Ok(maintenance) => Some(maintenance),
            Err(error) => {
                // Only a confirmed rollback establishes optional non-retention.
                // Commit/rollback acknowledgement failures are never downgraded.
                tx.rollback()
                    .await
                    .sql_context("Store-state rollback outcome uncertain")?;
                let _ = discard_staging_namespace(backend, &token.namespace_id).await;
                // C I/O/corruption is not optional non-retention. Preserve
                // PostgreSQL's existing admission classification unchanged.
                if backend.is_sqlite() {
                    return Err(error);
                }
                return Err(BackendError::StoreStateNotRetained {
                    reason: format!("admission rolled back: {error}"),
                }
                .into());
            }
        }
    } else {
        None
    };
    tx.commit()
        .await
        .sql_context("Store-state publish commit outcome uncertain")?;
    if let Some(maintenance) = maintenance {
        super::cache::acknowledge(backend, maintenance);
    }
    if newly_published && token.target.lifecycle == StoreStateLifecycle::Derived {
        super::cache::record_published(backend, &view.namespace_id, tick);
    }
    Ok(view)
}

/// Total published record bytes (key plus value) for one namespace.
///
/// Ready namespaces hold no NULL values (publish rejects them), so plain
/// `SUM` lengths need only a `COALESCE` for the empty-record case.
fn published_size_expr(backend: &SqlxBackend, namespace_param: &'static str) -> String {
    let (key_len, value_len) = if backend.is_sqlite() {
        ("length(record_key)", "length(record_value)")
    } else {
        ("octet_length(record_key)", "octet_length(record_value)")
    };
    format!(
        "(SELECT COALESCE(SUM({key_len} + {value_len}), 0) FROM store_state_records \
         WHERE namespace_id = {namespace_param})"
    )
}

pub(super) async fn prepare_publication(
    backend: &SqlxBackend,
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    token: &StagingToken,
) -> Result<(RecordView, u64, bool)> {
    // The begin-time identity must agree before same-target adoption. A
    // malformed clone cannot publish another build or destroy a ready view.
    let valid: Option<(String,)> = sqlx::query_as(
        "SELECT namespace_id FROM store_state_namespaces
         WHERE namespace_id = $1 AND database_id = $2 AND store_name = $3
           AND scope_user_uuid = $4 AND projection_name = $5 AND projection_version = $6
           AND ((status = 0 AND lifecycle = $7) OR (status = 1 AND lifecycle = $8 AND source_key = $9))")
        .bind(&token.namespace_id).bind(token.target.database.to_string()).bind(&token.target.store)
        .bind(store_state_scope(&token.target.scope)).bind(&token.target.projection.name)
        .bind(i64::from(token.target.projection.version)).bind(StoreStateLifecycle::Staging.as_db_int())
        .bind(token.target.lifecycle.as_db_int()).bind(&token.target.source_key)
        .fetch_optional(&mut **tx).await.sql_context("Failed to validate publication identity")?;
    if valid.is_none() {
        return Err(BackendError::InvalidStoreStateStagingToken.into());
    }
    let winner: Option<(String,)> = sqlx::query_as(
        "SELECT namespace_id FROM store_state_namespaces
         WHERE database_id = $1 AND store_name = $2 AND lifecycle = $3 AND status = 1
           AND scope_user_uuid = $4 AND projection_name = $5
           AND projection_version = $6 AND source_key = $7",
    )
    .bind(token.target.database.to_string())
    .bind(&token.target.store)
    .bind(token.target.lifecycle.as_db_int())
    .bind(store_state_scope(&token.target.scope))
    .bind(&token.target.projection.name)
    .bind(i64::from(token.target.projection.version))
    .bind(&token.target.source_key)
    .fetch_optional(&mut **tx)
    .await
    .sql_context("Failed to inspect Store-state publication winner")?;
    if let Some((namespace_id,)) = winner {
        sqlx::query("DELETE FROM store_state_namespaces WHERE namespace_id = $1 AND status = 0")
            .bind(&token.namespace_id)
            .execute(&mut **tx)
            .await
            .sql_context("Failed to discard losing Store-state build")?;
        return Ok((RecordView { namespace_id }, 0, false));
    }
    let staging: Option<(i64,)> = sqlx::query_as(
        "SELECT lifecycle FROM store_state_namespaces WHERE namespace_id = $1 AND status = 0",
    )
    .bind(&token.namespace_id)
    .fetch_optional(&mut **tx)
    .await
    .sql_context("Failed to validate Store-state publication token")?;
    if staging != Some((StoreStateLifecycle::Staging.as_db_int(),)) {
        return Err(BackendError::InvalidStoreStateStagingToken.into());
    }
    let deletes: (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM store_state_records WHERE namespace_id = $1 AND record_value IS NULL",
    )
    .bind(&token.namespace_id)
    .fetch_one(&mut **tx)
    .await
    .sql_context("Failed to validate Store-state records")?;
    if deletes.0 != 0 {
        return Err(BackendError::InvalidStoreStateStagingToken.into());
    }
    let size_expr = published_size_expr(backend, "$1");
    // SAFETY: the size expression and cast are dialect constants.
    let (size,): (i64,) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT CAST({size_expr} AS BIGINT)"
    )))
    .bind(&token.namespace_id)
    .fetch_one(&mut **tx)
    .await
    .sql_context("Failed to measure Store-state publication")?;
    if token.target.lifecycle == StoreStateLifecycle::Derived
        && !backend.cache_policy().admits(size as u64)
    {
        return Err(BackendError::StoreStateNotRetained {
            reason: "disabled or oversized materialization".into(),
        }
        .into());
    }
    if let Some(login) = private_cache::login(&token.target) {
        super::cache::check_private_retention(tx, login, size as u64).await?;
    }
    let tick = if token.target.lifecycle == StoreStateLifecycle::Derived {
        super::cache::assign_publish_tick(backend).await?
    } else {
        0
    };
    let result = sqlx::query(
        "UPDATE store_state_namespaces SET lifecycle = $1, status = 1, source_key = $2,
         size_bytes = $4, last_access_tick = $5
         WHERE namespace_id = $3 AND lifecycle = $6 AND status = 0",
    )
    .bind(token.target.lifecycle.as_db_int())
    .bind(&token.target.source_key)
    .bind(&token.namespace_id)
    .bind(size)
    .bind(tick as i64)
    .bind(StoreStateLifecycle::Staging.as_db_int())
    .execute(&mut **tx)
    .await
    .sql_context("Failed to publish Store-state namespace")?;
    if result.rows_affected() != 1 {
        return Err(BackendError::InvalidStoreStateStagingToken.into());
    }
    Ok((
        RecordView {
            namespace_id: token.namespace_id.clone(),
        },
        tick,
        true,
    ))
}

/// Drop an unpublished namespace. Its records go with it through the schema's
/// `ON DELETE CASCADE`.
async fn discard_staging_namespace(backend: &SqlxBackend, namespace_id: &str) -> Result<()> {
    sqlx::query("DELETE FROM store_state_namespaces WHERE namespace_id = $1 AND status = 0")
        .bind(namespace_id)
        .execute(backend.namespace_pool(namespace_id)?)
        .await
        .sql_context("Failed to discard Store-state staging namespace")?;
    Ok(())
}

pub async fn abort_store_state(backend: &SqlxBackend, token: StagingToken) -> Result<()> {
    backend.token_pool(&token)?;
    discard_staging_namespace(backend, &token.namespace_id).await
}

pub async fn store_state_record_get(
    backend: &SqlxBackend,
    view: &RecordView,
    key: &[u8],
) -> Result<Option<Vec<u8>>> {
    // One statement validates the view and reads the key, so a concurrent
    // clear either lands fully before this snapshot (invalid view) or fully
    // after it (live read) — it can never peel the namespace away mid-read
    // into a false missing key. Ready namespaces hold no NULL values (publish
    // rejects them), so a NULL read is an absent key, not an empty value.
    let row: Option<(i64, i64, Option<Vec<u8>>)> = sqlx::query_as(
        "SELECT namespaces.status, namespaces.lifecycle, records.record_value
         FROM store_state_namespaces AS namespaces
         LEFT JOIN store_state_records AS records
           ON records.namespace_id = namespaces.namespace_id AND records.record_key = $2
         WHERE namespaces.namespace_id = $1",
    )
    .bind(&view.namespace_id)
    .bind(key)
    .fetch_optional(backend.namespace_pool(&view.namespace_id)?)
    .await
    .sql_context("Failed to get Store-state record")?;
    let Some((status, lifecycle, value)) = row else {
        return Err(BackendError::InvalidStoreStateView.into());
    };
    // Live (1), clear-unlinked (2), and evicted (3) namespaces all stay
    // readable through resolved views; only eviction reclaims generation 3,
    // and only a clear reclaims generation 2.
    if !matches!(status, 1..=3) {
        return Err(BackendError::InvalidStoreStateView.into());
    }
    if lifecycle == StoreStateLifecycle::Derived.as_db_int() {
        super::cache::touch(backend, &view.namespace_id).await?;
    }
    Ok(value)
}

pub async fn store_state_record_scan(
    backend: &SqlxBackend,
    view: &RecordView,
    range: &RecordRange,
    after: Option<&[u8]>,
    limit: usize,
) -> Result<RecordPage> {
    let mut tx = backend
        .namespace_pool(&view.namespace_id)?
        .begin()
        .await
        .sql_context("Failed to scan Store-state records")?;
    // Validate the view and pin it: the shared lock blocks a concurrent clear
    // of this namespace until the page is read, so validation and the read
    // cannot straddle a clear into a false empty page. A SQLite read
    // transaction already sees a stable snapshot, so plain validation suffices
    // there. Validation runs before the `limit == 0` shortcut so an invalid
    // view errors instead of reading as an empty page.
    let validation = if backend.is_sqlite() {
        "SELECT status, lifecycle FROM store_state_namespaces WHERE namespace_id = $1"
    } else {
        "SELECT status, lifecycle FROM store_state_namespaces WHERE namespace_id = $1 FOR SHARE"
    };
    let status: Option<(i64, i64)> = sqlx::query_as(validation)
        .bind(&view.namespace_id)
        .fetch_optional(&mut *tx)
        .await
        .sql_context("Failed to validate Store-state view")?;
    let Some((1..=3, lifecycle)) = status else {
        return Err(BackendError::InvalidStoreStateView.into());
    };
    if limit == 0 {
        return Ok(RecordPage::default());
    }
    let sql_limit = i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX);
    let rows: Vec<(Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT r.record_key, r.record_value FROM store_state_records r
         JOIN store_state_namespaces n ON n.namespace_id = r.namespace_id
         WHERE r.namespace_id = $1 AND n.status IN (1, 2, 3)
           AND ($2 IS NULL OR r.record_key >= $2)
           AND ($3 IS NULL OR r.record_key < $3)
           AND ($4 IS NULL OR r.record_key > $4)
         ORDER BY r.record_key ASC LIMIT $5",
    )
    .bind(&view.namespace_id)
    .bind(range.start.as_deref())
    .bind(range.end.as_deref())
    .bind(after)
    .bind(sql_limit)
    .fetch_all(&mut *tx)
    .await
    .sql_context("Failed to scan Store-state records")?;
    tx.commit()
        .await
        .sql_context("Failed to commit Store-state record scan")?;
    if lifecycle == StoreStateLifecycle::Derived.as_db_int() {
        super::cache::touch(backend, &view.namespace_id).await?;
    }
    let mut records = rows;
    let has_more = records.len() > limit;
    records.truncate(limit);
    let next = if has_more {
        records.last().map(|record| record.0.clone())
    } else {
        None
    };
    Ok(RecordPage { records, next })
}

/// Unlink every live derived namespace and reclaim the previously
/// unlinked generation (clear-unlinked and evicted alike).
///
/// Clearing is two-phase because a reader that already resolved a view keeps
/// reading through it: unlinking removes the namespace from resolution, so the
/// next miss rebuilds, while the records stay readable until the following
/// clear reclaims them. Authoritative namespaces are never selected.
pub async fn clear_derived_store_state(backend: &SqlxBackend) -> Result<()> {
    let mut tx = backend
        .state_pool(StoreStateLifecycle::Derived)?
        .begin()
        .await
        .sql_context("Failed to begin derived Store-state clear")?;
    if backend.is_sqlite() {
        sqlx::query("COMMIT; BEGIN IMMEDIATE")
            .execute(&mut *tx)
            .await
            .sql_context("Failed to lock derived Store-state clear")?;
    }
    super::cache::lock_maintenance(backend, &mut tx).await?;
    sqlx::query("DELETE FROM store_state_namespaces WHERE lifecycle = $1 AND status IN (2, 3)")
        .bind(StoreStateLifecycle::Derived.as_db_int())
        .execute(&mut *tx)
        .await
        .sql_context("Failed to reclaim unlinked derived Store-state namespaces")?;
    sqlx::query("UPDATE store_state_namespaces SET status = 2 WHERE lifecycle = $1 AND status = 1")
        .bind(StoreStateLifecycle::Derived.as_db_int())
        .execute(&mut *tx)
        .await
        .sql_context("Failed to unlink derived Store-state namespaces")?;
    tx.commit()
        .await
        .sql_context("Failed to commit derived Store-state clear")
}

/// Offline trust reset: discard disposable state before atomically resetting
/// status and retained verified frontier. A failure may leave a cold cache,
/// never old cache state after a successful reset.
/// Unlike the online two-generation derived clear, there must be no live readers.
pub async fn reset_local_verification(backend: &SqlxBackend) -> Result<()> {
    if backend.is_sqlite() {
        // Offline-only, with no live readers/writers. Clear C before H's reset;
        // interruption can lose a cache but cannot preserve pre-reset values.
        sqlx::query("DELETE FROM store_state_namespaces")
            .execute(backend.cache_pool())
            .await
            .sql_context("Failed to discard SQLite cache before trust reset")?;
    }
    let mut tx = backend
        .pool()
        .begin()
        .await
        .sql_context("Failed to begin trust reset")?;
    if backend.is_sqlite() {
        sqlx::query("COMMIT; BEGIN IMMEDIATE")
            .execute(&mut *tx)
            .await
            .sql_context("Failed to lock trust reset")?;
    }
    super::cache::lock_maintenance(backend, &mut tx).await?;
    sqlx::query("DELETE FROM store_state_namespaces WHERE lifecycle = $1 OR lifecycle = $2")
        .bind(StoreStateLifecycle::Derived.as_db_int())
        .bind(StoreStateLifecycle::Staging.as_db_int())
        .execute(&mut *tx)
        .await
        .sql_context("Failed to discard disposable Store state")?;
    sqlx::query("UPDATE entries SET verification_status = $1")
        .bind(VerificationStatus::Unverified.as_db_int())
        .execute(&mut *tx)
        .await
        .sql_context("Failed to reset verification statuses")?;
    // With every status Unverified the retained verified frontier is empty in
    // every tree; clearing it here publishes the reset atomically with the
    // status write, so no reader observes a stale retained frontier.
    sqlx::query("DELETE FROM verified_tips")
        .execute(&mut *tx)
        .await
        .sql_context("Failed to clear retained verified frontier")?;
    sqlx::query("DELETE FROM verified_index_parents")
        .execute(&mut *tx)
        .await
        .sql_context("Failed to clear retained verified INDEX ancestry")?;
    super::non_failed::rebuild_all_in_tx(&mut tx).await?;
    tx.commit()
        .await
        .sql_context("Failed to commit trust reset")
}

/// Get an entry by ID.
pub async fn get(backend: &SqlxBackend, id: &ID) -> Result<Entry> {
    let pool = backend.pool();

    let row: Option<(Vec<u8>,)> = sqlx::query_as("SELECT entry_cbor FROM entries WHERE id = $1")
        .bind(id.to_string())
        .fetch_optional(pool)
        .await
        .sql_context("Failed to get entry")?;

    let (bytes,) = row.ok_or_else(|| BackendError::EntryNotFound { id: id.clone() })?;
    decode_entry(&bytes)
}

pub(super) async fn get_bounded(
    backend: &SqlxBackend,
    id: &ID,
    max_bytes: usize,
) -> Result<(Entry, usize)> {
    let row = fetch_bounded_entry_bytes(backend, id, max_bytes).await?;
    let (bytes,) = row.ok_or_else(|| BackendError::EntryNotFound { id: id.clone() })?;
    let bytes = bytes.ok_or(BackendError::EntryTooLarge { max_bytes })?;
    Ok((decode_entry(&bytes)?, bytes.len()))
}

async fn fetch_bounded_entry_bytes(
    backend: &SqlxBackend,
    id: &ID,
    max_bytes: usize,
) -> Result<Option<(Option<Vec<u8>>,)>> {
    // A missing row is distinct from a present row whose BLOB is too large. Return
    // NULL for the latter so the driver never receives that BLOB.
    sqlx::query_as(
        "SELECT CASE WHEN length(entry_cbor) <= CAST($2 AS BIGINT) THEN entry_cbor END
         FROM entries WHERE id = $1",
    )
    .bind(id.to_string())
    .bind(i64::try_from(max_bytes).unwrap_or(i64::MAX))
    .fetch_optional(backend.pool())
    .await
    .sql_context("Failed to get bounded entry")
}

fn decode_entry(bytes: &[u8]) -> Result<Entry> {
    serde_ipld_dagcbor::from_slice(bytes).map_err(|e| {
        BackendError::SqlxError {
            reason: format!("CBOR deserialization failed: {e}"),
            source: None,
        }
        .into()
    })
}

#[cfg(test)]
#[tokio::test]
async fn test_bounded_entry_query_returns_null_instead_of_oversized_blob() {
    let backend = match std::env::var("TEST_BACKEND").as_deref() {
        #[cfg(feature = "postgres")]
        Ok("postgres") => {
            let url = std::env::var("TEST_POSTGRES_URL")
                .unwrap_or_else(|_| "postgres://localhost/eidetica_test".to_string());
            SqlxBackend::connect_postgres_isolated(&url).await.unwrap()
        }
        #[cfg(feature = "sqlite")]
        _ => super::Sqlite::in_memory().await.unwrap(),
        #[cfg(not(feature = "sqlite"))]
        _ => return,
    };
    let entry = Entry::root_builder()
        .set_subtree_data("payload", vec![42; 8192])
        .build()
        .unwrap();
    let id = entry.id();
    let bytes = entry.canonical_bytes().unwrap();
    put(&backend, entry).await.unwrap();
    assert_eq!(
        fetch_bounded_entry_bytes(&backend, &id, bytes.len() - 1)
            .await
            .unwrap(),
        Some((None,))
    );
    assert_eq!(
        fetch_bounded_entry_bytes(&backend, &id, bytes.len())
            .await
            .unwrap(),
        Some((Some(bytes),))
    );
}

/// Get the verification status of an entry.
pub async fn get_verification_status(backend: &SqlxBackend, id: &ID) -> Result<VerificationStatus> {
    let pool = backend.pool();

    let row: Option<(i64,)> =
        sqlx::query_as("SELECT verification_status FROM entries WHERE id = $1")
            .bind(id.to_string())
            .fetch_optional(pool)
            .await
            .sql_context("Failed to get verification status")?;

    match row {
        Some((status,)) => VerificationStatus::from_db_int(status),
        None => Err(BackendError::VerificationStatusNotFound { id: id.clone() }.into()),
    }
}

/// Store an entry.
///
/// A *new* entry is stored as [`VerificationStatus::Unverified`]; the storage
/// path never accepts a caller-chosen status. Promotion to `Verified` is done
/// separately by the local validation pass via `update_verification_status`.
/// An entry already held is left untouched (content and status): a re-`put`
/// never demotes a prior local promotion.
pub async fn put(backend: &SqlxBackend, entry: Entry) -> Result<()> {
    if let Some(tx) = insert(backend, &entry).await? {
        tx.commit()
            .await
            .sql_context("Failed to commit transaction")?;
    }
    Ok(())
}

impl SqlxBackend {
    /// Leave COMMIT to the owner of the admission locks. Never promote an
    /// existing entry, even if the incoming bytes are identical.
    pub(in crate::backend::database) async fn prepare_working(
        &self,
        entry: &Entry,
    ) -> Result<sqlx::Transaction<'static, sqlx::Any>> {
        let mut tx = insert(self, entry)
            .await?
            .ok_or(crate::transaction::TransactionError::LocalAccountStateConflict)?;
        let id = entry.id_ref();
        #[cfg(test)]
        crate::backend::database::after_insert(id)?;
        let tree = entry.root();
        super::verified::promote(&mut tx, tree.as_ref().unwrap_or(id), id).await?;
        Ok(tx)
    }
}

async fn insert(
    backend: &SqlxBackend,
    entry: &Entry,
) -> Result<Option<sqlx::Transaction<'static, sqlx::Any>>> {
    // Validate entry before storing
    entry.validate()?;

    let pool = backend.pool();
    let id = entry.id();
    let is_root = entry.is_root();

    // For root entries, the tree_id is the entry's own ID.
    // For non-root entries, entry.root() returns Some(root_id).
    let tree_id = entry.root().unwrap_or_else(|| id.clone());

    let entry_cbor = serde_ipld_dagcbor::to_vec(entry).map_err(|e| BackendError::SqlxError {
        reason: format!("CBOR serialization failed: {e}"),
        source: None,
    })?;

    // A newly stored entry is always Unverified; an already-held entry is
    // returned early below without its status being touched.
    let status_int: i64 = VerificationStatus::Unverified.as_db_int();

    // Use a transaction for atomicity.
    //
    // For SQLite, immediately upgrade to BEGIN IMMEDIATE so the write lock is
    // taken at transaction start rather than at first-INSERT time. sqlx's
    // default `pool.begin()` issues BEGIN DEFERRED for SQLite, which starts
    // as a read transaction. If two such transactions both read and then race
    // to upgrade to a write transaction, the loser receives SQLITE_BUSY
    // (code 5) or SQLITE_BUSY_SNAPSHOT (code 517) immediately — SQLite skips
    // its busy_handler in this case to prevent deadlock, so `busy_timeout`
    // does not help.
    //
    // BEGIN IMMEDIATE acquires the RESERVED lock up-front. Contending
    // transactions wait at BEGIN time (where busy_handler IS invoked, so the
    // configured busy_timeout applies) rather than failing mid-tx.
    //
    // The depth tracking in sqlx's Transaction state machine remains
    // consistent: it still sees one BEGIN ... COMMIT pair from its
    // perspective; the COMMIT we issue below is invisible to it.
    let mut tx = pool
        .begin()
        .await
        .sql_context("Failed to begin transaction")?;
    if backend.is_sqlite() {
        sqlx::query("COMMIT; BEGIN IMMEDIATE")
            .execute(&mut *tx)
            .await
            .sql_context("Failed to upgrade to IMMEDIATE transaction")?;
    }

    // Put and failure must agree on same-tree child eligibility. In particular,
    // a failure cannot restore a parent tip while insertion consumes it.
    super::verified::lock_tree(backend, &mut tx, &tree_id).await?;

    // Check if entry already exists - entries are content-addressable and immutable
    let existing_status: Option<(i64,)> =
        sqlx::query_as("SELECT verification_status FROM entries WHERE id = $1")
            .bind(id.to_string())
            .fetch_optional(&mut *tx)
            .await
            .sql_context("Failed to check entry existence")?;

    if existing_status.is_some() {
        // Entry exists. Content is content-addressed and immutable, and its
        // relationship set with it, so a re-`put` is a no-op. Critically we
        // do NOT touch `verification_status`: re-receiving an entry this node
        // already holds is routine on overlapping/bootstrap sync, and must
        // not demote a prior local `Verified` promotion back to `Unverified`.
        // Status is owned solely by the local validation pass via
        // `update_verification_status`.
        return Ok(None);
    }

    // Insert new entry (we've already confirmed it doesn't exist)
    let is_root_int: i64 = if is_root { 1 } else { 0 };
    let tree_height = entry.height() as i64;
    sqlx::query(
        "INSERT INTO entries (id, tree_id, is_root, verification_status, height, entry_cbor)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(id.to_string())
    .bind(tree_id.to_string())
    .bind(is_root_int)
    .bind(status_int)
    .bind(tree_height)
    .bind(&entry_cbor)
    .execute(&mut *tx)
    .await
    .sql_context("Failed to insert entry")?;

    // Insert tree parent relationships
    for parent_id in entry.parents()? {
        insert_or_ignore(
            backend,
            &mut tx,
            "tree_parents",
            &["child_id", "parent_id"],
            &[id.to_string(), parent_id.to_string()],
        )
        .await?;
    }

    // Insert subtrees (denormalized subtree data) and store parent relationships
    for store_name in entry.subtrees() {
        // Get resolved subtree height (falls back to tree height if not set)
        let subtree_height = entry.subtree_height(&store_name).unwrap_or(entry.height()) as i64;
        // Get subtree data (may be None if entry participates but has no data changes)
        let subtree_data = entry.data(&store_name).ok();

        insert_subtree(
            backend,
            &mut tx,
            &tree_id,
            &id,
            &store_name,
            subtree_height,
            subtree_data.map(|v| v.as_slice()),
        )
        .await?;

        if let Ok(store_parents) = entry.subtree_parents(&store_name) {
            for parent_id in store_parents {
                insert_or_ignore(
                    backend,
                    &mut tx,
                    "store_parents",
                    &["child_id", "parent_id", "store_name"],
                    &[id.to_string(), parent_id.to_string(), store_name.clone()],
                )
                .await?;
            }
        }
    }

    // Update tips incrementally
    update_tips_for_entry(backend, &mut tx, &tree_id, entry).await?;
    super::non_failed::inserted(&mut tx, &tree_id, entry).await?;
    Ok(Some(tx))
}

/// Helper to insert with OR IGNORE semantics (SQLite) or ON CONFLICT DO NOTHING (Postgres)
async fn insert_or_ignore(
    backend: &SqlxBackend,
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    table: &'static str,
    columns: &[&'static str],
    values: &[String],
) -> Result<()> {
    let cols = columns.join(", ");
    let placeholders: Vec<String> = (1..=columns.len()).map(|i| format!("${i}")).collect();
    let placeholders = placeholders.join(", ");

    // SAFETY: `table` and `columns` are fixed identifiers supplied only by this
    // module's call sites, and the generated placeholders contain only integers.
    // All row values remain bind parameters.
    let sql = if backend.is_sqlite() {
        format!("INSERT OR IGNORE INTO {table} ({cols}) VALUES ({placeholders})")
    } else {
        format!("INSERT INTO {table} ({cols}) VALUES ({placeholders}) ON CONFLICT DO NOTHING")
    };

    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql));
    for value in values {
        query = query.bind(value);
    }

    query
        .execute(&mut **tx)
        .await
        .sql_context(&format!("Failed to insert into {table}"))?;

    Ok(())
}

/// Helper to insert subtree data with proper handling of nullable data column.
async fn insert_subtree(
    backend: &SqlxBackend,
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    tree_id: &ID,
    entry_id: &ID,
    store_name: &str,
    height: i64,
    data: Option<&[u8]>,
) -> Result<()> {
    let sql = if backend.is_sqlite() {
        "INSERT OR IGNORE INTO subtrees (tree_id, entry_id, store_name, height, data)
         VALUES ($1, $2, $3, $4, $5)"
    } else {
        "INSERT INTO subtrees (tree_id, entry_id, store_name, height, data)
         VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING"
    };

    sqlx::query(sql)
        .bind(tree_id.to_string())
        .bind(entry_id.to_string())
        .bind(store_name)
        .bind(height)
        // TODO(perf): copying to Vec just to satisfy sqlx's bind lifetime — adds an
        // allocation per subtree write on this hot path. Investigate binding the
        // borrowed `&[u8]` directly (via a wrapper that implements `Encode<'q>` for
        // both sqlite and postgres BLOB).
        .bind(data.map(|b| b.to_vec()))
        .execute(&mut **tx)
        .await
        .sql_context("Failed to insert subtree")?;

    Ok(())
}

/// Update the tips table when a new entry is added.
///
/// Tips are entries with no children. This function handles out-of-order arrival
/// by checking if the new entry already has children before adding it as a tip.
async fn update_tips_for_entry(
    backend: &SqlxBackend,
    tx: &mut sqlx::Transaction<'_, sqlx::Any>,
    tree_id: &ID,
    entry: &Entry,
) -> Result<()> {
    let entry_id = entry.id_ref();

    // Raw storage can hold out-of-order or unresolved edges. Only a child
    // owned by this tree can consume this tree's tip.
    let has_tree_children: Option<(i32,)> = sqlx::query_as(
        "SELECT 1 FROM tree_parents p JOIN entries child ON child.id = p.child_id
         WHERE p.parent_id = $1 AND child.tree_id = $2 LIMIT 1",
    )
    .bind(entry_id.to_string())
    .bind(tree_id.to_string())
    .fetch_optional(&mut **tx)
    .await
    .sql_context("Failed to check for tree children")?;

    // Only add as tree-level tip if no children exist
    // Note: empty string '' used for tree-level (PostgreSQL doesn't allow NULL in PK)
    if has_tree_children.is_none() {
        insert_or_ignore(
            backend,
            tx,
            "tips",
            &["entry_id", "tree_id", "store_name"],
            &[entry_id.to_string(), tree_id.to_string(), String::new()],
        )
        .await?;
    }

    // Remove parents from tree tips (they now have children)
    if let Ok(parents) = entry.parents() {
        for parent_id in parents {
            sqlx::query(
                "DELETE FROM tips WHERE entry_id = $1 AND tree_id = $2 AND store_name = $3",
            )
            .bind(parent_id.to_string())
            .bind(tree_id.to_string())
            .bind("")
            .execute(&mut **tx)
            .await
            .sql_context("Failed to delete tip")?;
        }
    }

    // Handle store-level tips
    for store_name in entry.subtrees() {
        // Check if this entry already has children in this store (out-of-order arrival)
        let has_store_children: Option<(i32,)> = sqlx::query_as(
            "SELECT 1 FROM store_parents p JOIN entries child ON child.id = p.child_id
             WHERE p.parent_id = $1 AND p.store_name = $2 AND child.tree_id = $3 LIMIT 1",
        )
        .bind(entry_id.to_string())
        .bind(&store_name)
        .bind(tree_id.to_string())
        .fetch_optional(&mut **tx)
        .await
        .sql_context("Failed to check for store children")?;

        // Only add as store-level tip if no children exist in this store
        if has_store_children.is_none() {
            insert_or_ignore(
                backend,
                tx,
                "tips",
                &["entry_id", "tree_id", "store_name"],
                &[
                    entry_id.to_string(),
                    tree_id.to_string(),
                    store_name.clone(),
                ],
            )
            .await?;
        }

        // Remove parents from store tips
        if let Ok(store_parents) = entry.subtree_parents(&store_name) {
            for parent_id in store_parents {
                sqlx::query(
                    "DELETE FROM tips WHERE entry_id = $1 AND tree_id = $2 AND store_name = $3",
                )
                .bind(parent_id.to_string())
                .bind(tree_id.to_string())
                .bind(&store_name)
                .execute(&mut **tx)
                .await
                .sql_context("Failed to delete store tip")?;
            }
        }
    }

    Ok(())
}

/// Get all entry IDs with a specific verification status.
pub async fn get_entries_by_verification_status(
    backend: &SqlxBackend,
    status: VerificationStatus,
) -> Result<Vec<ID>> {
    let pool = backend.pool();

    let status_int: i64 = status.as_db_int();

    let rows: Vec<(String,)> =
        sqlx::query_as("SELECT id FROM entries WHERE verification_status = $1")
            .bind(status_int)
            .fetch_all(pool)
            .await
            .sql_context("Failed to get entries by status")?;

    rows.into_iter().map(|(id,)| ID::parse(&id)).collect()
}

/// Get all root entry IDs.
pub async fn all_roots(backend: &SqlxBackend) -> Result<Vec<ID>> {
    let pool = backend.pool();

    let rows: Vec<(String,)> = sqlx::query_as("SELECT id FROM entries WHERE is_root = 1")
        .fetch_all(pool)
        .await
        .sql_context("Failed to get all roots")?;

    rows.into_iter().map(|(id,)| ID::parse(&id)).collect()
}

/// Get all entries in a tree, sorted by height.
pub async fn get_tree(backend: &SqlxBackend, tree: &ID) -> Result<Vec<Entry>> {
    let pool = backend.pool();

    let rows: Vec<(Vec<u8>,)> = sqlx::query_as("SELECT entry_cbor FROM entries WHERE tree_id = $1")
        .bind(tree.to_string())
        .fetch_all(pool)
        .await
        .sql_context("Failed to get tree")?;

    let mut entries = Vec::with_capacity(rows.len());
    for (bytes,) in rows {
        let entry: Entry =
            serde_ipld_dagcbor::from_slice(&bytes).map_err(|e| BackendError::SqlxError {
                reason: format!("CBOR deserialization failed: {e}"),
                source: None,
            })?;
        entries.push(entry);
    }

    // Sort by height (heights are stored in entries)
    sorting::sort_entries_by_height(&mut entries);

    Ok(entries)
}

/// Get all entries in a store, sorted by height.
pub async fn get_store(backend: &SqlxBackend, tree: &ID, store: &str) -> Result<Vec<Entry>> {
    let pool = backend.pool();

    let rows: Vec<(Vec<u8>,)> = sqlx::query_as(
        "SELECT e.entry_cbor
         FROM entries e
         JOIN subtrees s ON s.entry_id = e.id
         WHERE e.tree_id = $1 AND s.store_name = $2",
    )
    .bind(tree.to_string())
    .bind(store)
    .fetch_all(pool)
    .await
    .sql_context("Failed to get store")?;

    let mut entries = Vec::with_capacity(rows.len());
    for (bytes,) in rows {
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

// === Instance Metadata ===

/// Get instance metadata if it exists.
pub async fn get_instance_metadata(backend: &SqlxBackend) -> Result<Option<InstanceMetadata>> {
    let pool = backend.pool();

    let row: Option<(String,)> =
        sqlx::query_as("SELECT data FROM instance_metadata WHERE singleton = 1")
            .fetch_optional(pool)
            .await
            .sql_context("Failed to get instance metadata")?;

    match row {
        Some((json,)) => {
            let metadata: InstanceMetadata = serde_json::from_str(&json)
                .map_err(|e| BackendError::DeserializationFailed { source: e })?;
            Ok(Some(metadata))
        }
        None => Ok(None),
    }
}

/// Set instance metadata.
pub async fn set_instance_metadata(
    backend: &SqlxBackend,
    metadata: &InstanceMetadata,
) -> Result<()> {
    let json = serde_json::to_string(metadata)
        .map_err(|e| BackendError::SerializationFailed { source: e })?;

    // A queued SQLite write can outlive its future. Do not dispatch a
    // commit until the write has acquired the writer slot and finished.
    let mut tx = backend
        .pool()
        .begin()
        .await
        .sql_context("Failed to begin instance metadata write")?;
    if backend.is_sqlite() {
        sqlx::query("INSERT OR REPLACE INTO instance_metadata (singleton, data) VALUES (1, $1)")
            .bind(&json)
            .execute(&mut *tx)
            .await
            .sql_context("Failed to set instance metadata")?;
    } else {
        sqlx::query(
            "INSERT INTO instance_metadata (singleton, data) VALUES (1, $1)
             ON CONFLICT (singleton) DO UPDATE SET data = EXCLUDED.data",
        )
        .bind(&json)
        .execute(&mut *tx)
        .await
        .sql_context("Failed to set instance metadata")?;
    }

    tx.commit()
        .await
        .sql_context("Failed to commit instance metadata write")
}

// === Instance Secrets ===

/// Get instance secrets if they exist.
pub async fn get_instance_secrets(backend: &SqlxBackend) -> Result<Option<InstanceSecrets>> {
    let pool = backend.pool();

    let row: Option<(String,)> =
        sqlx::query_as("SELECT data FROM instance_secrets WHERE singleton = 1")
            .fetch_optional(pool)
            .await
            .sql_context("Failed to get instance secrets")?;

    match row {
        Some((json,)) => {
            let secrets: InstanceSecrets = serde_json::from_str(&json)
                .map_err(|e| BackendError::DeserializationFailed { source: e })?;
            Ok(Some(secrets))
        }
        None => Ok(None),
    }
}

/// Set instance secrets.
pub async fn set_instance_secrets(backend: &SqlxBackend, secrets: &InstanceSecrets) -> Result<()> {
    let json = serde_json::to_string(secrets)
        .map_err(|e| BackendError::SerializationFailed { source: e })?;

    // Like metadata, secrets must not autocommit after a cancelled wait.
    let mut tx = backend
        .pool()
        .begin()
        .await
        .sql_context("Failed to begin instance secrets write")?;
    if backend.is_sqlite() {
        sqlx::query("INSERT OR REPLACE INTO instance_secrets (singleton, data) VALUES (1, $1)")
            .bind(&json)
            .execute(&mut *tx)
            .await
            .sql_context("Failed to set instance secrets")?;
    } else {
        sqlx::query(
            "INSERT INTO instance_secrets (singleton, data) VALUES (1, $1)
             ON CONFLICT (singleton) DO UPDATE SET data = EXCLUDED.data",
        )
        .bind(&json)
        .execute(&mut *tx)
        .await
        .sql_context("Failed to set instance secrets")?;
    }

    tx.commit()
        .await
        .sql_context("Failed to commit instance secrets write")
}
