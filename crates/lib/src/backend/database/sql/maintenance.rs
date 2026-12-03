//! WAL maintenance for the SQLite history file, under its existing storage claim.

use sqlx::{Any, pool::PoolConnection};

use super::{SqlxBackend, SqlxResultExt, StorageOwner};
use crate::{Result, backend::BackendError};

// Use the physical length: a WAL SQLite has rewound for reuse can still occupy
// the space of a previous burst even when it contains few current frames.
const WAL_LIMIT_BYTES: u64 = 4 * 1024 * 1024;

/// Result of a SQLite WAL checkpoint attempt on the history file.
#[derive(Debug, serde::Serialize)]
pub struct SqliteCheckpoint {
    /// Frames in the WAL when sampled, if SQLite could report a count.
    pub wal_pages: Option<u64>,
    /// Frames backfilled at the passive sample, including any earlier backfill.
    pub checkpointed_pages: Option<u64>,
    /// A concurrent reader, writer or checkpoint prevented truncation.
    pub busy: bool,
    /// SQLite completed a truncating checkpoint.
    pub truncated: bool,
}

impl SqlxBackend {
    /// Try to truncate a large history WAL without waiting for a pool slot or a
    /// SQLite writer/reader lock. `None` means this pass had no eligible file or
    /// no idle connection. The derived cache is not maintained by this method.
    pub async fn checkpoint_large_sqlite_wal(&self) -> Result<Option<SqliteCheckpoint>> {
        let Some(StorageOwner::Sqlite { path, .. }) = &self._owner else {
            return Ok(None);
        };
        let mut wal = path.as_os_str().to_owned();
        wal.push("-wal");
        match tokio::fs::metadata(wal).await {
            Ok(metadata) if metadata.len() >= WAL_LIMIT_BYTES => {}
            Ok(_) => return Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        }
        let Some(conn) = self.pool().try_acquire() else {
            return Ok(None);
        };
        checkpoint(conn).await.map(Some)
    }

    /// Checkpoint the history WAL on an exclusively held file-backed SQLite
    /// backend. If requested, first rewrite the history file to reclaim free
    /// pages. Full `VACUUM` is for offline use and may require substantial free
    /// disk space; it is never part of a periodic pass.
    pub async fn maintain_sqlite_offline(&mut self, vacuum: bool) -> Result<SqliteCheckpoint> {
        if !matches!(&self._owner, Some(StorageOwner::Sqlite { .. })) {
            return Err(BackendError::StateInconsistency {
                reason: "maintenance requires a file-backed SQLite history database".into(),
            }
            .into());
        }
        let mut conn = self
            .pool()
            .acquire()
            .await
            .sql_context("Failed to acquire SQLite maintenance connection")?;
        if vacuum {
            sqlx::query("VACUUM;")
                .execute(&mut *conn)
                .await
                .sql_context("Failed to vacuum SQLite history")?;
        }
        // VACUUM itself writes a large WAL; checkpoint after it, not before it.
        checkpoint(conn).await
    }
}

async fn checkpoint(mut conn: PoolConnection<Any>) -> Result<SqliteCheckpoint> {
    // Never return a connection with a changed busy handler to the pool, even
    // on a query error or cancellation. Close explicitly on the normal path.
    conn.close_on_drop();
    let result = checkpoint_connection(&mut conn).await;
    let closed = conn
        .close()
        .await
        .sql_context("Failed to close SQLite maintenance connection");
    let report = result?;
    closed?;
    Ok(report)
}

async fn checkpoint_connection(conn: &mut sqlx::AnyConnection) -> Result<SqliteCheckpoint> {
    sqlx::query("PRAGMA busy_timeout = 0;")
        .execute(&mut *conn)
        .await
        .sql_context("Failed to disable SQLite maintenance lock waits")?;
    let (probe_busy, pages, backfilled): (i64, i64, i64) =
        sqlx::query_as("PRAGMA main.wal_checkpoint(PASSIVE);")
            .fetch_one(&mut *conn)
            .await
            .sql_context("Failed to sample SQLite WAL")?;
    let (busy, truncated) = if probe_busy != 0 {
        (true, false)
    } else {
        // A successful TRUNCATE reports zero frames. Preserve the counts from
        // the passive sample, rather than treating that zero as its work count.
        let (busy, remaining, _): (i64, i64, i64) =
            sqlx::query_as("PRAGMA main.wal_checkpoint(TRUNCATE);")
                .fetch_one(conn)
                .await
                .sql_context("Failed to truncate SQLite WAL")?;
        (busy != 0, busy == 0 && remaining == 0)
    };
    Ok(SqliteCheckpoint {
        wal_pages: u64::try_from(pages).ok(),
        checkpointed_pages: u64::try_from(backfilled).ok(),
        busy,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn large_wal_retries_after_contending_reader_and_preserves_counts() {
        let dir = tempfile::tempdir().unwrap();
        let backend = SqlxBackend::open_sqlite(dir.path().join("history.db"))
            .await
            .unwrap();
        let wal = dir.path().join("history.db-wal");
        let mut writer = backend.pool().acquire().await.unwrap();
        sqlx::query("CREATE TABLE samples (payload BLOB);")
            .execute(&mut *writer)
            .await
            .unwrap();
        writer.return_to_pool().await;
        let small = std::fs::metadata(&wal).unwrap().len();
        assert!(small > 0 && small < WAL_LIMIT_BYTES);
        assert!(
            backend
                .checkpoint_large_sqlite_wal()
                .await
                .unwrap()
                .is_none()
        );
        let mut writer = backend.pool().acquire().await.unwrap();
        sqlx::query("PRAGMA wal_autocheckpoint = 0;")
            .execute(&mut *writer)
            .await
            .unwrap();
        sqlx::query("INSERT INTO samples VALUES (zeroblob(6 * 1024 * 1024));")
            .execute(&mut *writer)
            .await
            .unwrap();
        // Reuse the large WAL for a small commit. Its current frame count no
        // longer reflects the disk space the next checkpoint should reclaim.
        sqlx::query("PRAGMA main.wal_checkpoint(PASSIVE);")
            .fetch_one(&mut *writer)
            .await
            .unwrap();
        sqlx::query("INSERT INTO samples VALUES (zeroblob(32));")
            .execute(&mut *writer)
            .await
            .unwrap();
        let mut reader = backend.pool().begin().await.unwrap();
        let size: i64 = sqlx::query_scalar("SELECT sum(length(payload)) FROM samples;")
            .fetch_one(&mut *reader)
            .await
            .unwrap();
        assert_eq!(size, 6 * 1024 * 1024 + 32);
        writer.return_to_pool().await;

        assert!(std::fs::metadata(&wal).unwrap().len() >= WAL_LIMIT_BYTES);
        let report = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            backend.checkpoint_large_sqlite_wal(),
        )
        .await
        .expect("checkpoint must not wait for the writer busy timeout")
        .unwrap()
        .unwrap();
        assert!(report.busy && !report.truncated);
        assert!(report.wal_pages.unwrap() < 1_000);
        assert!(std::fs::metadata(&wal).unwrap().len() >= WAL_LIMIT_BYTES);

        reader.rollback().await.unwrap();
        // Ensure an idle slot is observable before the next opportunistic pass.
        backend
            .pool()
            .acquire()
            .await
            .unwrap()
            .return_to_pool()
            .await;
        let report = backend
            .checkpoint_large_sqlite_wal()
            .await
            .unwrap()
            .unwrap();
        assert!(!report.busy && report.truncated);
        assert!(report.wal_pages.unwrap() > 0);
        assert_eq!(report.checkpointed_pages, report.wal_pages);
        assert_eq!(std::fs::metadata(&wal).unwrap().len(), 0);
    }

    #[tokio::test]
    async fn offline_vacuum_compacts_history_and_truncates_its_wal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("history.db");
        let mut backend = SqlxBackend::open_sqlite(&path).await.unwrap();
        sqlx::raw_sql(
            "CREATE TABLE samples (payload BLOB); \
             INSERT INTO samples VALUES (zeroblob(1048576)); DELETE FROM samples;",
        )
        .execute(backend.pool())
        .await
        .unwrap();
        let report = backend.maintain_sqlite_offline(false).await.unwrap();
        assert!(report.truncated);
        let before = std::fs::metadata(&path).unwrap().len();
        let report = backend.maintain_sqlite_offline(true).await.unwrap();
        assert!(report.truncated);
        assert!(std::fs::metadata(&path).unwrap().len() < before);
        match std::fs::metadata(dir.path().join("history.db-wal")) {
            Ok(wal) => assert_eq!(wal.len(), 0),
            Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::NotFound),
        }
    }
}
