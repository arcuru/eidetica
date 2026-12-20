//! Login CAS and state reservation use one history-pool lease. Ordinary state
//! DML conflicts with BEGIN IMMEDIATE or the PostgreSQL table lock below.
use sqlx::{Any, AnyPool, Connection, Transaction, pool::PoolConnection};

use super::{DbKind, SqlxBackend, SqlxResultExt, login_scan};
use crate::{
    Result,
    account::{AccountError, local_logins::directory},
    backend::BackendError,
};

impl SqlxBackend {
    pub(super) async fn compare_exchange_login(
        &self,
        name: &str,
        expected: Option<&[u8]>,
        replacement: &[u8],
    ) -> Result<bool> {
        // Don't queue an unbounded number of owned candidates or waiters
        // holding leases. Only the writer fence, not this permit, proves CAS.
        let permit = self
            .login_writer
            .clone()
            .acquire_owned()
            .await
            .expect("private semaphore");
        let pool = self.pool().clone();
        let kind = self.kind;
        #[cfg(feature = "sqlite")]
        let fence = match &self._owner {
            Some(super::StorageOwner::Sqlite { _lock, .. }) => Some(_lock.clone()),
            _ => None,
        };
        let name = name.to_owned();
        let expected = expected.map(<[u8]>::to_vec);
        let replacement = replacement.to_vec();

        // Cancellation now detaches the caller, never the transaction. Keep
        // SQLite ownership even if it was the last backend handle. PostgreSQL
        // sessions already carry shared advisory locks for their lifetime.
        tokio::spawn(async move {
            let _permit = permit;
            #[cfg(feature = "sqlite")]
            let _fence = fence;
            let mut lease = Lease {
                conn: pool.acquire().await.sql_context("Acquire login writer")?,
                pool,
                reusable: false,
            };
            let mut tx = match kind {
                DbKind::Sqlite => lease.conn.begin_with("BEGIN IMMEDIATE").await,
                DbKind::Postgres => lease.conn.begin().await,
            }
            .sql_context("Begin login write")?;
            let outcome = exchange(&mut tx, kind, &name, expected.as_deref(), &replacement).await;
            if matches!(outcome, Ok(true)) {
                tx.commit()
                    .await
                    .map_err(|_| BackendError::LocalLoginOutcomeUnknown)?;
            } else {
                tx.rollback().await.sql_context("Roll back login write")?;
            }
            lease.reusable = true;
            outcome
        })
        .await
        .map_err(|_| BackendError::LocalLoginOutcomeUnknown)?
    }
}

/// A dropped task or failed BEGIN/COMMIT/ROLLBACK must not return an uncertain
/// connection to another operation. Losing the only SQLite :memory: connection
/// destroys its contents: fail the pool closed rather than silently reconnect.
struct Lease {
    conn: PoolConnection<Any>,
    pool: AnyPool,
    reusable: bool,
}

impl Drop for Lease {
    fn drop(&mut self) {
        if !self.reusable {
            if self.pool.options().get_max_connections() == 1 {
                drop(self.pool.close());
            }
            self.conn.close_on_drop();
        }
    }
}

async fn exchange(
    tx: &mut Transaction<'_, Any>,
    kind: DbKind,
    name: &str,
    expected: Option<&[u8]>,
    replacement: &[u8],
) -> Result<bool> {
    if kind == DbKind::Postgres {
        if name.contains('\0') {
            return Err(AccountError::InvalidLocalState.into());
        }
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut **tx)
            .await
            .sql_context("Set login write isolation")?;
        sqlx::query("LOCK TABLE local_accounts IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut **tx)
            .await
            .sql_context("Lock login directory")?;
    }
    let observed: i64 = match expected {
        Some(bytes) => {
            sqlx::query_scalar("SELECT COUNT(*) FROM local_accounts WHERE name=$1 AND data=$2")
                .bind(name)
                .bind(bytes)
        }
        None => sqlx::query_scalar("SELECT COUNT(*) FROM local_accounts WHERE name=$1").bind(name),
    }
    .fetch_one(&mut **tx)
    .await
    .sql_context("Compare login slot")?;
    if observed != i64::from(expected.is_some()) {
        return Ok(false);
    }

    let reservation = directory::prepare(name, expected, replacement)?;
    if let Some(state) = &reservation {
        if kind == DbKind::Postgres && state.name.contains('\0') {
            return Err(AccountError::InvalidLocalState.into());
        }
        // SQLite's TEXT primary key can also hold a BLOB. Don't install
        // alongside an impostor in either file encoding or UTF-8.
        let occupied: i64 = match kind {
            DbKind::Sqlite => sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM local_accounts WHERE name=$1)
                     OR EXISTS(SELECT 1 FROM local_accounts WHERE name=CAST($1 AS BLOB))
                     OR EXISTS(SELECT 1 FROM local_accounts WHERE name=$2)",
            )
            .bind(&state.name)
            .bind(state.name.as_bytes()),
            DbKind::Postgres => {
                sqlx::query_scalar("SELECT COUNT(*) FROM local_accounts WHERE name=$1")
                    .bind(&state.name)
            }
        }
        .fetch_one(&mut **tx)
        .await
        .sql_context("Check login state slot")?;
        if occupied != 0 {
            return Err(AccountError::InvalidLocalState.into());
        }
    }
    login_scan::scan(tx, kind, reservation.as_ref().map(|s| s.id.as_str())).await?;
    if let Some(state) = reservation {
        insert(tx, name, replacement).await?;
        insert(tx, &state.name, &state.bytes).await?;
    } else {
        let update = sqlx::query("UPDATE local_accounts SET data=$1 WHERE name=$2")
            .bind(replacement)
            .bind(name)
            .execute(&mut **tx)
            .await
            .sql_context("Update login")?;
        if update.rows_affected() != 1 {
            return Err(AccountError::InvalidLocalState.into());
        }
    }
    Ok(true)
}

async fn insert(tx: &mut Transaction<'_, Any>, name: &str, data: &[u8]) -> Result<()> {
    let write = sqlx::query("INSERT INTO local_accounts (name,data) VALUES ($1,$2)")
        .bind(name)
        .bind(data)
        .execute(&mut **tx)
        .await
        .sql_context("Reserve login record")?;
    if write.rows_affected() != 1 {
        return Err(AccountError::InvalidLocalState.into());
    }
    Ok(())
}
