//! Login CAS and atomic installation use one history-pool lease. Ordinary state
//! DML conflicts with BEGIN IMMEDIATE or the PostgreSQL table lock below.
use std::collections::BTreeSet;

use sqlx::{Any, AnyPool, Connection, Transaction, pool::PoolConnection};

use super::{DbKind, SqlxBackend, SqlxResultExt, login_scan, storage, verified};
use crate::{
    Error, ID, Result,
    account::{AccountError, local_logins::directory},
    backend::{BackendError, ValidatedInstall, VerificationStatus},
};

enum LoginWrite {
    Exchange {
        name: String,
        expected: Option<Vec<u8>>,
        replacement: Vec<u8>,
    },
    Install(Box<ValidatedInstall>),
}

enum LoginSlot {
    Stale,
    Replace,
    Reserve(directory::Reservation),
}

impl SqlxBackend {
    pub(super) async fn compare_exchange_login(
        &self,
        name: &str,
        expected: Option<&[u8]>,
        replacement: &[u8],
    ) -> Result<bool> {
        self.run_login_write(|| LoginWrite::Exchange {
            name: name.to_owned(),
            expected: expected.map(<[u8]>::to_vec),
            replacement: replacement.to_vec(),
        })
        .await
    }

    pub(super) async fn install_login(&self, install: &ValidatedInstall) -> Result<()> {
        self.run_login_write(|| LoginWrite::Install(Box::new(install.clone())))
            .await?;
        Ok(())
    }

    pub(super) async fn check_login(&self, name: &str, bytes: &[u8]) -> Result<()> {
        check_name(self.kind, name)?;
        let mut tx = self.pool().begin().await.sql_context("Begin login check")?;
        // The directory scan can replay rows. Unlike the writer, preflight
        // needs only a consistent snapshot, not a fence against later changes.
        if self.kind == DbKind::Postgres {
            sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                .execute(&mut *tx)
                .await
                .sql_context("Set login check isolation")?;
        }
        let outcome = reservation(&mut tx, self.kind, name, bytes).await;
        tx.rollback().await.sql_context("End login check")?;
        outcome.map(|_| ())
    }

    async fn run_login_write(&self, prepare: impl FnOnce() -> LoginWrite + Send) -> Result<bool> {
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
        let write = prepare();
        let is_install = matches!(&write, LoginWrite::Install(_));
        let outcome_unknown = move || -> Error {
            if is_install {
                AccountError::ProvisionOutcomeUnknown.into()
            } else {
                BackendError::LocalLoginOutcomeUnknown.into()
            }
        };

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
            let outcome = match write {
                LoginWrite::Exchange {
                    name,
                    expected,
                    replacement,
                } => exchange(&mut tx, kind, &name, expected.as_deref(), &replacement).await,
                LoginWrite::Install(install) => {
                    install_in_tx(&mut tx, kind, &install).await.map(|()| true)
                }
            };
            if matches!(outcome, Ok(true)) {
                tx.commit().await.map_err(|_| outcome_unknown())?;
            } else {
                tx.rollback().await.sql_context("Roll back login write")?;
            }
            lease.reusable = true;
            outcome
        })
        .await
        .map_err(|_| outcome_unknown())?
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

fn check_name(kind: DbKind, name: &str) -> Result<()> {
    if kind == DbKind::Postgres && name.contains('\0') {
        return Err(AccountError::InvalidLocalState.into());
    }
    Ok(())
}

async fn lock_directory(tx: &mut Transaction<'_, Any>, kind: DbKind, name: &str) -> Result<()> {
    check_name(kind, name)?;
    if kind == DbKind::Postgres {
        sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut **tx)
            .await
            .sql_context("Set login write isolation")?;
        sqlx::query("LOCK TABLE local_accounts IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut **tx)
            .await
            .sql_context("Lock login directory")?;
    }
    Ok(())
}

async fn login_slot(
    tx: &mut Transaction<'_, Any>,
    kind: DbKind,
    name: &str,
    expected: Option<&[u8]>,
    replacement: &[u8],
) -> Result<LoginSlot> {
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
        return Ok(LoginSlot::Stale);
    }

    let reservation = directory::prepare(name, expected, replacement)?;
    if let Some(state) = &reservation {
        check_name(kind, &state.name)?;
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
    Ok(match reservation {
        Some(state) => LoginSlot::Reserve(state),
        None => LoginSlot::Replace,
    })
}

async fn reservation(
    tx: &mut Transaction<'_, Any>,
    kind: DbKind,
    name: &str,
    bytes: &[u8],
) -> Result<directory::Reservation> {
    match login_slot(tx, kind, name, None, bytes).await? {
        LoginSlot::Reserve(state) => Ok(state),
        LoginSlot::Stale => Err(directory::occupied_name(name).into()),
        LoginSlot::Replace => Err(AccountError::InvalidLocalState.into()),
    }
}

async fn exchange(
    tx: &mut Transaction<'_, Any>,
    kind: DbKind,
    name: &str,
    expected: Option<&[u8]>,
    replacement: &[u8],
) -> Result<bool> {
    lock_directory(tx, kind, name).await?;
    match login_slot(tx, kind, name, expected, replacement).await? {
        LoginSlot::Stale => return Ok(false),
        LoginSlot::Reserve(state) => insert_reserved(tx, name, replacement, &state).await?,
        LoginSlot::Replace => {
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
    }
    Ok(true)
}

async fn install_in_tx(
    tx: &mut Transaction<'_, Any>,
    kind: DbKind,
    install: &ValidatedInstall,
) -> Result<()> {
    lock_directory(tx, kind, &install.name).await?;
    let state = reservation(tx, kind, &install.name, &install.bytes).await?;

    let trees: BTreeSet<_> = install
        .cuts
        .iter()
        .chain(&install.pins)
        .map(|(tree, _)| tree)
        .chain(install.genesis.iter().map(|entry| entry.id_ref()))
        .collect();
    for tree in trees {
        verified::lock_tree(kind, tx, tree).await?;
    }
    recheck_evidence(tx, install).await?;

    if let Some(entry) = &install.genesis {
        let id = entry.id_ref();
        if !entry.is_root() || genesis_occupied(tx, id).await? {
            return Err(AccountError::InvalidLocalState.into());
        }
        let bytes = storage::encode_for_put(entry)?;
        if !storage::put_in_tx(kind, tx, id, entry, &bytes).await? {
            return Err(AccountError::InvalidLocalState.into());
        }
        verified::promote_in_tx(tx, id, id, entry).await?;
        // A trigger may suppress a write without returning a driver error.
        check_verified_member(tx, id, id, true).await?;
    }

    insert_reserved(tx, &install.name, &install.bytes, &state).await
}

async fn recheck_evidence(tx: &mut Transaction<'_, Any>, install: &ValidatedInstall) -> Result<()> {
    for (tree, tips) in &install.cuts {
        let tips: BTreeSet<_> = tips.iter().collect();
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM verified_tips WHERE tree_id=$1")
            .bind(tree.to_string())
            .fetch_one(&mut **tx)
            .await
            .sql_context("Count verified tips for login install")?;
        if usize::try_from(count).ok() != Some(tips.len()) {
            return Err(AccountError::InvalidLocalState.into());
        }
        for tip in tips {
            check_verified_member(tx, tree, tip, true).await?;
        }
    }
    for (tree, pins) in &install.pins {
        for pin in pins {
            check_verified_member(tx, tree, pin, false).await?;
        }
    }
    Ok(())
}

async fn check_verified_member(
    tx: &mut Transaction<'_, Any>,
    tree: &ID,
    id: &ID,
    must_be_tip: bool,
) -> Result<()> {
    let sql = if must_be_tip {
        "SELECT COUNT(*) FROM entries e JOIN verified_tips t
         ON t.tree_id=e.tree_id AND t.entry_id=e.id
         WHERE e.tree_id=$1 AND e.id=$2 AND e.verification_status=$3"
    } else {
        "SELECT COUNT(*) FROM entries e
         WHERE e.tree_id=$1 AND e.id=$2 AND e.verification_status=$3"
    };
    let count: i64 = sqlx::query_scalar(sql)
        .bind(tree.to_string())
        .bind(id.to_string())
        .bind(VerificationStatus::Verified.as_db_int())
        .fetch_one(&mut **tx)
        .await
        .sql_context("Check verified member for login install")?;
    if count != 1 {
        return Err(AccountError::InvalidLocalState.into());
    }
    Ok(())
}

async fn genesis_occupied(tx: &mut Transaction<'_, Any>, id: &ID) -> Result<bool> {
    // Don't adopt an existing entry (of any status), a rootless tree, or
    // orphaned history/index rows that ordinary put could otherwise reuse.
    let occupied: i32 = sqlx::query_scalar(
        "SELECT 1 WHERE
              EXISTS(SELECT 1 FROM entries WHERE tree_id=$1 OR id=$1)
           OR EXISTS(SELECT 1 FROM subtrees WHERE tree_id=$1 OR entry_id=$1)
           OR EXISTS(SELECT 1 FROM tree_parents WHERE child_id=$1 OR parent_id=$1)
           OR EXISTS(SELECT 1 FROM store_parents WHERE child_id=$1 OR parent_id=$1)
           OR EXISTS(SELECT 1 FROM tips WHERE tree_id=$1 OR entry_id=$1)
           OR EXISTS(SELECT 1 FROM verified_tips WHERE tree_id=$1 OR entry_id=$1)
           OR EXISTS(SELECT 1 FROM verified_index_parents WHERE tree_id=$1 OR entry_id=$1)
           OR EXISTS(SELECT 1 FROM non_failed_tips WHERE tree_id=$1 OR entry_id=$1)",
    )
    .bind(id.to_string())
    .fetch_optional(&mut **tx)
    .await
    .sql_context("Check genesis occupancy for login install")?
    .unwrap_or(0);
    Ok(occupied != 0)
}

async fn insert_reserved(
    tx: &mut Transaction<'_, Any>,
    name: &str,
    bytes: &[u8],
    state: &directory::Reservation,
) -> Result<()> {
    insert(tx, name, bytes).await?;
    insert(tx, &state.name, &state.bytes).await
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
