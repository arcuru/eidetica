//! Database-style backend implementations
//!
//! These backends provide persistent, queryable storage similar to traditional databases.

use std::sync::Arc;

use tokio::sync::OwnedMutexGuard;

use super::{BackendError, BackendImpl};
use crate::{Entry, Result};

mod in_memory;
pub(crate) mod recency;
pub(crate) mod sorting;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub mod sql;
mod verification;

/// Only for a newly admitted working Entry. Never fall back to two engine
/// transactions: pending working history cannot be promoted by a later read.
pub(crate) async fn commit_working(
    engine: Arc<dyn BackendImpl>,
    entry: Entry,
    root: OwnedMutexGuard<()>,
    proof: crate::account::local_db::WorkingProof,
) -> Result<OwnedMutexGuard<()>> {
    if let Some(memory) = engine.as_any().downcast_ref::<InMemory>() {
        memory.commit_working(entry)?;
        drop(proof);
        return Ok(root);
    }
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    if let Some(sql) = engine.as_any().downcast_ref::<SqlxBackend>() {
        use sql::SqlxResultExt;

        let tx = sql.prepare_working(&entry).await?;
        // Dropping a SQLx future cannot recall a dispatched COMMIT. Transfer
        // engine ownership and both locks to the task awaiting its outcome,
        // even if the caller stops waiting. Earlier cancellation rolls back.
        return tokio::spawn(async move {
            tx.commit()
                .await
                .sql_context("Failed to commit working entry")?;
            drop((engine, proof));
            Ok(root)
        })
        .await
        .map_err(std::io::Error::other)?;
    }
    Err(BackendError::LocalAccountStorageUnsupported.into())
}

#[cfg(test)]
tokio::task_local! {
    pub(crate) static FAIL_AFTER_INSERT: std::cell::OnceCell<crate::ID>;
}

#[cfg(test)]
fn after_insert(id: &crate::ID) -> Result<()> {
    if FAIL_AFTER_INSERT
        .try_with(|cell| cell.set(id.clone()).unwrap())
        .is_ok()
    {
        return Err(std::io::Error::other("interrupted before verification publication").into());
    }
    Ok(())
}

pub use in_memory::InMemory;
#[cfg(test)]
pub(crate) use in_memory::ReadEvent;
#[cfg(feature = "postgres")]
pub use sql::Postgres;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub use sql::{DbKind, SqlxBackend};
#[cfg(feature = "sqlite")]
pub use sql::{Sqlite, SqliteCache, SqliteCheckpoint};
