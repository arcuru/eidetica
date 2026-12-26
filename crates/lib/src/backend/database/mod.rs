//! Database-style backend implementations
//!
//! These backends provide persistent, queryable storage similar to traditional databases.

use std::sync::Arc;

use super::{BackendError, BackendImpl};
use crate::{Entry, Result};

mod in_memory;
pub(crate) mod recency;
pub(crate) mod sorting;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub mod sql;
mod verification;

type PendingCommit = std::pin::Pin<Box<dyn Future<Output = Result<()>> + Send>>;

/// Only for a newly admitted working Entry. Never fall back to two engine
/// transactions: pending working history cannot be promoted by a later read.
pub(crate) async fn prepare_working(
    engine: Arc<dyn BackendImpl>,
    entry: Entry,
    proof: crate::account::local_db::WorkingProof,
) -> Result<Option<PendingCommit>> {
    if let Some(memory) = engine.as_any().downcast_ref::<InMemory>() {
        memory.commit_working(entry)?;
        drop(proof);
        return Ok(None);
    }
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    if let Some(sql) = engine.as_any().downcast_ref::<SqlxBackend>() {
        use sql::SqlxResultExt;

        let tx = sql.prepare_working(&entry).await?;
        // Return the unpolled COMMIT with the proof locks. The Instance
        // transfers it and publication together to one cancellation owner.
        return Ok(Some(Box::pin(async move {
            tx.commit()
                .await
                .sql_context("Failed to commit working entry")?;
            drop((engine, proof));
            Ok(())
        })));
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
