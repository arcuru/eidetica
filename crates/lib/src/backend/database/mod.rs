//! Database-style backend implementations
//!
//! These backends provide persistent, queryable storage similar to traditional databases.

mod in_memory;
pub(crate) mod recency;
pub(crate) mod sorting;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub mod sql;
mod verification;

pub use in_memory::InMemory;
#[cfg(test)]
pub(crate) use in_memory::{FAIL_NON_FAILED_SNAPSHOT, ReadEvent};
#[cfg(feature = "postgres")]
pub use sql::Postgres;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub use sql::{DbKind, SqlxBackend};
#[cfg(feature = "sqlite")]
pub use sql::{Sqlite, SqliteCache, SqliteCheckpoint};
