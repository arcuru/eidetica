//! Database-style backend implementations
//!
//! These backends provide persistent, queryable storage similar to traditional databases.

mod in_memory;
pub(crate) mod recency;
pub(crate) mod sorting;
#[cfg(any(feature = "sqlite", feature = "postgres"))]
pub mod sql;
mod verification;

#[cfg(test)]
mod capture_tests;

/// Current target only, never a substitute for an adopted Identity cut.
/// `None` means there is no nonempty Verified main frontier. Both complete
/// sets share one observation and each must fit `max_tips` independently.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "internal Capture primitive pending bounded Settings evidence"
    )
)]
pub(crate) trait CaptureFrontiers: crate::backend::BackendImpl {
    async fn capture_frontiers(
        &self,
        tree: &crate::ID,
        max_tips: usize,
    ) -> crate::Result<Option<(crate::Snapshot, crate::Snapshot)>>;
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
