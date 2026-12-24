//!
//! Eidetica: A decentralized database designed to "Remember Everything".
//! This library provides the core components for building and interacting with Eidetica instances.
//!
//! ## Core Concepts
//!
//! Eidetica is built around several key concepts:
//!
//! * **Entries (`Entry`)**: The fundamental, content-addressable unit of data. Entries contain data for a main database and optional named stores.
//! * **Databases (`Database`)**: Like a traditional database or branch, representing a versioned collection of related entries identified by a root entry ID.
//! * **Backends (`backend::Backend`)**: A pluggable storage layer for persisting entries.
//! * **Instance (`Instance`)**: The main database struct that manages multiple databases and interacts with a backend.
//! * **CRDTs (`crdt::CRDT`)**: Conflict-free Replicated Data Types used for merging data from different entries, particularly for settings and store data.
//! * **Stores (`Store`)**: Named data structures within a database that provide specialized data access patterns, analogous to tables:
//!     * **DocStore (`store::DocStore`)**: A document-oriented store for structured data with path-based operations.
//!     * **Table (`store::Table`)**: A record-oriented store with automatic primary key generation, similar to a database table.
//!     * **YDoc (`store::YDoc`)**: A Y-CRDT based store for collaborative data structures (requires the "y-crdt" feature).
//! * **Merkle-CRDT**: The underlying principle combining Merkle DAGs (formed by entries and parent links) with CRDTs for efficient, decentralized data synchronization.

pub mod account;
pub mod auth;
pub mod backend;
pub mod clock;
pub mod constants;
pub mod crdt;
pub mod database;
pub mod entry;
pub mod height;
pub mod instance;
#[cfg(all(unix, feature = "service"))]
pub mod service;
pub mod snapshot;
pub mod state;
pub mod store;
pub mod sync;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
pub mod transaction;

pub use account::{Account, AccountSession};
pub use auth::crypto::{PrivateKey, PublicKey};
pub use clock::{Clock, SystemClock};
#[cfg(any(test, feature = "testing"))]
pub use clock::{ClockHold, FixedClock};
pub use database::{Database, DatabaseKey};
pub use entry::{Entry, ID};
pub use height::HeightStrategy;
pub use instance::{Instance, NewAccount, WeakInstance, WriteCallback, WriteSource};
pub use snapshot::Snapshot;
pub use store::{Registered, Store};
#[cfg(any(test, feature = "testing"))]
pub use testing::{Cluster, Peer};
/// Re-export fundamental types for easier access.
pub use transaction::Transaction;

/// Y-CRDT types re-exported for convenience when the "y-crdt" feature is enabled.
///
/// This module re-exports commonly used types from the `yrs` crate so that client code
/// doesn't need to add `yrs` as a separate dependency when using `YDoc`.
#[cfg(feature = "y-crdt")]
pub mod y_crdt {
    pub use yrs::*;
}

/// Result type used throughout the Eidetica library.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Common error type for the Eidetica library.
///
/// Match the variants you handle and use a fallback for future variants.
///
/// All domain-specific error variants are boxed to keep `Result<T, Error>` small
/// on the stack. The box allocation only occurs on the error (cold) path.
///
/// `#[error(transparent)]` works with `Box<impl Error>` because `thiserror`
/// delegates `Display` and `source()` through the wrapper.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    Serialize(#[from] serde_json::Error),

    /// Genesis committed, but a later database creation step failed.
    ///
    /// The ID identifies the committed root, not a replacement to create. The
    /// original error is retained in `source`; inspect it for cause/category.
    #[error("Database {root_id} was created, but setup failed: {source}")]
    DatabaseCreation {
        /// Exact committed genesis entry ID.
        root_id: Box<ID>,
        /// Failure after genesis committed.
        #[source]
        source: Box<Error>,
    },

    /// Structured authentication errors from the auth module
    #[error(transparent)]
    Auth(Box<auth::AuthError>),

    /// Structured database errors from the backend module
    #[error(transparent)]
    Backend(Box<backend::BackendError>),

    /// Structured base database errors from the instance module
    #[error(transparent)]
    Instance(Box<instance::InstanceError>),

    /// Structured CRDT errors from the crdt module
    #[error(transparent)]
    CRDT(Box<crdt::CRDTError>),

    /// Structured subtree errors from the store module
    #[error(transparent)]
    Store(Box<store::StoreError>),

    /// Structured transaction errors from the transaction module
    #[error(transparent)]
    Transaction(Box<transaction::TransactionError>),

    /// Serving a snapshot-bound State request failed.
    #[error(transparent)]
    State(state::StateError),

    /// Structured synchronization errors from the sync module
    #[error(transparent)]
    Sync(Box<sync::SyncError>),

    /// Structured entry errors from the entry module
    #[error(transparent)]
    Entry(Box<entry::EntryError>),

    /// Structured ID errors from the entry::id module
    #[error(transparent)]
    Id(Box<entry::id::IdError>),

    /// Structured account errors from the account module
    #[error(transparent)]
    Account(Box<account::AccountError>),
}

impl From<sync::SyncError> for Error {
    fn from(err: sync::SyncError) -> Self {
        Error::Sync(Box::new(err))
    }
}

impl From<entry::EntryError> for Error {
    fn from(err: entry::EntryError) -> Self {
        Error::Entry(Box::new(err))
    }
}

impl From<entry::id::IdError> for Error {
    fn from(err: entry::id::IdError) -> Self {
        Error::Id(Box::new(err))
    }
}

impl From<account::AccountError> for Error {
    fn from(err: account::AccountError) -> Self {
        Error::Account(Box::new(err))
    }
}

impl Error {
    /// The committed root when database creation failed after genesis.
    ///
    /// This is repair context, not an access grant or evidence that tracking,
    /// key registration, or sync setup completed. Errors before genesis is
    /// acknowledged retain their original form and return `None`; a transport
    /// failure during commit can still have an unknown outcome.
    pub fn created_database_id(&self) -> Option<&ID> {
        match self {
            Error::DatabaseCreation { root_id, .. } => Some(root_id),
            _ => None,
        }
    }

    pub(crate) fn after_database_creation(self, root_id: &ID) -> Self {
        Error::DatabaseCreation {
            root_id: Box::new(root_id.clone()),
            source: Box::new(self),
        }
    }

    /// Get the originating module for this error.
    pub fn module(&self) -> &'static str {
        match self {
            Error::Auth(_) => "auth",
            Error::Backend(_) => "backend",
            Error::Instance(_) => "instance",
            Error::CRDT(_) => "crdt",
            Error::Store(_) => "store",
            Error::Transaction(_) => "transaction",
            Error::State(_) => "state",
            Error::Sync(_) => "sync",
            Error::Entry(_) => "entry",
            Error::Id(_) => "id",
            Error::Account(_) => "account",
            Error::Io(_) => "io",
            Error::Serialize(_) => "serialize",
            Error::DatabaseCreation { .. } => "database",
        }
    }

    /// Check if this error indicates a resource was not found.
    pub fn is_not_found(&self) -> bool {
        match self {
            Error::Auth(auth_err) => auth_err.is_not_found(),
            Error::Backend(backend_err) => backend_err.is_not_found(),
            Error::Instance(base_err) => base_err.is_not_found(),
            Error::CRDT(crdt_err) => crdt_err.is_not_found(),
            Error::Store(store_err) => store_err.is_not_found(),
            Error::Sync(sync_err) => sync_err.is_not_found(),
            Error::Account(user_err) => user_err.is_not_found(),
            _ => false,
        }
    }

    /// Get the entry ID when this error identifies one backend entry.
    pub(crate) fn entry_id(&self) -> Option<&entry::ID> {
        match self {
            Error::Backend(error) => error.entry_id(),
            _ => None,
        }
    }

    /// Check if this error indicates permission was denied.
    pub fn is_permission_denied(&self) -> bool {
        match self {
            Error::Auth(auth_err) => auth_err.is_permission_denied(),
            Error::Transaction(transaction_err) => transaction_err.is_authentication_error(),
            Error::State(state::StateError::Denied) => true,
            _ => false,
        }
    }

    /// Check for an already-existing resource or a local Account transaction
    /// that needs a fresh state snapshot and authority proof.
    pub fn is_conflict(&self) -> bool {
        match self {
            Error::Instance(base_err) => base_err.is_already_exists(),
            Error::Transaction(error) => matches!(
                **error,
                transaction::TransactionError::LocalAccountStateConflict
            ),
            _ => false,
        }
    }

    /// Check if this error is authentication-related.
    pub fn is_authentication_error(&self) -> bool {
        match self {
            Error::Auth(_) => true,
            Error::State(state::StateError::Denied) => true,
            Error::Instance(base_err) => base_err.is_authentication_error(),
            Error::Transaction(transaction_err) => transaction_err.is_authentication_error(),
            _ => false,
        }
    }

    /// Check if this error is network-related.
    ///
    /// True for a peer that could not be reached, went quiet, or dropped the
    /// connection — as opposed to one that answered and refused. A caller
    /// deciding whether another request to the same peer is worth making wants
    /// this distinction: the first is worth retrying, the second is not.
    pub fn is_network_error(&self) -> bool {
        match self {
            Error::Sync(sync_err) => sync_err.is_network_error(),
            _ => false,
        }
    }

    /// Check if this error is database/backend-related.
    pub fn is_database_error(&self) -> bool {
        matches!(self, Error::Backend(_))
    }

    /// Check if this error indicates a data integrity issue.
    pub fn is_integrity_error(&self) -> bool {
        match self {
            Error::Backend(backend_err) => backend_err.is_integrity_error(),
            _ => false,
        }
    }

    /// Check if this error is I/O related.
    pub fn is_io_error(&self) -> bool {
        match self {
            Error::Io(_) => true,
            Error::Backend(backend_err) => backend_err.is_io_error(),
            _ => false,
        }
    }

    /// Check if this error is base database-related.
    pub fn is_base_database_error(&self) -> bool {
        matches!(self, Error::Instance(_))
    }

    /// Whether this error means the backend does not cache Store state as
    /// records — an old custom backend, not a failure. Only the
    /// `StoreStateStorageUnsupported` capability report matches; genuine
    /// storage errors never do.
    pub fn is_unsupported_store_state(&self) -> bool {
        matches!(self, Error::Backend(e) if e.is_unsupported_store_state())
    }

    /// Whether a derived materialization was definitely not retained.
    pub fn is_store_state_not_retained(&self) -> bool {
        matches!(self, Error::Backend(e) if e.is_store_state_not_retained())
    }

    /// Optional cache absence/refusal, not a storage, authentication or decode failure.
    pub fn is_optional_store_state_unavailable(&self) -> bool {
        self.is_unsupported_store_state() || self.is_store_state_not_retained()
    }

    /// Whether a previously resolved view has expired.
    pub fn is_invalid_store_state_view(&self) -> bool {
        matches!(self, Error::Backend(e) if e.is_invalid_store_state_view())
    }

    /// Check if this error is validation-related.
    pub fn is_validation_error(&self) -> bool {
        match self {
            Error::Id(_) => true, // ID errors are validation errors
            Error::Instance(base_err) => base_err.is_validation_error(),
            Error::Backend(backend_err) => backend_err.is_logical_error(),
            Error::Transaction(transaction_err) => transaction_err.is_validation_error(),
            Error::Entry(entry_err) => entry_err.is_validation_error(),
            _ => false,
        }
    }

    /// Check if this error is operation-related.
    pub fn is_operation_error(&self) -> bool {
        match self {
            Error::Instance(base_err) => base_err.is_operation_error(),
            Error::Store(store_err) => store_err.is_operation_error(),
            Error::Transaction(transaction_err) => transaction_err.is_validation_error(),
            _ => false,
        }
    }

    /// Check if this error is type-related.
    pub fn is_type_error(&self) -> bool {
        match self {
            Error::Store(store_err) => store_err.is_type_error(),
            _ => false,
        }
    }

    /// Check if this error is CRDT-related.
    pub fn is_crdt_error(&self) -> bool {
        matches!(self, Error::CRDT(_))
    }

    /// Check if this error is a CRDT merge failure.
    pub fn is_crdt_merge_error(&self) -> bool {
        match self {
            Error::CRDT(crdt_err) => crdt_err.is_merge_error(),
            _ => false,
        }
    }

    /// Check if this error is a CRDT serialization failure.
    pub fn is_crdt_serialization_error(&self) -> bool {
        match self {
            Error::CRDT(crdt_err) => crdt_err.is_serialization_error(),
            _ => false,
        }
    }

    /// Check if this error is a CRDT type mismatch.
    pub fn is_crdt_type_error(&self) -> bool {
        match self {
            Error::CRDT(crdt_err) => crdt_err.is_type_error(),
            _ => false,
        }
    }

    /// Check if this error is store-related.
    pub fn is_store_error(&self) -> bool {
        matches!(self, Error::Store(_))
    }

    /// Check if this error is a store serialization failure.
    pub fn is_store_serialization_error(&self) -> bool {
        match self {
            Error::Store(store_err) => store_err.is_serialization_error(),
            _ => false,
        }
    }

    /// Check if this error is a store type mismatch.
    pub fn is_store_type_error(&self) -> bool {
        match self {
            Error::Store(store_err) => store_err.is_type_error(),
            _ => false,
        }
    }

    /// Check if this error indicates an operation was already committed.
    pub fn is_already_committed(&self) -> bool {
        match self {
            Error::Transaction(transaction_err) => transaction_err.is_already_committed(),
            _ => false,
        }
    }

    /// Check if this error is related to entry operations.
    pub fn is_entry_error(&self) -> bool {
        match self {
            Error::Transaction(transaction_err) => transaction_err.is_entry_error(),
            Error::Entry(_) => true,
            _ => false,
        }
    }

    /// Check if this error is specifically about ID validation.
    pub fn is_id_error(&self) -> bool {
        matches!(self, Error::Id(_))
    }

    /// Check if this error is specifically about entry structure validation.
    pub fn is_entry_validation_error(&self) -> bool {
        match self {
            Error::Entry(entry_err) => entry_err.is_validation_error(),
            _ => false,
        }
    }

    /// Check if this error is specifically about entry serialization.
    pub fn is_entry_serialization_error(&self) -> bool {
        match self {
            Error::Entry(entry_err) => entry_err.is_serialization_error(),
            _ => false,
        }
    }
}
