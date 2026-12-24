//! Error types for the account system
use thiserror::Error;

use crate::entry::ID;

#[derive(Error, Debug)]
pub enum AccountError {
    #[error("Invalid installation-local account state")]
    InvalidLocalState,

    #[error("Periodic sync interval must be greater than zero")]
    InvalidSyncInterval,

    #[error("Opaque sync properties cannot be stored in shared local Account state")]
    UnclassifiedLocalProperties,

    #[error("Offline restore held for Account {account_id}: {reason}")]
    OfflineRestoreHeld {
        account_id: ID,
        reason: &'static str,
    },

    #[error(
        "Native per-login Account state is unavailable on storage using managed local Account state"
    )]
    NativeLocalStateOnManagedStorage,

    #[error("Invalid local Account state database: {reason}")]
    InvalidLocalAccountDatabase { reason: String },

    #[error("Local Account state kept changing during a read; retry")]
    LocalStateContended,

    #[error("Local Account state is unavailable: {reason}")]
    LocalStateUnavailable { reason: String },

    #[error(
        "Private Account state persisted, but the working-state update did not complete: {source}"
    )]
    LocalStatePartiallyUpdated { source: Box<crate::Error> },

    /// The signed working-set Entry may already be stored. Check its CID before retrying.
    #[error("Local Account state Entry {entry_id} was not acknowledged: {source}")]
    LocalStateCommitUnacknowledged {
        entry_id: ID,
        source: Box<crate::Error>,
    },

    /// Custody is durable; log in again rather than replaying the import.
    #[error(
        "Key {key_id} is held, but its working state or session refresh is incomplete: {source}"
    )]
    KeyMetadataIncomplete {
        key_id: String,
        source: Box<crate::Error>,
    },

    #[error(
        "Local Account state Entry {entry_id} committed, but sync reconciliation failed: {source}"
    )]
    LocalStateSyncPending {
        entry_id: ID,
        source: Box<crate::Error>,
    },

    #[error("Account not found: {username}")]
    AccountNotFound { username: String },

    #[error("Username already exists: {username}")]
    LoginNameAlreadyExists { username: String },

    #[error(
        "Multiple accounts detected with username '{username}' ({count} found). This indicates a race condition during account creation. Manual intervention required."
    )]
    DuplicateAccountsDetected { username: String, count: usize },

    #[error("Key not found: {key_id}")]
    KeyNotFound { key_id: String },

    #[error("Key already exists: {key_id}")]
    KeyAlreadyExists { key_id: String },

    #[error("Encryption failed: {reason}")]
    EncryptionFailed { reason: String },

    #[error("Decryption failed: {reason}")]
    DecryptionFailed { reason: String },

    #[error("Operation requires admin permission")]
    InsufficientPermissions,

    #[error("No admin key available for database: {database_id}")]
    NoAdminKey { database_id: ID },

    #[error("Database not tracked: {database_id}")]
    DatabaseNotTracked { database_id: ID },

    #[error("This account is not sharing database: {database_id}")]
    DatabaseNotShared { database_id: ID },

    #[error(
        "Database handle lacks the account capability required to manage sharing: {database_id}"
    )]
    MissingDatabaseCapability { database_id: ID },

    #[error("Database not found by name: {name}")]
    DatabaseNotFoundByName { name: String },

    #[error("Account disabled: {username}")]
    AccountDisabled { username: String },

    #[error("Invalid salt length: expected {expected}, got {actual}")]
    InvalidSaltLength { expected: usize, actual: usize },

    #[error("Invalid nonce length: expected {expected}, got {actual}")]
    InvalidNonceLength { expected: usize, actual: usize },

    #[error("No key found for database: {database_id}")]
    NoKeyForDatabase { database_id: ID },

    #[error("No SigKey mapping found for key {key_id} in database {database_id}")]
    NoSigKeyMapping { key_id: String, database_id: ID },

    #[error("No SigKey found for key {key_id} in database {database_id}")]
    NoSigKeyFound { key_id: String, database_id: ID },

    #[error(
        "Database access pending for {database_id}: a key mapping exists but the database has no local data yet \
         (the bootstrap request may be awaiting approval, or the database has not synced)"
    )]
    DatabaseAccessPending { database_id: ID },

    #[error("Invalid key format: {reason}")]
    InvalidKeyFormat { reason: String },

    #[error("No keys available for account")]
    NoKeysAvailable,

    #[error("Duplicate store name in DatabaseBuilder: {name}")]
    DuplicateBuilderStore { name: String },
    #[error("Identity already exists: {name}")]
    IdentityAlreadyExists { name: String },

    #[error("Identity not found: {name}")]
    IdentityNotFound { name: String },

    #[error("Account reference already exists: {name}")]
    AccountLinkAlreadyExists { name: String },

    #[error("Owned-app {step} failed: {source}")]
    OwnedAppSetup {
        step: &'static str,
        source: Box<crate::Error>,
    },

    #[error("Identity registration conflicts with the tracked root, key, or permission: {name}")]
    IdentityRegistrationConflict { name: String },

    #[error(
        "Identity registration failed for {name}: {registration}; local cleanup also failed: {cleanup}"
    )]
    IdentityRegistrationCleanupFailed {
        name: String,
        registration: Box<crate::Error>,
        cleanup: Box<crate::Error>,
    },
}

impl AccountError {
    /// Check if this error indicates a resource was not found.
    pub fn is_not_found(&self) -> bool {
        matches!(
            self,
            AccountError::AccountNotFound { .. }
                | AccountError::KeyNotFound { .. }
                | AccountError::DatabaseNotTracked { .. }
                | AccountError::DatabaseNotFoundByName { .. }
                | AccountError::IdentityNotFound { .. }
        )
    }
}
