//! Error types for the account system
use thiserror::Error;

use crate::entry::ID;

#[derive(Error, Debug)]
pub enum AccountError {
    #[error("Invalid installation-local account state")]
    InvalidLocalState,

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

    #[error(
        "Sign in as a distinct active replacement admin login with Admin on both system databases"
    )]
    ReplacementAdminRequired,

    #[error("Cannot change a named login's admin role: another login shares its signing key")]
    SharedLoginRoleKey,

    #[error("Cannot change the instance device key's role through login maintenance")]
    DeviceLoginRoleKey,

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

    #[error("Login or its local state changed concurrently; read back and retry")]
    LoginMaintenanceConflict,

    #[error("A signing-key rotation is pending for login {username}; resume it offline first")]
    LoginRotationPending { username: String },

    #[error("Signing-key rotation requires a fresh embedded instance without a daemon or sync")]
    LoginRotationRequiresOffline,

    #[error("Signing-key rotation does not match the recorded login, Account, keys, or Auth state")]
    LoginRotationMismatch,

    #[error(
        "Account Auth conflicts with the pending rotation; reconcile the direct grants before retrying (see account maintenance in the CLI guide)"
    )]
    LoginRotationAuthConflict,

    #[error(
        "Rotation requires an unshared, non-device login key with direct Account Admin and no instance-admin grant"
    )]
    LoginRotationUnsupported,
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
