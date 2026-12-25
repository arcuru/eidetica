//! Account system for Eidetica.
//!
//! Provides AccountSession access with per-account key storage, database tracking,
//! and sync preferences.
//!
//! An [`Account`] is the root database of a person, group or app, reached
//! through [`AccountSession::account`]. Its root ID is distinct from the
//! instance-local login UUID. Applications store and open direct database
//! references through the session ([`AccountSession::set_reference`],
//! [`AccountSession::open_reference`]); references confer no authority.
//! An [`Identity`] declares keys in a separate database. Reading public Identity
//! history does not grant membership, and a direct key needs no Identity.
//!
//! Credentials, key mappings and activation preferences are installation-local;
//! Account Entries carry references and public Auth. To reuse an Account on another
//! installation, authorize its own key on the same root, not by copying credentials.
//! See the [linked Account guide](https://docs.eidetica.dev/user_guide/linked_accounts.html).
//!
//! # Architecture
//!
//! - **[`Instance`](crate::Instance)**: Manages infrastructure (local login records, system databases, backends)
//! - **[`AccountSession`]**: Handles contextual operations (database access, key management) via sessions
//!
//! Native local records hold authenticated [`CredentialBundle`] credentials and
//! per-login tracking. They are not Entries or inputs to Account sync.
//! [`AccountSession::from_signer`] opens a session with an already bound
//! [`AccountSigner`] instead; neither a wrapped bundle nor a registered login is required.
//! The Account's private database stores application references and public Auth;
//! the existing device-Read grant is retained without redesigning device authority.
//!
//! # Key Management
//!
//! Keys default to Ed25519. Login bundles are encrypted at rest using the login's password
//! (Argon2id key derivation + AES-256-GCM). Decryption failure IS password verification —
//! no separate password hash is stored. An empty password gives a bundle holder no
//! meaningful confidentiality. Tracking can discover a SigKey mapping for a key; the
//! mapping is a hint, not a grant. Each database verifies its own Auth and proof history.
//!
//! # Sync Settings
//!
//! Per-database sync preferences ([`types::SyncSettings`]):
//! - `sync_enabled`: Master switch
//! - `sync_on_commit`: Trigger sync on each commit
//! - `interval_seconds`: Periodic sync interval
//!
//! When multiple accounts track the same database, settings are merged to use the most aggressive settings.

pub mod admin;
mod credentials;
pub mod crypto;
mod identity;
mod signer;
pub use credentials::{CredentialBundle, UnlockedCredentials};
pub use identity::{Identity, IdentityRegistration};
pub use signer::AccountSigner;
pub mod errors;
pub mod key_manager;
pub(crate) mod local_logins;
pub(crate) mod local_state;
mod root;
pub mod session;
mod sharing;
pub mod system_databases;
pub mod types;

pub use admin::{
    DatabaseStorage, InstanceAdmin, InstanceStorageReport, StorageReason, StorageReasonKind,
    StorageRetainer,
};
pub use errors::AccountError;
pub use key_manager::AccountKeyManager;
pub use root::Account;
pub use session::{AccountSession, DatabaseBuilder};
pub(crate) use sharing::ticket_locator;
pub use types::*;
