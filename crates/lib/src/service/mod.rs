//! Local service (daemon) mode for Eidetica.
//!
//! This module enables running Eidetica as a local daemon that serves an Instance
//! to multiple client processes over a Unix domain socket. The primary motivation is
//! shared storage: multiple CLI tools and applications can operate on the same
//! Eidetica data without each process opening its own backend.
//!
//! ## Architecture
//!
//! The RPC boundary sits at the storage operation level. A `RemoteConnection` forwards
//! all operations over a Unix socket to the daemon, backing the `RemoteBackend` seam impl.
//! `Instance::connect(path)` loads `InstanceMetadata` from the remote backend,
//! then constructs an Instance with no local secrets.
//!
//! ## Security Model
//!
//! Client-side signing. The daemon stores and serves encrypted key material and
//! signed entries. Socket clients keep plaintext signing keys and passwords
//! client-side, including when the standalone dashboard is the socket client.
//!
//! Caller-held signers can authenticate through `SignerChallenge` plus
//! `TrustedLoginProve`, without reading or registering a daemon login record.
//! This proves possession, not Account authority; ordinary per-tree Auth applies.
//!
//! - **Hosted keys unlock client-side**: the initial login challenge includes the
//!   encrypted `AccountCredentials` and associated login metadata before proof of
//!   possession. Only the exact authenticated login can read its updated bundle
//!   and tracking state. The client derives the wrapping key, unlocks and signs
//!   locally; its private keys and passwords do not cross the Unix socket.
//! - **Authentication via challenge-response**: when the daemon needs to prove a
//!   connecting client controls a user account, the daemon issues a fresh random
//!   challenge per session and the client signs it with the user's root key. The
//!   daemon verifies against the login record's public key. No password
//!   is sent over the wire; successful decryption of the user's signing key on the
//!   client *is* password verification.
//! - **Encrypted stores**: per-database encrypted CRDTs
//!   (e.g. `PasswordStore`) merge as `Vec<EncryptedBlob>` — the daemon participates
//!   in storage and sync without needing a content encryption key. Clients
//!   decrypt and merge in-process and may write the result back as an encrypted
//!   cache entry.
//! - **Filesystem permissions**: missing socket directories are created with
//!   mode 0700. An existing parent must be owned by the daemon user, must not
//!   be writable by group or others, and must have no symlinked path component.
//!   The socket is mode 0660; the parent's group and traversal bits may grant
//!   trusted group members the full service API.
//!
//! This is not hostile-client isolation. Empty-password wrapping gives a bundle
//! holder no meaningful confidentiality. The combined web dashboard
//! (`eidetica daemon --dashboard`) handles browser passwords and holds unlocked
//! Account sessions in the daemon process. See the
//! [service security model](https://docs.eidetica.dev/internal/service.html#security-model).
//!
//! ## Write Coordination
//!
//! Client writes travel as `DatabaseOp::SubmitSignedEntry` — the daemon stores
//! the entry `Unverified`, then runs its own verification pass before the
//! entry is exposed on any default read. A successful acknowledgment requires
//! that exact Entry to become Verified; an error does not roll back stored input.
//!
//! The daemon is the sole publisher for connected watches. Each
//! [`Database::on_write`](crate::Database::on_write) registration sends a
//! distinct `SubscribeWrites { subscription_id, scope }`, receives an ordered
//! initial Snapshot, then selected-frontier changes. The reader offers each
//! notification to that registration's bounded latest-wins mailbox without
//! invoking or awaiting user work. Local watches use the same dispatcher.
//! Neither local nor service commits wait for application callbacks.
//! Dropping a callback cancels its local work and defers wire cancellation to
//! a sweep; disconnect releases every daemon registration. v0.1 peers must
//! match the required handshake version/revision; there is no legacy fallback.
//!
//! ## V1 Limitations
//!
//! - **`enable_sync()` on remote Instance**: A silent no-op (returns `Ok(())`)
//!   rather than building a client-side sync module that would race the
//!   daemon's own sync. The daemon runs its persisted sync lifecycle, but
//!   clients cannot administer transports or peers over the current wire
//!   surface. [`AccountSession::join`](crate::account::AccountSession::join) requests access;
//!   [`AccountSession::passive_read`](crate::account::AccountSession::passive_read) pulls
//!   through an existing delegation. Clients sign both kinds of request locally.

pub mod client;
pub mod error;
pub mod protocol;
#[cfg(feature = "service-read-v1")]
pub mod read_v1;
pub mod server;

pub use client::RemoteConnection;
pub use server::ServiceServer;

use std::path::PathBuf;

use crate::{Database, Entry, ID, Instance, backend::VerificationStatus, instance::WriteSource};

/// Shared by the service transports. The daemon owns both the initial status
/// and the verification pass. Stored input is not a successful commit.
async fn admit_signed_entry(
    instance: &Instance,
    database: &ID,
    entry: Entry,
) -> crate::Result<bool> {
    let id = entry.id();
    instance
        .put_entry(
            database,
            VerificationStatus::Unverified,
            entry,
            WriteSource::Local,
        )
        .await?;
    Database::open(instance, database)
        .await?
        .verify_with_source(WriteSource::Local)
        .await?;
    Ok(instance
        .require_local_engine()?
        .get_verification_status(&id)
        .await?
        == VerificationStatus::Verified)
}

/// Default socket path for the Eidetica service.
///
/// Resolution order:
/// 1. `EIDETICA_SOCKET` environment variable, if set.
/// 2. `$XDG_RUNTIME_DIR/eidetica/service.sock`, if `XDG_RUNTIME_DIR` is set
///    (the standard Linux convention).
/// 3. `/tmp/eidetica-$USER/service.sock` as a last-resort fallback.
///
/// Used by the daemon CLI to choose where to bind and by
/// [`default_socket_url`] to construct the equivalent `unix://` URL for
/// `Instance::connect`.
pub fn default_socket_path() -> PathBuf {
    if let Ok(socket) = std::env::var("EIDETICA_SOCKET") {
        return PathBuf::from(socket);
    }
    if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
        PathBuf::from(runtime_dir)
            .join("eidetica")
            .join("service.sock")
    } else {
        let user = std::env::var("USER").unwrap_or_else(|_| "unknown".to_string());
        PathBuf::from(format!("/tmp/eidetica-{user}")).join("service.sock")
    }
}

/// Default `unix://` URL for `Instance::connect`, derived from
/// [`default_socket_path`].
///
/// Convenience for apps that want to connect to the local daemon's socket
/// without writing the env / `$XDG_RUNTIME_DIR` resolution themselves:
///
/// ```ignore
/// let instance = Instance::connect(eidetica::service::default_socket_url()).await?;
/// ```
pub fn default_socket_url() -> String {
    format!("unix://{}", default_socket_path().display())
}
