//! Opt-in read-only service v1 over a Unix domain socket.
//!
//! This adapter does not replace `Instance::connect` or expose login, writes,
//! watches or peer operations. Every read proves a caller-held signer. Results
//! identify the serving incarnation within the locally trusted socket, not an
//! independently authenticated remote or an independently verified replica.

mod availability;
mod blob;
mod client;
mod delivery;
mod server;
mod wire;

pub use client::ReadClient;
pub use server::ReadServer;

use crate::{ID, state::ReadContext};

/// Maximum number of peer hints per Database blob request, including duplicates.
pub const MAX_BLOB_PEER_HINTS: usize = 16;

/// Source and exact root cut of a read. Producer identity is local to this
/// socket peer and server incarnation; it is not a portable trust credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    pub producer: [u8; 16],
    pub at: ReadContext,
}

/// Read-side failures. No failure implicitly retries at another cut or with
/// weaker authorization. A transport failure never implies server refusal.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ReadError {
    #[error("daemon refused bounded Capture")]
    Refused,
    #[error("read permission or signer proof denied")]
    Denied,
    #[error("invalid database-root boundary")]
    InvalidBoundary,
    #[error("requested history is unavailable")]
    UnavailableHistory,
    #[error("unsupported read request or service revision")]
    Unsupported,
    #[error("local read limit exceeded")]
    LocalLimit,
    #[error("read resource limit exceeded")]
    Limit,
    #[error("no verified blob range for {cid}: {attempt:?}")]
    BlobUnavailable {
        cid: ID,
        attempt: crate::blob::BlobFetchAttempt,
    },
    /// Some positions could not be resolved, or there were no eligible providers.
    #[error(
        "Database blob availability is unknown ({answered} providers answered; failures: {failures:?})"
    )]
    BlobAvailabilityUnavailable {
        /// Providers that returned a valid positional answer.
        answered: u32,
        /// Outcome counts for failed providers only; `absent` is always zero.
        failures: crate::blob::BlobFetchAttempt,
    },
    #[error("daemon sync is disabled")]
    BlobSyncDisabled,
    #[error("daemon could not verify the blob range")]
    BlobInvalid,
    #[error("invalid service read data: {0}")]
    InvalidData(&'static str),
    #[error("read did not reach clean completion")]
    Incomplete,
    #[error("cannot connect to the local read service: {0}")]
    Connect(#[from] tonic::transport::Error),
}

impl Source {
    pub fn database(&self) -> &ID {
        self.at.database()
    }
}

#[cfg(test)]
mod tests;
