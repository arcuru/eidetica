//! Opt-in service v1 over a Unix domain socket.
//!
//! This adapter does not replace `Instance::connect` or expose login, writes,
//! watches or peer operations. Database reads prove a caller-held signer;
//! opt-in public instance metadata needs only access to the protected socket.
//! Local account-name listing is a separate opt-in admin operation.
//! Target Admins can list pending access requests when that operation is enabled.
//! Results identify the serving incarnation within the locally trusted socket,
//! not an independently authenticated remote or independently verified replica.

mod access_requests;
mod client;
mod local_admin;
mod server;
mod wire;

pub use client::ReadClient;
pub use server::ReadServer;

use crate::{ID, state::ReadContext};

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
    #[error("Sync is not enabled on the serving instance")]
    SyncUnavailable,
    #[error("read resource limit exceeded")]
    Limit,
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
