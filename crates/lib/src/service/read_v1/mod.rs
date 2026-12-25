//! Service v1 over a Unix domain socket, read-only unless the server
//! explicitly enables signed submission with [`ReadServer::with_signed_submission`].
//!
//! This adapter does not replace `Instance::connect` or expose login,
//! watches or peer operations. Every read proves a caller-held signer. Results
//! identify the serving incarnation within the locally trusted socket, not an
//! independently authenticated remote or an independently verified replica.

mod client;
mod server;
mod submit;
pub use submit::CommitError;
mod wire;

#[cfg(any(test, feature = "testing"))]
pub(crate) use server::submit_fault;

pub use client::ReadClient;
pub use server::ReadServer;

use std::time::Duration;

use crate::{ID, state::ReadContext};

const PROOF_TIMEOUT: Duration = Duration::from_secs(3);
// Allow transport scheduling and response trailers after the last server phase.
const CALL_SLACK: Duration = Duration::from_secs(5);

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
