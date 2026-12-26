//! Opt-in service v1 over a Unix domain socket.
//!
//! This adapter does not replace `Instance::connect` or expose login, Entry writes,
//! watches or peer operations. Every read proves a caller-held signer. Results
//! identify the serving incarnation within the locally trusted socket, not an
//! independently authenticated remote or an independently verified replica.
//! Explicitly enabled blob status observes local named CIDs only; it does not
//! expose registration ownership or imply database readiness.
//! Separately enabled wanted-set controls prove the registered login's root
//! anew for each call. No login credentials are transmitted.

mod client;
mod server;
mod wanted;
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
    #[error("database not tracked by this login")]
    NotTracked,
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
mod blob_status_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod wanted_sdk_tests;
#[cfg(test)]
mod wanted_tests;
