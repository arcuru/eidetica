//! Opt-in read-only service v1 over a Unix domain socket.
//!
//! This adapter does not replace `Instance::connect` or expose login, writes,
//! watches or peer operations. Every read proves a caller-held signer. Results
//! identify the serving incarnation within the locally trusted socket, not an
//! independently authenticated remote or an independently verified replica.
//!
//! [`ReadServer::bind`] serves Capture only, as does `eidetica daemon --read-v1`.
//! To offer `GetEntry` and `VerifyEntrySignature` from a library-owned server,
//! bind a locally owned Instance and call [`ReadServer::with_point_reads`]
//! before [`ReadServer::run`]. The client negotiates each current-Read operation
//! separately and returns [`ReadError::Unsupported`] if it is not advertised.
//! Neither falls back to bulk history or the legacy service. The
//! historical verdict requires readable proof dependencies and settled local
//! history. It limits each proof closure to 64 Entries and 1024 links, and
//! each call to 256 evidence reads and a 32 MiB evidence budget. The target
//! Entry is capped at 131060 canonical bytes. Point reads bound name hints to
//! 64 candidates, refuse Settings heights beyond signed 64-bit range, and
//! share one 30-second work deadline after admission. Synchronous checks are
//! cooperative, not preemptive. Exhausted limits and incomplete
//! history do not produce a negative signature verdict.

mod client;
mod point;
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
    #[error("daemon refused bounded read")]
    Refused,
    #[error("read permission or signer proof denied")]
    Denied,
    #[error("invalid database-root boundary")]
    InvalidBoundary,
    #[error("requested history is unavailable")]
    UnavailableHistory,
    #[error("Entry not found")]
    EntryNotFound,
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
