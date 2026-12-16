//! Opt-in service v1 over a Unix domain socket.
//!
//! This adapter does not replace `Instance::connect` or expose login, database writes,
//! watches or peer exchange. Database reads prove a caller-held signer;
//! opt-in public instance metadata needs only access to the protected socket.
//! Local account-name listing is a separate opt-in admin operation.
//! Target Admins can list pending access requests when that operation is enabled.
//! Separately enabled access decisions update request bookkeeping, not target Auth.
//! A separately enabled ticket locator provides only a root and transport hints.
//! Ticket join is a separate opt-in for local clients trusted to initiate Sync handshakes.
//! Results identify the serving incarnation within the locally trusted socket,
//! not an independently authenticated remote or independently verified replica.

mod access_requests;
mod client;
mod drain;
mod enrollment;
mod local_admin;
mod server;
mod ticket_join;
mod ticket_locator;
mod wire;

pub use client::ReadClient;
pub use server::ReadServer;
pub use ticket_join::{JoinTicketError, JoinTicketOptions};

/// Failures of the explicit access decision RPC. No variant triggers a retry.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AccessDecisionError {
    #[error("access decisions are disabled or unsupported")]
    Unsupported,
    #[error("invalid access decision request or challenge")]
    InvalidInput,
    #[error("access decision call limit reached")]
    Limit,
    #[error("access decision proof or permission denied")]
    Denied,
    #[error("Sync is not enabled on the serving instance")]
    SyncUnavailable,
    #[error("the pending request requires a sufficient existing grant")]
    GrantRequired,
    #[error("request not found for the target")]
    NotFound,
    #[error("the request has a conflicting terminal decision")]
    Conflict,
    #[error("access decision call ended before proof submission")]
    Incomplete,
    /// Proof submission started, but no clean terminal result was received.
    /// Inspect request status before deciding what to do next.
    #[error("access decision outcome is uncertain")]
    Uncertain,
}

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
    #[error("Sync is not enabled on the serving instance")]
    SyncUnavailable,
    #[error("read resource limit exceeded")]
    Limit,
    #[error("invalid service read data: {0}")]
    InvalidData(&'static str),
    #[error("local login name already exists")]
    LoginNameAlreadyExists,
    #[error("operation did not reach clean completion")]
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
