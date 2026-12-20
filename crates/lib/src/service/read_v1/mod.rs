//! Opt-in read-only service v1 over a Unix domain socket.
//!
//! This adapter does not replace `Instance::connect` or expose login, writes,
//! watches or peer operations. Every read proves a caller-held signer. Results
//! identify the serving incarnation within the locally trusted socket, not an
//! independently authenticated remote or an independently verified replica.

mod car;
mod client;
mod server;
mod wire;

pub use client::{HistoryStream, ReadClient};
pub use server::ReadServer;

use crate::{
    ID,
    crdt::{Doc, doc::Value},
    state::ReadContext,
};

/// A collected result that reached a matching Complete terminal and clean
/// transport end. Delivery does not independently verify history or authority.
#[derive(Debug)]
pub struct Delivered<C, T> {
    pub context: C,
    pub value: T,
}

/// Complete daemon-computed plaintext projection. For a DocStore, use
/// `value` directly (including literal keys). No History is transferred.
#[derive(Debug)]
#[non_exhaustive]
pub struct DeliveredDoc {
    pub source: Source,
    pub store: String,
    pub value: Doc,
}

impl DeliveredDoc {
    /// Decode a known plaintext Table's live JSON rows in persisted key order.
    /// The caller selects the schema; a malformed row fails the entire result.
    pub fn table_rows<T: serde::de::DeserializeOwned>(
        &self,
    ) -> Result<Vec<(String, T)>, ReadError> {
        // A folded Table has no conflicting paths. Flatten once rather than
        // replaying record mutations. Bound expansion of shared key prefixes.
        fn visit<T: serde::de::DeserializeOwned>(
            doc: &Doc,
            prefix: &str,
            remaining: &mut usize,
            rows: &mut Vec<(String, T)>,
        ) -> Result<(), ReadError> {
            for (key, value) in doc.iter() {
                let path = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}.{key}")
                };
                *remaining = remaining
                    .checked_sub(path.len())
                    .ok_or(ReadError::LocalLimit)?;
                match value {
                    Value::Doc(child) => visit(child, &path, remaining, rows)?,
                    Value::Text(json) => rows.push((
                        path,
                        serde_json::from_str(json)
                            .map_err(|_| ReadError::InvalidData("invalid Table row"))?,
                    )),
                    _ => return Err(ReadError::InvalidData("not a Table row")),
                }
            }
            Ok(())
        }
        let mut rows = Vec::new();
        let mut remaining = wire::OBJECT_BYTES;
        visit(&self.value, "", &mut remaining, &mut rows)?;
        rows.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        Ok(rows)
    }
}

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
    #[error("unsupported read request or service revision")]
    Unsupported,
    #[error("Store not registered at the authorized cut")]
    StoreNotFound,
    /// The SDK rejected the request locally or could not reserve bounded buffers.
    #[error("local read limit exceeded")]
    LocalLimit,
    /// The daemon sent a typed limit refusal and closed the stream cleanly.
    #[error("server read resource limit exceeded")]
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
mod car_fixture;
#[cfg(test)]
mod tests;
