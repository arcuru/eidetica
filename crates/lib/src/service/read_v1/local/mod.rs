//! Optional installation-local operations. Proof and command authorization
//! are per call, not a bearer session or an implication of database Read.

mod client;
mod server;

pub use client::{LocalClient, LocalLogin};
pub(super) use server::LocalService;

use crate::backend::InstanceMetadata;
use tonic::Status;

use super::wire::{
    self, Challenge, LocalMetadata, LocalProof, LoginPassword, local_command::Operation,
};
use zeroize::Zeroize;

/// Optional capabilities on one v1 Unix listener. Neither grants authority.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LocalCapabilities {
    /// Local password-gated credential release and exact-login state.
    pub password_gated_credentials: bool,
    /// Instance administration and target-Admin access-request decisions.
    pub administration: bool,
}

impl std::fmt::Debug for LocalProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LocalProof { [redacted] }")
    }
}

impl Drop for LocalProof {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl std::fmt::Debug for LoginPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LoginPassword { [redacted] }")
    }
}

impl Drop for LoginPassword {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

fn required_capabilities(op: &Operation) -> (bool, bool) {
    match op {
        Operation::RegisterLogin(_) | Operation::ListLogins(_) => (true, true),
        Operation::OpenLogin(_)
        | Operation::ReadLoginState(_)
        | Operation::ExchangeLoginState(_) => (true, false),
        _ => (false, true),
    }
}

// Sign the *received* operation bytes, not a re-encoded Protobuf message.
// Passwords are not part of the transcript; they are checked separately and
// never act as a signer proof.
fn transcript(challenge: &Challenge, command: &[u8]) -> Vec<u8> {
    let mut bytes = b"eidetica.service.v1/Local/Execute\0".to_vec();
    bytes.extend_from_slice(&challenge.producer);
    bytes.extend_from_slice(&challenge.nonce);
    bytes.extend_from_slice(blake3::hash(command).as_bytes());
    bytes
}

impl From<&InstanceMetadata> for LocalMetadata {
    fn from(value: &InstanceMetadata) -> Self {
        Self {
            public_key: value.id.to_prefixed_string(),
            users_db: value.users_db.to_string(),
            databases_db: value.databases_db.to_string(),
            sync_db: value.sync_db.as_ref().map(ToString::to_string),
        }
    }
}

impl TryFrom<LocalMetadata> for InstanceMetadata {
    type Error = Status;

    fn try_from(value: LocalMetadata) -> Result<Self, Status> {
        let parsed = || {
            Ok::<_, super::ReadError>(Self {
                id: wire::public_key(&value.public_key)?,
                users_db: wire::id(&value.users_db)?,
                databases_db: wire::id(&value.databases_db)?,
                sync_db: value.sync_db.as_deref().map(wire::id).transpose()?,
            })
        };
        parsed().map_err(|_| Status::invalid_argument("invalid instance metadata"))
    }
}

#[cfg(test)]
mod tests;
