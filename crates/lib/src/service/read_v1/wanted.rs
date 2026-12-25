use crate::{ID, auth::PublicKey};

use super::wire::{Challenge, WantedQuery, field};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Method {
    Read,
    Replace,
}

impl WantedQuery {
    // The Account and root come from the unlocked session on the client and
    // the active directory record on the server, never from request claims.
    // Sign the exact list (including order and repetitions), not its set.
    pub(super) fn transcript(
        &self,
        method: Method,
        challenge: &Challenge,
        account: &ID,
        root: &PublicKey,
    ) -> Vec<u8> {
        let mut bytes = match method {
            Method::Read => b"eidetica.service.v1/Reads/WantedBlobs\0".to_vec(),
            Method::Replace => b"eidetica.service.v1/Reads/SetWantedBlobs\0".to_vec(),
        };
        bytes.extend_from_slice(&self.revision.to_be_bytes());
        field(&mut bytes, &challenge.producer);
        field(&mut bytes, &challenge.nonce);
        field(&mut bytes, self.username.as_bytes());
        field(&mut bytes, self.login_id.as_bytes());
        field(&mut bytes, account.to_string().as_bytes());
        field(&mut bytes, root.to_prefixed_string().as_bytes());
        field(&mut bytes, self.database.as_bytes());
        bytes.extend_from_slice(&(self.cids.len() as u32).to_be_bytes());
        for cid in &self.cids {
            field(&mut bytes, cid.as_bytes());
        }
        bytes
    }
}
