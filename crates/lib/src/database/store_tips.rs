//! Current-authority Store-tip observation. No generic Database open, transaction,
//! historical snapshot lookup, or access-time verification belongs on this path.

use serde::{Deserialize, Serialize};

use crate::{
    Error, ID, Instance, Result,
    auth::{
        SigKey,
        crypto::PublicKey,
        validation::{indexed::IndexedAuthority, permissions::resolve_indexed_identity_permission},
    },
    state::StateError,
};

const MAX_STORE_TIPS: usize = 64;

/// Advisory metadata for one entry selected by the serving engine's current
/// verified Store frontier. The entry's payload is not returned.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedStoreTip {
    pub id: ID,
    /// Author-clock Unix milliseconds, or `None` when unknown. Not an ordering
    /// guarantee (including against the entry's own parents).
    pub committed_at_ms: Option<u64>,
    /// A tip can participate in the Store without carrying a delta (e.g. a join).
    pub has_delta: bool,
}

pub(crate) struct StoreTipObservation<'a> {
    authority: IndexedAuthority<'a>,
}

impl<'a> StoreTipObservation<'a> {
    /// The service must have proved possession of `pubkey` before calling this.
    pub(crate) async fn read(
        instance: &'a Instance,
        pubkey: &PublicKey,
        identity: &SigKey,
        tree: &ID,
        store: &str,
    ) -> Result<Option<Vec<VerifiedStoreTip>>> {
        if store.is_empty() {
            return Ok(None);
        }
        let mut observation = Self {
            authority: IndexedAuthority::new(instance)?,
        };
        match observation
            .read_authorized(pubkey, identity, tree, store)
            .await
        {
            Err(Error::State(StateError::UnavailableHistory)) => Ok(None),
            result => result.map(Some),
        }
    }

    async fn read_authorized(
        &mut self,
        pubkey: &PublicKey,
        identity: &SigKey,
        tree: &ID,
        store: &str,
    ) -> Result<Vec<VerifiedStoreTip>> {
        let settings = self.authority.current_auth(tree, None).await?;
        // All successfully resolved permissions include Read. Never try the
        // settings at the Store tips, or fall back to a historical grant.
        resolve_indexed_identity_permission(pubkey, identity, &settings, &mut self.authority)
            .await
            .map_err(|error| match error {
                Error::Auth(_) => StateError::Denied.into(),
                other => other,
            })?;

        let main = self.authority.main(tree);
        let boundary = self.authority.indexed(tree, store).await?;
        if &boundary.0 != main || boundary.1.len() > MAX_STORE_TIPS {
            return Err(StateError::UnavailableHistory.into());
        }
        let mut result = Vec::with_capacity(boundary.1.len());
        for id in &boundary.1 {
            let entry = self.authority.verified_entry(tree, id).await?;
            if !entry.in_subtree(store) {
                return Err(StateError::UnavailableHistory.into());
            }
            result.push(VerifiedStoreTip {
                id: id.clone(),
                committed_at_ms: entry.committed_at_ms(),
                has_delta: entry.data(store).is_ok(),
            });
        }
        #[cfg(test)]
        super::store_tips_tests::pause_after_tip_selection(tree).await;
        // Guards serialize normal Instance writes, including sync and
        // verification. Recheck indexed evidence too: lower-level backend
        // status maintenance need not hold an Instance guard.
        if self.authority.indexed(tree, store).await? != boundary {
            return Err(StateError::UnavailableHistory.into());
        }
        self.authority.recheck().await?;
        Ok(result)
    }
}
