//! Current-authority Store-tip observation. No generic Database open, transaction,
//! historical snapshot lookup, or access-time verification belongs on this path.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use serde::{Deserialize, Serialize};
use tokio::sync::OwnedMutexGuard;

use crate::{
    Entry, Error, ID, Instance, Result, Snapshot,
    auth::{
        SigKey,
        crypto::PublicKey,
        settings::AuthSettings,
        validation::{
            delegation::MAX_DELEGATION_TIPS, permissions::resolve_indexed_identity_permission,
        },
    },
    backend::{BackendImpl, VerificationStatus, database::sorting},
    constants::SETTINGS,
    state::StateError,
};

use super::fold_settings_entries;

const MAX_STORE_TIPS: usize = 64;
const MAX_SETTINGS_ENTRIES: usize = 64;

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

struct AuthorityCut {
    main: Snapshot,
    settings: Snapshot,
    _guard: OwnedMutexGuard<()>,
}

pub(crate) struct StoreTipObservation<'a> {
    instance: &'a Instance,
    backend: Arc<dyn BackendImpl>,
    authority: HashMap<ID, AuthorityCut>,
}

impl<'a> StoreTipObservation<'a> {
    pub(crate) fn instance(&self) -> &'a Instance {
        self.instance
    }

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
            instance,
            backend: instance.require_local_engine()?,
            authority: HashMap::new(),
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
        let settings = self.current_auth(tree, None).await?;
        // All successfully resolved permissions include Read. Never try the
        // settings at the Store tips, or fall back to a historical grant.
        resolve_indexed_identity_permission(pubkey, identity, &settings, self)
            .await
            .map_err(|error| match error {
                Error::Auth(_) => StateError::Denied.into(),
                other => other,
            })?;

        let main = &self.authority[tree].main;
        let boundary = self.indexed(tree, store).await?;
        if &boundary.0 != main || boundary.1.len() > MAX_STORE_TIPS {
            return Err(StateError::UnavailableHistory.into());
        }
        let mut result = Vec::with_capacity(boundary.1.len());
        for id in &boundary.1 {
            let entry = self.verified_entry(tree, id).await?;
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
        if self.indexed(tree, store).await? != boundary {
            return Err(StateError::UnavailableHistory.into());
        }
        for (root, cut) in &self.authority {
            let (main, settings) = self.indexed(root, SETTINGS).await?;
            if main != cut.main || settings != cut.settings {
                return Err(StateError::UnavailableHistory.into());
            }
        }
        Ok(result)
    }

    async fn indexed(&self, tree: &ID, store: &str) -> Result<(Snapshot, Snapshot)> {
        let (main, tips) = self
            .backend
            .try_verified_store_boundary(tree, store)
            .await?
            .ok_or(StateError::UnavailableHistory)?;
        if main.is_empty() || tips.is_empty() {
            return Err(StateError::UnavailableHistory.into());
        }
        Ok((main, tips))
    }

    async fn verified_entry(&self, tree: &ID, id: &ID) -> Result<Entry> {
        fn missing(error: Error) -> Error {
            if error.is_not_found() {
                StateError::UnavailableHistory.into()
            } else {
                error
            }
        }
        let entry = self.backend.get(id).await.map_err(missing)?;
        let owning_tree = entry.root().unwrap_or_else(|| entry.id());
        if entry.id_ref() != id
            || &owning_tree != tree
            || self
                .backend
                .get_verification_status(id)
                .await
                .map_err(missing)?
                != VerificationStatus::Verified
        {
            return Err(StateError::UnavailableHistory.into());
        }
        Ok(entry)
    }

    pub(crate) async fn current_auth(
        &mut self,
        tree: &ID,
        floor: Option<&Snapshot>,
    ) -> Result<AuthSettings> {
        if !self.authority.contains_key(tree) {
            // Never allocate an Instance lock for a caller-supplied unknown
            // ID. The selected and final indexed reads recheck this cut.
            let (main, settings) = self.indexed(tree, SETTINGS).await?;
            // Delegation paths can acquire locks in opposite orders. Refuse
            // on contention rather than wait while holding any lock.
            let guard = self
                .instance
                .tree_lock(tree)
                .try_lock_owned()
                .map_err(|_| StateError::UnavailableHistory)?;
            self.authority.insert(
                tree.clone(),
                AuthorityCut {
                    main,
                    settings,
                    _guard: guard,
                },
            );
        }
        let cut = &self.authority[tree];
        if cut.settings.len() > MAX_SETTINGS_ENTRIES {
            return Err(StateError::UnavailableHistory.into());
        }
        if let Some(floor) = floor {
            if cut.main.len() > MAX_DELEGATION_TIPS
                || floor.len() > MAX_DELEGATION_TIPS
                || floor.is_empty()
            {
                return Err(StateError::UnavailableHistory.into());
            }
            // In an ancestor-closed Verified prefix every Verified member is
            // covered by at least one of its maximal tips. Check the committed
            // floor's exact IDs, ownership and statuses; no reachability DFS.
            for id in floor {
                self.verified_entry(tree, id).await?;
            }
        }
        let mut discovered: HashSet<_> = cut.settings.iter().cloned().collect();
        let mut pending = cut.settings.clone().into_tips();
        let mut entries = Vec::new();
        while let Some(id) = pending.pop() {
            let entry = self.verified_entry(tree, &id).await?;
            // Verification requires Settings edges to consume precisely the
            // causal Settings frontier, unlike arbitrary application Stores.
            let parents = entry
                .subtree_parents(SETTINGS)
                .map_err(|_| StateError::UnavailableHistory)?;
            for parent in parents {
                if discovered.insert(parent.clone()) {
                    if discovered.len() > MAX_SETTINGS_ENTRIES {
                        return Err(StateError::UnavailableHistory.into());
                    }
                    pending.push(parent);
                }
            }
            entries.push(entry);
        }
        if !entries
            .iter()
            .any(|entry| entry.id_ref() == tree && entry.is_root())
        {
            return Err(StateError::UnavailableHistory.into());
        }
        if floor.is_some() {
            // Match live delegation's main-order fold of Settings contributions.
            sorting::sort_entries_by_height(&mut entries);
        } else {
            // A merge base dominates all paths, so its effective-height fold
            // is a prefix of the full Settings fold. Preserve the ordinary
            // Settings Store order (including the ID tie break).
            sorting::sort_entries_by_store_height(SETTINGS, &mut entries);
        }
        fold_settings_entries(&entries).map_err(|_| StateError::UnavailableHistory.into())
    }
}
