//! Verified Capture with one input budget across the target and adopted identities.

use std::collections::{HashMap, HashSet};

use tokio::time::{Instant, timeout_at};

use super::{ReadContext, ReadScope, StateError, StateOperation, StateReader};
use crate::{
    Entry, Error, ID, Result, Snapshot,
    auth::{
        settings::AuthSettings,
        validation::permissions::{Authority, resolve_permission},
    },
    backend::{
        BackendError, BackendImpl, VerificationStatus,
        database::sorting::{sort_entries_by_height, sort_entries_by_store_height},
    },
    constants::SETTINGS,
    database::fold_settings_entries,
};

#[derive(Clone, Copy)]
pub(crate) struct CaptureLimits {
    pub(crate) max_tips: usize,
    pub(crate) max_entries: usize,
    pub(crate) max_bytes: usize,
    pub(crate) max_discovered: usize,
    pub(crate) max_edges: usize,
    pub(crate) deadline: Instant,
}

// Decrement the same budget across the target and every committed delegation
// step. Re-visiting history in another step consumes work again.
pub(crate) struct CaptureBudget(CaptureLimits);

impl StateReader<'_> {
    pub(crate) async fn capture_bounded(
        &self,
        database: &ID,
        limits: CaptureLimits,
    ) -> Result<ReadContext> {
        self.admit(database, StateOperation::Capture)?;
        let mut budget = CaptureBudget(limits);
        budget.checkpoint()?;
        let result = timeout_at(limits.deadline, async {
            let backend = self
                .instance
                .require_local_engine()
                .map_err(|_| StateError::Refused)?;
            let pinned = backend
                .verified_snapshot_bounded(database, limits.max_tips)
                .await
                .map_err(backend_failure)?;
            let auth = budget
                .target_settings(backend.as_ref(), database, &pinned)
                .await?;
            resolve_permission(
                &self.pubkey,
                self.identity,
                &auth,
                Authority::Bounded(self.instance, budget),
            )
            .await
            .map_err(|err| match err {
                Error::State(_) => err,
                _ => StateError::Denied.into(),
            })?;
            Ok(ReadContext::at(
                database.clone(),
                pinned,
                ReadScope::Verified,
            ))
        })
        .await;
        // A synchronous fold or a ready I/O result can complete in the same
        // poll that passed the deadline; never return a late authority result.
        CaptureBudget(limits).checkpoint()?;
        result.map_err(|_| StateError::Limit)?
    }
}

fn backend_failure(err: Error) -> StateError {
    match err {
        Error::Backend(err) => match *err {
            BackendError::BoundedEntryReadUnsupported
            | BackendError::BoundedVerifiedFrontierUnsupported => StateError::Refused,
            BackendError::EntryTooLarge { .. } | BackendError::VerifiedFrontierTooLarge { .. } => {
                StateError::Limit
            }
            _ => StateError::Denied,
        },
        _ => StateError::Denied,
    }
}

fn charge(remaining: &mut usize, amount: usize) -> Result<()> {
    *remaining = remaining.checked_sub(amount).ok_or(StateError::Limit)?;
    Ok(())
}

impl CaptureBudget {
    fn checkpoint(&self) -> Result<()> {
        if Instant::now() >= self.0.deadline {
            return Err(StateError::Limit.into());
        }
        Ok(())
    }

    async fn verified_entries(
        &mut self,
        backend: &dyn BackendImpl,
        tree: &ID,
        snapshot: &Snapshot,
    ) -> Result<Vec<Entry>> {
        self.checkpoint()?;
        if snapshot.is_empty() {
            return Err(StateError::Denied.into());
        }
        if snapshot.len() > self.0.max_tips {
            return Err(StateError::Limit.into());
        }
        charge(&mut self.0.max_discovered, snapshot.len())?;
        let mut discovered: HashSet<_> = snapshot.iter().cloned().collect();
        let mut pending = snapshot.tips().to_vec();
        let mut entries = Vec::new();
        let mut heights = HashMap::new();
        while let Some(id) = pending.pop() {
            self.checkpoint()?;
            #[cfg(all(test, feature = "sqlite"))]
            if self.0.max_entries == 0 {
                tests::cold::ENTRY_LIMIT.set(true);
            }
            charge(&mut self.0.max_entries, 1)?;
            let (entry, size) = backend
                .get_bounded(&id, self.0.max_bytes)
                .await
                .map_err(backend_failure)?;
            self.checkpoint()?;
            charge(&mut self.0.max_bytes, size)?;
            let parents = entry.parents().map_err(|_| StateError::Denied)?;
            if entry.id_ref() != &id
                || !entry.in_tree(tree)
                || (if &id == tree {
                    !entry.is_root()
                } else {
                    parents.is_empty()
                })
                || backend
                    .get_verification_status(&id)
                    .await
                    .map_err(backend_failure)?
                    != VerificationStatus::Verified
            {
                return Err(StateError::Denied.into());
            }
            charge(&mut self.0.max_edges, parents.len())?;
            for parent in parents {
                self.checkpoint()?;
                if !discovered.contains(&parent) {
                    charge(&mut self.0.max_discovered, 1)?;
                    discovered.insert(parent.clone());
                    pending.push(parent);
                }
            }
            heights.insert(id, entry.height());
            entries.push(entry);
        }
        if !heights.contains_key(tree) {
            return Err(StateError::Denied.into());
        }
        // Every route must end at this root: non-roots have a parent, every
        // main edge was followed, and strictly decreasing heights exclude cycles.
        for entry in &entries {
            self.checkpoint()?;
            for parent in entry.parents().map_err(|_| StateError::Denied)? {
                self.checkpoint()?;
                if !heights
                    .get(&parent)
                    .is_some_and(|height| *height < entry.height())
                {
                    return Err(StateError::Denied.into());
                }
            }
        }
        Ok(entries)
    }

    async fn target_settings(
        &mut self,
        backend: &dyn BackendImpl,
        tree: &ID,
        snapshot: &Snapshot,
    ) -> Result<AuthSettings> {
        let entries = self.verified_entries(backend, tree, snapshot).await?;
        let mut settings = Vec::new();
        let mut heights = HashMap::new();
        for entry in entries {
            self.checkpoint()?;
            if !entry.in_subtree(SETTINGS) {
                continue;
            }
            let height = entry
                .subtree_height(SETTINGS)
                .map_err(|_| StateError::Denied)?;
            // SQL's merge-base and merge-path queries compare signed heights.
            // Refuse the unsupported range on every backend before folding.
            if height > i64::MAX as u64 {
                return Err(StateError::Refused.into());
            }
            heights.insert(entry.id(), height);
            settings.push(entry);
        }
        for entry in &settings {
            self.checkpoint()?;
            let parents = entry
                .subtree_parents(SETTINGS)
                .map_err(|_| StateError::Denied)?;
            charge(&mut self.0.max_edges, parents.len())?;
            for parent in parents {
                self.checkpoint()?;
                if !heights
                    .get(&parent)
                    .is_some_and(|height| *height < heights[entry.id_ref()])
                {
                    return Err(StateError::Denied.into());
                }
            }
        }

        // With strict Store heights and closed Store edges, all members are
        // reachable from the Store tips. If native finds a dominator, every
        // node outside its closure is above it, so that closure is exactly a
        // sorted prefix. The remainder is the sorted native merge path; no
        // base (or one tip) already means a single full sort.
        sort_entries_by_store_height(SETTINGS, &mut settings);
        // Use the same Settings fold as native Store-tip observation.
        self.checkpoint()?;
        let auth = fold_settings_entries(&settings).map_err(|_| StateError::Denied)?;
        self.checkpoint()?;
        Ok(auth)
    }

    pub(crate) async fn delegated_settings(
        &mut self,
        backend: &dyn BackendImpl,
        tree: &ID,
        snapshot: &Snapshot,
    ) -> Result<AuthSettings> {
        let mut entries = self.verified_entries(backend, tree, snapshot).await?;
        // Committed delegation uses the historical validation fold, NOT the
        // target Transaction's Store-height fold.
        sort_entries_by_height(&mut entries);
        self.checkpoint()?;
        let auth = fold_settings_entries(&entries).map_err(|_| StateError::Denied)?;
        self.checkpoint()?;
        Ok(auth)
    }
}

#[cfg(test)]
mod tests;
