//! Verified Capture with one input budget across the target and adopted identities.

use std::collections::{HashMap, HashSet};

use tokio::time::{Instant, timeout_at};

use super::{ReadContext, ReadScope, StateError, StateOperation, StateReader, history_error};
use crate::{
    Entry, Error, ID, Result, Snapshot,
    auth::{
        settings::AuthSettings,
        validation::{
            delegation::{BoundedDelegation, MAX_DELEGATION_TIPS},
            permissions::{Authority, resolve_permission},
        },
    },
    backend::{
        BackendError, BackendImpl, VerificationStatus,
        database::sorting::{sort_entries_by_height, sort_entries_by_store_height},
    },
    constants::SETTINGS,
    crdt::{CRDT, Codec, Doc, doc::Value},
};

mod read;
pub(crate) use read::{Cursor, DeltaCursor, DeltaRequest, PageRequest};

#[cfg(test)]
thread_local! {
    // Observe the fold without introducing a scheduling point in the producer.
    pub(crate) static BULK_MERGES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Input allowances shared by all stages of one explicit State read.
#[derive(Clone, Copy, Debug)]
pub struct ReadLimits {
    /// Total frontier IDs, including repeated observations.
    pub max_tips: usize,
    /// Entry loads, counting revisits.
    pub max_entries: usize,
    /// Canonical Entry bytes across all loads.
    pub max_bytes: usize,
    /// IDs enqueued across all walks.
    pub max_discovered: usize,
    /// Main and Store parent edges followed or checked.
    pub max_edges: usize,
    /// Absolute deadline, including authority resolution.
    pub deadline: Instant,
}

pub(crate) type CaptureLimits = ReadLimits;

// Decrement the same budget across the target and every committed delegation
// step. Re-visiting history in another step consumes work again.
pub(crate) struct CaptureBudget(CaptureLimits, Option<usize>);

impl StateReader<'_> {
    pub(crate) async fn capture_bounded(
        &self,
        database: &ID,
        limits: CaptureLimits,
    ) -> Result<ReadContext> {
        self.admit(database, StateOperation::Capture)?;
        let mut budget = CaptureBudget(limits, None);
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
                Authority::Bounded(self.instance, BoundedDelegation::Committed(&mut budget)),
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
        budget.checkpoint()?;
        result.map_err(|_| StateError::Limit)?
    }
}

fn backend_failure(err: Error) -> StateError {
    bounded_backend_error(&err).unwrap_or(StateError::Denied)
}

fn bounded_backend_error(err: &Error) -> Option<StateError> {
    match err {
        Error::Backend(err) => match **err {
            BackendError::BoundedEntryReadUnsupported
            | BackendError::BoundedVerifiedFrontierUnsupported => Some(StateError::Refused),
            BackendError::EntryTooLarge { .. } | BackendError::VerifiedFrontierTooLarge { .. } => {
                Some(StateError::Limit)
            }
            _ => None,
        },
        _ => None,
    }
}

fn history_failure(error: Error) -> Error {
    match bounded_backend_error(&error) {
        Some(refusal) => refusal.into(),
        None => history_error(error),
    }
}

fn mask(error: Error) -> Error {
    match error {
        Error::State(StateError::Limit | StateError::Refused) => error,
        _ => StateError::Denied.into(),
    }
}

fn charge(remaining: &mut usize, amount: usize) -> Result<()> {
    *remaining = remaining.checked_sub(amount).ok_or(StateError::Limit)?;
    Ok(())
}

fn auth_settings(settings: &Doc) -> AuthSettings {
    settings
        .get("auth")
        .and_then(Value::as_doc)
        .cloned()
        .unwrap_or_default()
        .into()
}

impl CaptureBudget {
    // In-memory backend futures may all be immediately ready. Give the
    // transport and other requests a turn between loads and Doc merges.
    async fn cooperate(&self) -> Result<()> {
        tokio::task::yield_now().await;
        self.checkpoint()
    }

    async fn fold_ordered(&self, entries: &[Entry], store: &str) -> Result<Doc> {
        let mut doc = Doc::new();
        for entry in entries {
            self.cooperate().await?;
            if let Ok(data) = entry.data(store) {
                doc = doc.merge(&Doc::decode(data)?)?;
                #[cfg(test)]
                if store == "bulk" {
                    BULK_MERGES.set(BULK_MERGES.get() + 1);
                }
            }
        }
        Ok(doc)
    }

    async fn fold_auth(&self, entries: &[Entry]) -> Result<AuthSettings> {
        let settings = self.fold_ordered(entries, SETTINGS).await.map_err(mask)?;
        self.checkpoint()?;
        Ok(auth_settings(&settings))
    }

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
            return Err(StateError::InvalidBoundary.into());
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
            self.cooperate().await?;
            charge(&mut self.0.max_entries, 1)?;
            let (entry, size) = backend
                .get_bounded(&id, self.0.max_bytes)
                .await
                .map_err(history_failure)?;
            self.checkpoint()?;
            charge(&mut self.0.max_bytes, size)?;
            let parents = entry.parents()?;
            if entry.id_ref() != &id || !entry.in_tree(tree) || (&id == tree && !entry.is_root()) {
                return Err(StateError::InvalidBoundary.into());
            }
            if (&id != tree && parents.is_empty())
                || backend
                    .get_verification_status(&id)
                    .await
                    .map_err(history_failure)?
                    != VerificationStatus::Verified
            {
                return Err(StateError::UnavailableHistory.into());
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
            return Err(StateError::UnavailableHistory.into());
        }
        // Every route must end at this root: non-roots have a parent, every
        // main edge was followed, and strictly decreasing heights exclude cycles.
        for entry in &entries {
            self.checkpoint()?;
            let parents = entry.parents()?;
            charge(&mut self.0.max_edges, parents.len())?;
            for parent in parents {
                self.checkpoint()?;
                if !heights
                    .get(&parent)
                    .is_some_and(|height| *height < entry.height())
                {
                    return Err(StateError::UnavailableHistory.into());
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
        let mut entries = self
            .verified_entries(backend, tree, snapshot)
            .await
            .map_err(mask)?;
        let settings = self.store_order(&mut entries, SETTINGS).map_err(mask)?;
        self.fold_auth(settings).await
    }

    // Partition in place so another Store can use the same verified closure
    // without cloning payloads. Only the returned prefix is in Store order.
    fn store_order<'a>(&mut self, entries: &'a mut [Entry], store: &str) -> Result<&'a [Entry]> {
        let mut members = 0;
        let mut heights = HashMap::new();
        for i in 0..entries.len() {
            self.checkpoint()?;
            let entry = &entries[i];
            if !entry.in_subtree(store) {
                continue;
            }
            let height = entry.subtree_height(store)?;
            // SQL's merge-base and merge-path queries compare signed heights.
            // Refuse the unsupported range on every backend before folding.
            if height > i64::MAX as u64 {
                return Err(StateError::Refused.into());
            }
            heights.insert(entry.id(), height);
            entries.swap(members, i);
            members += 1;
        }
        let ordered = &mut entries[..members];
        for entry in ordered.iter() {
            self.checkpoint()?;
            let parents = entry.subtree_parents(store)?;
            charge(&mut self.0.max_edges, parents.len())?;
            for parent in parents {
                self.checkpoint()?;
                if !heights
                    .get(&parent)
                    .is_some_and(|height| *height < heights[entry.id_ref()])
                {
                    return Err(StateError::UnavailableHistory.into());
                }
            }
        }

        // With strict Store heights and closed Store edges, all members are
        // reachable from the Store tips. If native finds a dominator, every
        // node outside its closure is above it, so that closure is exactly a
        // sorted prefix. The remainder is the sorted native merge path; no
        // base (or one tip) already means a single full sort.
        sort_entries_by_store_height(store, ordered);
        Ok(ordered)
    }

    pub(crate) async fn current_delegated_settings(
        &mut self,
        backend: &dyn BackendImpl,
        tree: &ID,
        floor: &Snapshot,
    ) -> Result<(AuthSettings, Snapshot)> {
        if floor.is_empty() {
            return Err(StateError::Denied.into());
        }
        charge(self.tips(), floor.len())?;
        let available = (*self.tips()).min(MAX_DELEGATION_TIPS);
        let current = backend
            .verified_snapshot_bounded(tree, available)
            .await
            .map_err(backend_failure)?;
        charge(self.tips(), current.len())?;
        let mut entries = self
            .verified_entries(backend, tree, &current)
            .await
            .map_err(mask)?;
        // The walk proved the complete Verified closure. Membership therefore
        // proves both reachability and the parent's floor without a second walk.
        let mut missing: HashSet<_> = floor.iter().collect();
        for entry in &entries {
            self.checkpoint()?;
            missing.remove(entry.id_ref());
        }
        if !missing.is_empty() {
            return Err(StateError::Denied.into());
        }
        sort_entries_by_height(&mut entries);
        Ok((self.fold_auth(&entries).await?, current))
    }

    pub(crate) async fn delegated_settings(
        &mut self,
        backend: &dyn BackendImpl,
        tree: &ID,
        snapshot: &Snapshot,
    ) -> Result<AuthSettings> {
        if let Some(tips) = &mut self.1 {
            charge(tips, snapshot.len())?;
        }
        let mut entries = self
            .verified_entries(backend, tree, snapshot)
            .await
            .map_err(mask)?;
        // Committed delegation uses the historical validation fold, NOT the
        // target Transaction's Store-height fold.
        sort_entries_by_height(&mut entries);
        self.fold_auth(&entries).await
    }
}

#[cfg(test)]
mod tests;
