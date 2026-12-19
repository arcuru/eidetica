//! Bounded current authority from indexed, Verified Settings evidence.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use tokio::sync::OwnedMutexGuard;

use super::delegation::MAX_DELEGATION_TIPS;
use crate::{
    Entry, Error, ID, Instance, Result, Snapshot,
    auth::settings::AuthSettings,
    backend::{BackendImpl, VerificationStatus, database::sorting},
    constants::SETTINGS,
    database::fold_settings_entries,
    state::StateError,
};

const MAX_SETTINGS_ENTRIES: usize = 64;

struct AuthorityCut {
    main: Snapshot,
    settings: Snapshot,
    _guard: OwnedMutexGuard<()>,
}

/// Shares captured Settings cuts and their guards across one authority resolution.
pub(crate) struct IndexedAuthority<'a> {
    instance: &'a Instance,
    backend: Arc<dyn BackendImpl>,
    authority: HashMap<ID, AuthorityCut>,
    remaining_evidence_bytes: Option<usize>,
}

impl<'a> IndexedAuthority<'a> {
    pub(crate) fn new(instance: &'a Instance) -> Result<Self> {
        Ok(Self {
            instance,
            backend: instance.require_local_engine()?,
            authority: HashMap::new(),
            remaining_evidence_bytes: None,
        })
    }

    /// Bound the cuts and cumulative Entry evidence for one point request.
    #[cfg(all(test, unix, feature = "service-read-v1"))]
    pub(crate) fn for_point(instance: &'a Instance, max_evidence_bytes: usize) -> Result<Self> {
        let mut authority = Self::new(instance)?;
        authority.remaining_evidence_bytes = Some(max_evidence_bytes);
        Ok(authority)
    }

    pub(crate) fn instance(&self) -> &'a Instance {
        self.instance
    }

    /// The captured main frontier after a successful `current_auth` for `tree`.
    pub(crate) fn main(&self, tree: &ID) -> &Snapshot {
        &self.authority[tree].main
    }

    pub(crate) async fn recheck(&self) -> Result<()> {
        for (root, cut) in &self.authority {
            let (main, settings) = self.indexed(root, SETTINGS).await?;
            if main != cut.main || settings != cut.settings {
                return Err(StateError::UnavailableHistory.into());
            }
        }
        Ok(())
    }

    pub(crate) async fn indexed(&self, tree: &ID, store: &str) -> Result<(Snapshot, Snapshot)> {
        let boundary = if self.remaining_evidence_bytes.is_some() {
            self.backend
                .try_verified_store_boundary_with_limits(
                    tree,
                    store,
                    MAX_DELEGATION_TIPS,
                    MAX_SETTINGS_ENTRIES,
                )
                .await?
        } else {
            self.backend
                .try_verified_store_boundary_bounded(tree, store)
                .await?
        };
        let (main, tips) = boundary.ok_or(StateError::UnavailableHistory)?;
        if main.is_empty() || tips.is_empty() {
            return Err(StateError::UnavailableHistory.into());
        }
        Ok((main, tips))
    }

    pub(crate) async fn verified_entry(&mut self, tree: &ID, id: &ID) -> Result<Entry> {
        fn missing(error: Error) -> Error {
            if error.is_not_found() {
                StateError::UnavailableHistory.into()
            } else {
                error
            }
        }
        let entry = if let Some(remaining) = &mut self.remaining_evidence_bytes {
            let (entry, size) = self
                .backend
                .get_bounded(id, *remaining)
                .await
                .map_err(missing)?;
            *remaining = remaining.checked_sub(size).ok_or(StateError::Limit)?;
            entry
        } else {
            self.backend.get(id).await.map_err(missing)?
        };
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
        let mut pending = cut.settings.clone().into_tips();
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
        let mut discovered: HashSet<_> = pending.iter().cloned().collect();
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
