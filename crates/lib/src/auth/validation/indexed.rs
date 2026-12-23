//! Bounded current authority from indexed, Verified Settings evidence.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use tokio::sync::OwnedMutexGuard;

use super::{ValidationWork, delegation::MAX_DELEGATION_TIPS};
use crate::{
    Entry, Error, ID, Instance, Result, Snapshot,
    auth::settings::AuthSettings,
    backend::{BackendImpl, VerificationStatus, database::sorting},
    constants::SETTINGS,
    database::fold_settings_entries_with_work,
    state::StateError,
};

const MAX_SETTINGS_ENTRIES: usize = 64;

/// Count stored links once per historical closure, not on each replay visit.
#[cfg(all(unix, feature = "service-read-v1"))]
pub(crate) struct ProofLinks(usize);

#[cfg(all(unix, feature = "service-read-v1"))]
impl ProofLinks {
    pub(crate) fn new() -> Self {
        Self(1024)
    }

    pub(crate) fn charge(&mut self, count: usize) -> Result<()> {
        self.0 = self.0.checked_sub(count).ok_or(StateError::Limit)?;
        Ok(())
    }
}

struct AuthorityCut {
    main: Snapshot,
    settings: Snapshot,
    _guard: OwnedMutexGuard<()>,
    #[cfg(all(unix, feature = "service-read-v1"))]
    readable: bool,
}

/// Shares captured Settings cuts and their guards across one authority resolution.
pub(crate) struct IndexedAuthority<'a> {
    instance: &'a Instance,
    backend: Arc<dyn BackendImpl>,
    authority: HashMap<ID, AuthorityCut>,
    pub(crate) work: ValidationWork,
    remaining_evidence_bytes: Option<usize>,
    #[cfg(all(unix, feature = "service-read-v1"))]
    remaining_proof_entries: Option<usize>,
}

impl<'a> IndexedAuthority<'a> {
    pub(crate) fn new(instance: &'a Instance) -> Result<Self> {
        Ok(Self {
            instance,
            backend: instance.require_local_engine()?,
            authority: HashMap::new(),
            work: ValidationWork::default(),
            remaining_evidence_bytes: None,
            #[cfg(all(unix, feature = "service-read-v1"))]
            remaining_proof_entries: None,
        })
    }

    /// Bound the cuts and cumulative Entry evidence for one point request.
    #[cfg(all(unix, feature = "service-read-v1"))]
    pub(crate) fn for_point(
        instance: &'a Instance,
        max_evidence_bytes: usize,
        deadline: tokio::time::Instant,
    ) -> Result<Self> {
        let mut authority = Self::new(instance)?;
        authority.work.deadline = Some(deadline);
        authority.remaining_evidence_bytes = Some(max_evidence_bytes);
        Ok(authority)
    }

    /// Historical validation also replays cold floor transitions, so bound
    /// work independently of byte size, including repeated dependency reads.
    #[cfg(all(unix, feature = "service-read-v1"))]
    pub(crate) fn for_verdict(
        instance: &'a Instance,
        max_evidence_bytes: usize,
        deadline: tokio::time::Instant,
    ) -> Result<Self> {
        let mut authority = Self::for_point(instance, max_evidence_bytes, deadline)?;
        authority.remaining_proof_entries = Some(256);
        Ok(authority)
    }

    /// Capturing a cut (e.g. along an acting identity path) is not Read.
    #[cfg(all(unix, feature = "service-read-v1"))]
    pub(crate) fn record_read(&mut self, tree: &ID) {
        self.authority
            .get_mut(tree)
            .expect("captured Read cut")
            .readable = true;
    }

    /// Route even malformed historical edges before disclosing a size error.
    /// A foreign edge is conclusive only after Read and canonical membership
    /// in its actual owner; never infer a verdict from owner metadata alone.
    #[cfg(all(unix, feature = "service-read-v1"))]
    pub(crate) async fn proof_entry(&mut self, tree: &ID, id: &ID) -> Result<Entry> {
        if self.remaining_proof_entries.is_none() {
            return Err(StateError::Refused.into());
        }
        self.work.checkpoint()?;
        let owner = self.backend.entry_owner(id).await.map_err(|error| {
            if error.is_not_found() {
                StateError::UnavailableHistory.into()
            } else {
                error
            }
        })?;
        if !self.authority.get(&owner).is_some_and(|cut| cut.readable) {
            return Err(StateError::UnavailableHistory.into());
        }
        let entry = self.verified_entry(&owner, id).await?;
        if owner != *tree {
            return Err(crate::auth::errors::AuthError::InvalidDelegationTips {
                tree_id: tree.clone(),
                claimed_tips: vec![id.clone()],
            }
            .into());
        }
        Ok(entry)
    }

    /// A dependency closure has its own link budget.
    #[cfg(all(unix, feature = "service-read-v1"))]
    pub(crate) async fn history(&mut self, tree: &ID, tips: &Snapshot) -> Result<Vec<Entry>> {
        self.history_with_links(tree, tips, &mut ProofLinks::new())
            .await
    }

    /// Complete root-first main closure for an already Read-gated tree.
    /// Account for Settings links without following them as evidence sources.
    #[cfg(all(unix, feature = "service-read-v1"))]
    pub(crate) async fn history_with_links(
        &mut self,
        tree: &ID,
        tips: &Snapshot,
        links: &mut ProofLinks,
    ) -> Result<Vec<Entry>> {
        if !self.authority.get(tree).is_some_and(|cut| cut.readable) || tips.is_empty() {
            return Err(StateError::UnavailableHistory.into());
        }
        if tips.len() > MAX_DELEGATION_TIPS {
            return Err(StateError::Limit.into());
        }
        let mut pending = tips.tips().to_vec();
        let mut seen: HashSet<_> = pending.iter().cloned().collect();
        let mut entries = Vec::new();
        while let Some(id) = pending.pop() {
            let entry = self.proof_entry(tree, &id).await?;
            let parents = entry.parents()?;
            if (id == *tree && !entry.is_root()) || (id != *tree && parents.is_empty()) {
                return Err(StateError::UnavailableHistory.into());
            }
            links.charge(parents.len())?;
            if entry.in_subtree(SETTINGS) {
                links.charge(entry.subtree_parents(SETTINGS)?.len())?;
            }
            for parent in parents {
                if seen.insert(parent.clone()) {
                    if seen.len() > MAX_DELEGATION_TIPS {
                        return Err(StateError::Limit.into());
                    }
                    pending.push(parent);
                }
            }
            entries.push(entry);
        }
        sorting::sort_entries_by_height(&mut entries);
        let mut heights = HashMap::new();
        for entry in &entries {
            self.work.checkpoint()?;
            for parent in entry.parents()? {
                if !heights
                    .get(&parent)
                    .is_some_and(|height| *height < entry.height())
                {
                    return Err(StateError::UnavailableHistory.into());
                }
            }
            heights.insert(entry.id(), entry.height());
        }
        Ok(entries)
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
        self.work.checkpoint()?;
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
        self.work.checkpoint()?;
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
        self.work.checkpoint()?;
        #[cfg(all(unix, feature = "service-read-v1"))]
        if let Some(remaining) = &mut self.remaining_proof_entries {
            *remaining = remaining.checked_sub(1).ok_or(StateError::Limit)?;
        }
        #[cfg(all(unix, feature = "service-read-v1"))]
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
        #[cfg(not(all(unix, feature = "service-read-v1")))]
        let entry = self.backend.get(id).await.map_err(missing)?;
        self.work.checkpoint()?;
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
        self.work.settings(&entry)?;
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
                    #[cfg(all(unix, feature = "service-read-v1"))]
                    readable: false,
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
        fold_settings_entries_with_work(&entries, self.work).map_err(|error| match error {
            Error::State(_) => error,
            _ => StateError::UnavailableHistory.into(),
        })
    }
}
