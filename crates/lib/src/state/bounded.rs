//! Verified reads with one input budget across the target and adopted identities.

use std::collections::{HashMap, HashSet};

use tokio::time::{Instant, timeout_at};

use super::{ReadContext, ReadScope, StateError, StateOperation, StateReader, history_error};
use crate::{
    Entry, Error, ID, Result, Snapshot,
    auth::{
        settings::AuthSettings,
        validation::permissions::{Authority, resolve_permission},
    },
    backend::{
        BackendError, BackendImpl, VerificationStatus,
        database::sorting::{
            sort_entries_by_height, sort_entries_by_store_height, sort_ids_by_height,
        },
    },
    constants::SETTINGS,
    crdt::{CRDT, Codec, Doc, doc::Value},
};

mod read;

#[cfg(test)]
thread_local! {
    // Observe the fold without introducing a scheduling point in the producer.
    pub(crate) static BULK_MERGES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    pub(crate) static HISTORY_MERGES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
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

// History needs the graph to select a cut, but only Settings payloads for Read.
#[derive(Default)]
struct VerifiedWalk {
    edges: HashMap<ID, (u64, Vec<ID>)>,
}

struct SettingsDelta {
    height: u64,
    parents: Vec<ID>,
    data: Option<Vec<u8>>,
}

impl VerifiedWalk {
    fn ancestry(&self, at: &Snapshot) -> Result<Vec<ID>> {
        if at.is_empty() {
            return Err(StateError::InvalidBoundary.into());
        }
        let mut seen = HashSet::new();
        let mut order = Vec::new();
        let mut pending = at.tips().to_vec();
        while let Some(id) = pending.pop() {
            if seen.insert(id.clone()) {
                let (_, parents) = self.edges.get(&id).ok_or(StateError::InvalidBoundary)?;
                pending.extend(parents.iter().cloned());
                order.push(id);
            }
        }
        Ok(order)
    }
}

impl StateReader<'_> {
    // The caller's watchdog owns cancellation, including while resolving a
    // committed delegation. Leave it masked until historical Read succeeds.
    pub(crate) async fn history_bounded(
        &self,
        database: &ID,
        at: &Snapshot,
        limits: ReadLimits,
        max_object: usize,
        mut on_cut_mask: impl FnMut(bool),
    ) -> Result<Vec<ID>> {
        self.admit(database, StateOperation::History)?;
        let mut budget = CaptureBudget(limits, None);
        budget.checkpoint()?;
        let backend = self
            .instance
            .require_local_engine()
            .map_err(|_| StateError::Refused)?;
        let pinned = backend
            .verified_snapshot_bounded(database, limits.max_tips)
            .await
            .map_err(backend_failure)?;
        let mut settings = HashMap::new();
        // Keep the original CID for tie-breaking, including for data-less
        // members. Never retain a mixed Entry's unrelated Store payloads.
        let mut retained = max_object;
        let mut retained_edges = limits.max_edges;
        let walk = budget
            .verified_walk(backend.as_ref(), database, &pinned, max_object, |entry| {
                if entry.in_subtree(SETTINGS) {
                    let data = entry.data(SETTINGS).ok();
                    charge(&mut retained, data.map_or(0, Vec::len))?;
                    let parents = entry.subtree_parents(SETTINGS)?;
                    charge(&mut retained_edges, parents.len())?;
                    settings.insert(
                        entry.id(),
                        SettingsDelta {
                            height: store_height(&entry, SETTINGS)?,
                            parents,
                            data: data.cloned(),
                        },
                    );
                }
                Ok(())
            })
            .await
            .map_err(mask)?;
        // Committed identity folds retain full entries, unlike the main walk.
        budget.0.max_bytes = budget.0.max_bytes.min(max_object);
        let auth = budget.history_settings(&settings).await.map_err(mask)?;
        let current = self.authorize_settings(&mut budget, &auth).await;
        budget.checkpoint()?;
        match current {
            Ok(()) => walk.ancestry(at),
            Err(Error::State(StateError::Denied)) if at != &pinned => {
                on_cut_mask(true);
                let order = walk.ancestry(at).map_err(|_| StateError::Denied)?;
                let selected: HashSet<_> = order.iter().collect();
                settings.retain(|id, _| selected.contains(id));
                let historical = budget
                    .history_settings(&settings)
                    .await
                    .map_err(|_| StateError::Denied)?;
                self.authorize_settings(&mut budget, &historical)
                    .await
                    .and_then(|()| budget.checkpoint())
                    .map_err(|_| StateError::Denied)?;
                on_cut_mask(false);
                Ok(order)
            }
            Err(error) => Err(error),
        }
    }

    async fn authorize_settings(
        &self,
        budget: &mut CaptureBudget,
        auth: &AuthSettings,
    ) -> Result<()> {
        resolve_permission(
            &self.pubkey,
            self.identity,
            auth,
            Authority::Bounded(self.instance, budget),
        )
        .await
        .map(|_| ())
        .map_err(|err| match err {
            Error::State(_) => err,
            _ => StateError::Denied.into(),
        })
    }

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
            let mut entries = budget
                .verified_entries(backend.as_ref(), database, &pinned)
                .await
                .map_err(mask)?;
            let auth = budget.target_settings(&mut entries).await?;
            drop(entries);
            self.authorize_settings(&mut budget, &auth).await?;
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

fn store_height(entry: &Entry, store: &str) -> Result<u64> {
    let height = entry.subtree_height(store)?;
    // SQL's merge-base and merge-path queries compare signed heights.
    // Refuse the unsupported range on every backend before folding.
    if height > i64::MAX as u64 {
        return Err(StateError::Refused.into());
    }
    Ok(height)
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
        let mut entries = Vec::new();
        self.verified_walk(backend, tree, snapshot, self.0.max_bytes, |entry| {
            entries.push(entry);
            Ok(())
        })
        .await?;
        Ok(entries)
    }

    async fn verified_walk(
        &mut self,
        backend: &dyn BackendImpl,
        tree: &ID,
        snapshot: &Snapshot,
        max_object: usize,
        mut retain: impl FnMut(Entry) -> Result<()>,
    ) -> Result<VerifiedWalk> {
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
        let mut walk = VerifiedWalk::default();
        while let Some(id) = pending.pop() {
            self.cooperate().await?;
            charge(&mut self.0.max_entries, 1)?;
            let (entry, size) = backend
                .get_bounded(&id, self.0.max_bytes.min(max_object))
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
            for parent in &parents {
                self.checkpoint()?;
                if !discovered.contains(parent) {
                    charge(&mut self.0.max_discovered, 1)?;
                    discovered.insert(parent.clone());
                    pending.push(parent.clone());
                }
            }
            walk.edges.insert(id, (entry.height(), parents));
            retain(entry)?;
        }
        if !walk.edges.contains_key(tree) {
            return Err(StateError::UnavailableHistory.into());
        }
        // Every route must end at this root: non-roots have a parent, every
        // main edge was followed, and strictly decreasing heights exclude cycles.
        for (height, parents) in walk.edges.values() {
            self.checkpoint()?;
            charge(&mut self.0.max_edges, parents.len())?;
            for parent in parents {
                self.checkpoint()?;
                if !walk.edges.get(parent).is_some_and(|(h, _)| h < height) {
                    return Err(StateError::UnavailableHistory.into());
                }
            }
        }
        Ok(walk)
    }

    async fn history_settings(
        &mut self,
        settings: &HashMap<ID, SettingsDelta>,
    ) -> Result<AuthSettings> {
        let mut order = Vec::with_capacity(settings.len());
        for (id, delta) in settings {
            self.check_store_edges(delta.height, &delta.parents, |parent| {
                settings.get(parent).map(|row| row.height)
            })?;
            order.push((id.clone(), delta.height));
        }
        sort_ids_by_height(&mut order);
        self.checkpoint()?;
        let data = order
            .iter()
            .filter_map(|(id, _)| settings[id].data.as_deref());
        let mut settings_doc = Doc::default();
        for delta in data {
            let part = Doc::decode(delta).map_err(|_| StateError::Denied)?;
            settings_doc = settings_doc.merge(&part).map_err(|_| StateError::Denied)?;
            #[cfg(test)]
            HISTORY_MERGES.set(HISTORY_MERGES.get() + 1);
            self.checkpoint()?;
            // Each merge clones the accumulated Doc. Let the delivery watchdog
            // cancel between merges even when backend loads were all ready.
            self.cooperate().await?;
        }
        let auth = auth_settings(&settings_doc);
        self.checkpoint()?;
        Ok(auth)
    }

    fn check_store_edges(
        &mut self,
        height: u64,
        parents: &[ID],
        parent_height: impl Fn(&ID) -> Option<u64>,
    ) -> Result<()> {
        self.checkpoint()?;
        charge(&mut self.0.max_edges, parents.len())?;
        for parent in parents {
            self.checkpoint()?;
            if !parent_height(parent).is_some_and(|h| h < height) {
                return Err(StateError::UnavailableHistory.into());
            }
        }
        Ok(())
    }

    async fn target_settings(&mut self, entries: &mut [Entry]) -> Result<AuthSettings> {
        let settings = self.store_order(entries, SETTINGS).map_err(mask)?;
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
            heights.insert(entry.id(), store_height(entry, store)?);
            entries.swap(members, i);
            members += 1;
        }
        let ordered = &mut entries[..members];
        for entry in ordered.iter() {
            self.checkpoint()?;
            let parents = entry.subtree_parents(store)?;
            self.check_store_edges(heights[entry.id_ref()], &parents, |parent| {
                heights.get(parent).copied()
            })?;
        }

        // With strict Store heights and closed Store edges, all members are
        // reachable from the Store tips. If native finds a dominator, every
        // node outside its closure is above it, so that closure is exactly a
        // sorted prefix. The remainder is the sorted native merge path; no
        // base (or one tip) already means a single full sort.
        sort_entries_by_store_height(store, ordered);
        Ok(ordered)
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
