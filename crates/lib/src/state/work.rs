//! Request-local limits for the serving adapter. No bulk backend call may run
//! under this budget: a rejected batch could already have been materialized.

use std::{
    collections::{BTreeMap, HashSet},
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

use tokio::time::Instant;

use crate::{
    Entry, ID, Result, Snapshot,
    backend::{BackendImpl, IndexedStore},
    crdt::{Codec, Doc},
};

use super::StateError;

pub(crate) const MAX_TIPS: usize = 64;

pub(crate) struct ReadWork {
    remaining_entries: AtomicUsize,
    remaining_bytes: AtomicUsize,
    max_object: usize,
    deadline: Instant,
}

impl ReadWork {
    #[cfg(all(unix, feature = "service"))]
    pub(crate) fn new(
        entries: usize,
        bytes: usize,
        max_object: usize,
        duration: std::time::Duration,
    ) -> Self {
        Self {
            remaining_entries: AtomicUsize::new(entries),
            remaining_bytes: AtomicUsize::new(bytes),
            max_object,
            deadline: Instant::now() + duration,
        }
    }

    pub(crate) async fn checkpoint(&self) -> Result<()> {
        // Point reads on the in-memory backend may otherwise never yield.
        tokio::task::yield_now().await;
        if Instant::now() >= self.deadline {
            return Err(StateError::Limit.into());
        }
        Ok(())
    }

    async fn bounded<T>(&self, read: impl Future<Output = Result<T>>) -> Result<T> {
        self.checkpoint().await?;
        tokio::time::timeout_at(self.deadline, read)
            .await
            .map_err(|_| StateError::Limit)?
    }

    pub(crate) async fn verified(&self, backend: &dyn BackendImpl, tree: &ID) -> Result<Snapshot> {
        self.bounded(backend.verified_snapshot_bounded(tree, MAX_TIPS))
            .await
    }

    pub(crate) async fn entry(&self, backend: &dyn BackendImpl, id: &ID) -> Result<Entry> {
        self.remaining_entries
            .try_update(Relaxed, Relaxed, |n| n.checked_sub(1))
            .map_err(|_| StateError::Limit)?;
        let max_bytes = self.remaining_bytes.load(Relaxed).min(self.max_object);
        let (entry, bytes) = self
            .bounded(backend.get_bounded(id, max_bytes))
            .await
            .map_err(|e| {
                if e.is_not_found() {
                    StateError::UnavailableHistory.into()
                } else {
                    e
                }
            })?;
        if bytes > max_bytes {
            return Err(StateError::Limit.into());
        }
        self.remaining_bytes
            .try_update(Relaxed, Relaxed, |n| n.checked_sub(bytes))
            .map_err(|_| StateError::Limit)?;
        self.checkpoint().await?;
        Ok(entry)
    }

    pub(crate) async fn require_reachable(
        &self,
        backend: &dyn BackendImpl,
        tree: &ID,
        from: &Snapshot,
        targets: &[ID],
    ) -> Result<()> {
        // Preserve missing history vs. an existing but foreign/non-ancestor
        // boundary. Targets are few and charging their reads is intentional.
        for id in targets.iter().filter(|id| !from.tips().contains(id)) {
            let entry = self.entry(backend, id).await?;
            if entry.id_ref() != id || !entry.in_tree(tree) {
                return Err(StateError::InvalidBoundary.into());
            }
        }
        let mut remaining: HashSet<_> = targets.iter().collect();
        remaining.retain(|id| !from.tips().contains(id));
        let mut walk = Walk::new(from);
        while !remaining.is_empty() {
            let Some(entry) = walk.next(self, backend, tree).await? else {
                return Err(StateError::InvalidBoundary.into());
            };
            remaining.remove(entry.id_ref());
        }
        Ok(())
    }

    // Read only this Store when an index covers the exact cut. Otherwise walk
    // immutable main ancestry. Retain only selected deltas, not the Entries.
    pub(crate) async fn fold(
        &self,
        backend: &dyn BackendImpl,
        tree: &ID,
        at: &Snapshot,
        store: &str,
        main_order: bool,
    ) -> Result<Doc> {
        let max_entries = self
            .remaining_entries
            .load(Relaxed)
            .min(Walk::MAX_DISCOVERED);
        let indexed = self
            .bounded(backend.indexed_store_at(tree, store, at, max_entries))
            .await?;
        let mut walk = match &indexed {
            Some(IndexedStore::Tips(tips)) => Walk::from_ids(tips.tips(), Links::Store(store)),
            Some(IndexedStore::Members(members)) => Walk::from_ids(members, Links::None),
            None => Walk::new(at),
        };
        let mut needed = HashSet::new();
        let mut contributions = HashSet::new();
        let mut deltas = BTreeMap::new();
        while let Some(entry) = walk.next(self, backend, tree).await? {
            if entry.in_subtree(store) {
                let id = entry.id();
                contributions.insert(id.clone());
                let parents = entry.subtree_parents(store)?;
                if needed.len().saturating_add(parents.len()) > Walk::MAX_DISCOVERED {
                    return Err(StateError::Limit.into());
                }
                needed.extend(parents);
                if let Ok(data) = entry.data(store) {
                    let height = if main_order {
                        entry.height()
                    } else {
                        entry.subtree_height(store)?
                    };
                    deltas.insert((height, id), data.to_vec());
                }
            } else if indexed.is_some() {
                return Err(StateError::InvalidBoundary.into());
            }
        }
        if !needed.is_subset(&contributions) {
            return Err(StateError::UnavailableHistory.into());
        }
        let mut result = Doc::new();
        for data in deltas.into_values() {
            self.checkpoint().await?;
            result.merge_from(&Doc::decode(&data)?);
        }
        Ok(result)
    }
}

/// A pull-driven ancestry walk. Descendants can arrive before their parents;
/// keep only IDs between items, and validate advertised coverage separately.
pub(crate) struct Walk<'a> {
    stack: Vec<ID>,
    discovered: HashSet<ID>,
    links: Links<'a>,
}

enum Links<'a> {
    Main,
    Store(&'a str),
    None,
}

impl<'a> Walk<'a> {
    pub(crate) const MAX_DISCOVERED: usize = 8192;

    pub(crate) fn new(at: &Snapshot) -> Self {
        Self::from_ids(at.tips(), Links::Main)
    }

    fn from_ids(ids: &[ID], links: Links<'a>) -> Self {
        Self {
            stack: ids.to_vec(),
            discovered: ids.iter().cloned().collect(),
            links,
        }
    }

    pub(crate) async fn next(
        &mut self,
        work: &ReadWork,
        backend: &dyn BackendImpl,
        tree: &ID,
    ) -> Result<Option<Entry>> {
        let Some(id) = self.stack.pop() else {
            return Ok(None);
        };
        let entry = work.entry(backend, &id).await?;
        if entry.id_ref() != &id || !entry.in_tree(tree) {
            return Err(StateError::InvalidBoundary.into());
        }
        let parents = match self.links {
            Links::Main => entry.parents()?,
            Links::Store(store) => entry
                .subtree_parents(store)
                .map_err(|_| StateError::InvalidBoundary)?,
            Links::None => Vec::new(),
        };
        for id in parents {
            if self.discovered.insert(id.clone()) {
                if self.discovered.len() > Self::MAX_DISCOVERED {
                    return Err(StateError::Limit.into());
                }
                self.stack.push(id);
            }
        }
        Ok(Some(entry))
    }
}

#[cfg(all(test, unix, feature = "service"))]
mod tests {
    use super::*;
    use crate::{
        Database, DatabaseKey, Error, Instance, NewAccount, PrivateKey,
        backend::database::InMemory,
        state::{ReadScope, StateReader},
    };

    #[tokio::test]
    async fn test_v1_explicit_cut_stops_after_current_authority_limit() {
        let (instance, _) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("local"))
                .await
                .unwrap();
        let owner = DatabaseKey::new(PrivateKey::generate());
        let db = Database::create(&instance, owner.clone(), Doc::new())
            .await
            .unwrap();
        let reader = StateReader::new(&instance, &owner);
        let cut = reader
            .capture(db.root_id(), ReadScope::Verified)
            .await
            .unwrap();
        // Positive control: the cut and its original Settings fit this budget.
        let budget = || ReadWork::new(16, 4096, 4096, std::time::Duration::from_secs(2));
        assert!(
            reader
                .with_work(&budget())
                .authorize_explicit_cut(&cut)
                .await
                .is_ok()
        );

        db.with_transaction(
            |tx| async move { tx.get_settings()?.set_name(&"x".repeat(8192)).await },
        )
        .await
        .unwrap();
        let work = budget();
        let reader = StateReader::new(&instance, &owner).with_work(&work);
        assert!(matches!(
            reader.authorize_explicit_cut(&cut).await,
            Err(Error::State(StateError::Limit))
        ));
        // Only the root and the oversized Settings point read were attempted.
        // Even if historical reachability would also fail, do not attempt it.
        assert_eq!(work.remaining_entries.load(Relaxed), 14);
    }
}
