//! Bounded in-memory queues for outgoing sync. Recipients can recover
//! dropped work or restart gaps by pulling from an eligible serving peer.

use std::{
    collections::{HashSet, VecDeque},
    sync::Mutex,
};

use super::{error::SyncError, peer_types::PeerId};
use crate::entry::{Entry, ID};

pub(super) const MAX_GROUPS: usize = 128;
pub(super) const MAX_IDS_PER_GROUP: usize = 256;
pub(super) const MAX_IDS_PER_BATCH: usize = 32;
// Leave room for JSON expansion under Iroh's 1 MiB request limit.
pub(super) const MAX_BATCH_BYTES: usize = 128 * 1024;

#[derive(Clone, Debug)]
pub(super) struct PendingId {
    pub(super) id: ID,
    pub(super) attempts: u32,
    pub(super) ready_at_ms: u64,
}

#[derive(Debug)]
pub(super) struct Group {
    pub(super) peer: PeerId,
    pub(super) tree: ID,
    pub(super) ids: Vec<PendingId>,
}

#[derive(Debug, Default)]
struct State {
    groups: VecDeque<Group>,
    discarded: usize,
    closed: bool,
}

/// FIFO of peer/tree groups, with FIFO ordering and deduplication within a group.
/// Producers only append; the background engine is the sole consumer.
#[derive(Debug, Default)]
pub struct SyncQueue {
    state: Mutex<State>,
}

impl SyncQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn enqueue(&self, peer: &PeerId, id: ID, tree: ID) -> Result<(), SyncError> {
        self.enqueue_batch(peer, &tree, [id])
    }

    /// A write frontier is admitted as one batch relative to shutdown.
    /// Overflow remains a recorded discard, not an admission error.
    pub(super) fn enqueue_batch(
        &self,
        peer: &PeerId,
        tree: &ID,
        ids: impl IntoIterator<Item = ID>,
    ) -> Result<(), SyncError> {
        self.admit(|state| {
            for id in ids {
                state.offer(peer, tree, id);
            }
        })
    }

    pub(super) fn enqueue_entries(
        &self,
        peer: &PeerId,
        entries: &[Entry],
    ) -> Result<(), SyncError> {
        self.admit(|state| {
            for entry in entries {
                // Bound encoding before deriving an ID from a caller's Entry.
                if entry.bounded_canonical_len(MAX_BATCH_BYTES).is_none() {
                    state.discarded = state.discarded.saturating_add(1);
                    continue;
                }
                let id = entry.id();
                let tree = entry.root().unwrap_or_else(|| id.clone());
                state.offer(peer, &tree, id);
            }
        })
    }

    fn admit(&self, offer: impl FnOnce(&mut State)) -> Result<(), SyncError> {
        let mut state = self.state.lock().unwrap();
        if state.closed {
            return Err(SyncError::EngineClosed);
        }
        offer(&mut state);
        Ok(())
    }

    pub(super) fn close(&self) {
        self.state.lock().unwrap().closed = true;
    }

    /// Returns false on overflow, which is also recorded for the next flush.
    pub(super) fn push(&self, peer: &PeerId, tree: &ID, pending: PendingId) -> bool {
        let mut state = self.state.lock().unwrap();
        !state.closed && state.push(peer, tree, pending)
    }

    pub(super) fn contains(&self, peer: &PeerId, tree: &ID, id: &ID) -> bool {
        self.state
            .lock()
            .unwrap()
            .groups
            .iter()
            .find(|group| &group.peer == peer && &group.tree == tree)
            .is_some_and(|group| group.ids.iter().any(|pending| &pending.id == id))
    }

    pub(super) fn group_count(&self) -> usize {
        self.state.lock().unwrap().groups.len()
    }

    #[cfg(test)]
    pub(super) fn drain(&self) -> std::collections::HashMap<PeerId, Vec<(ID, ID)>> {
        let mut result = std::collections::HashMap::new();
        for group in self.snapshot().state.into_inner().unwrap().groups {
            result
                .entry(group.peer)
                .or_insert_with(Vec::new)
                .extend(group.ids.into_iter().map(|id| (id.id, group.tree.clone())));
        }
        result
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.group_count() == 0
    }

    /// Copy only the next candidates. Leave them in the queue during I/O so
    /// concurrent producers cannot take their slots or enqueue duplicates.
    pub(super) fn front_batch(&self, now_ms: Option<u64>) -> Option<Group> {
        let state = self.state.lock().unwrap();
        let group = state.groups.front()?;
        Some(Group {
            peer: group.peer.clone(),
            tree: group.tree.clone(),
            ids: group
                .ids
                .iter()
                .filter(|pending| now_ms.is_none_or(|now| now >= pending.ready_at_ms))
                .take(MAX_IDS_PER_BATCH)
                .cloned()
                .collect(),
        })
    }

    /// Retire the consumed candidates and rotate any remainder behind other groups.
    pub(super) fn advance(&self, consumed: &[PendingId]) {
        let mut state = self.state.lock().unwrap();
        let mut group = state.groups.pop_front().expect("a batch was selected");
        group
            .ids
            .retain(|queued| !consumed.iter().any(|done| done.id == queued.id));
        if !group.ids.is_empty() {
            state.groups.push_back(group);
        }
    }

    pub(super) fn record_discarded(&self, n: usize) {
        let mut state = self.state.lock().unwrap();
        state.discarded = state.discarded.saturating_add(n);
    }

    pub(super) fn take_discarded(&self) -> usize {
        std::mem::take(&mut self.state.lock().unwrap().discarded)
    }

    /// Atomically capture pending work and losses for an explicit flush. Writes
    /// arriving during the flush are left for the next tick or flush.
    pub(super) fn snapshot(&self) -> Self {
        let mut state = self.state.lock().unwrap();
        Self {
            state: Mutex::new(State {
                groups: std::mem::take(&mut state.groups),
                discarded: std::mem::take(&mut state.discarded),
                closed: state.closed,
            }),
        }
    }

    /// A fresh offer has zero attempts, so keep the retry copy when both
    /// snapshots contain the same work. Filter in place to preserve each
    /// snapshot's capacity, ordering, and discard totals.
    pub(super) fn remove_retried_from_snapshot(&mut self, retries: &mut Self) {
        let retries = &retries.state.get_mut().unwrap().groups;
        self.state.get_mut().unwrap().groups.retain_mut(|fresh| {
            if let Some(retry) = retries
                .iter()
                .find(|retry| retry.peer == fresh.peer && retry.tree == fresh.tree)
            {
                let retried: HashSet<_> = retry.ids.iter().map(|pending| &pending.id).collect();
                fresh.ids.retain(|pending| !retried.contains(&pending.id));
            }
            !fresh.ids.is_empty()
        });
    }
}

impl State {
    fn offer(&mut self, peer: &PeerId, tree: &ID, id: ID) {
        self.push(
            peer,
            tree,
            PendingId {
                id,
                attempts: 0,
                ready_at_ms: 0,
            },
        );
    }

    fn push(&mut self, peer: &PeerId, tree: &ID, pending: PendingId) -> bool {
        if let Some(group) = self
            .groups
            .iter_mut()
            .find(|group| &group.peer == peer && &group.tree == tree)
        {
            if group.ids.iter().any(|queued| queued.id == pending.id) {
                return true;
            }
            if group.ids.len() < MAX_IDS_PER_GROUP {
                group.ids.push(pending);
                return true;
            }
        } else if self.groups.len() < MAX_GROUPS {
            self.groups.push_back(Group {
                peer: peer.clone(),
                tree: tree.clone(),
                ids: vec![pending],
            });
            return true;
        }
        self.discarded = self.discarded.saturating_add(1);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::crypto::PublicKey;

    #[test]
    fn queue_bounds_groups_and_ids_without_charging_duplicates() {
        let queue = SyncQueue::new();
        let peer = PeerId::new(PublicKey::random());
        let tree = ID::from_bytes("first tree");
        for i in 0..MAX_IDS_PER_GROUP {
            queue
                .enqueue(&peer, ID::from_bytes(i.to_le_bytes()), tree.clone())
                .unwrap();
        }
        queue
            .enqueue(&peer, ID::from_bytes(0usize.to_le_bytes()), tree.clone())
            .unwrap();
        queue
            .enqueue(&peer, ID::from_bytes("overflowing ID"), tree)
            .unwrap();
        for i in 1..=MAX_GROUPS {
            queue
                .enqueue(
                    &peer,
                    ID::from_bytes("entry"),
                    ID::from_bytes(i.to_le_bytes()),
                )
                .unwrap();
        }
        assert_eq!(queue.group_count(), MAX_GROUPS);
        let snapshot = queue.snapshot();
        assert_eq!(snapshot.take_discarded(), 2);
        assert_eq!(
            snapshot.front_batch(None).unwrap().ids.len(),
            MAX_IDS_PER_BATCH
        );
        assert!(queue.is_empty());
        assert_eq!(queue.take_discarded(), 0);
    }

    #[test]
    fn queue_flush_snapshots_keep_combined_capacity_and_discard_counts() {
        let queued = SyncQueue::new();
        let retries = SyncQueue::new();
        let peer = PeerId::new(PublicKey::random());
        let other_peer = PeerId::new(PublicKey::random());
        let tree = ID::from_bytes("shared tree");
        let duplicate = ID::from_bytes(0usize.to_le_bytes());
        for i in 0..MAX_IDS_PER_GROUP {
            queued
                .enqueue(&peer, ID::from_bytes(i.to_le_bytes()), tree.clone())
                .unwrap();
            assert!(retries.push(
                &peer,
                &tree,
                PendingId {
                    id: ID::from_bytes((i * 2 * MAX_IDS_PER_GROUP).to_le_bytes()),
                    attempts: 1,
                    ready_at_ms: u64::MAX,
                },
            ));
        }
        for i in 1..MAX_GROUPS {
            // The same ID at another tree or peer is separate work.
            queued
                .enqueue(&peer, duplicate.clone(), ID::from_bytes(i.to_le_bytes()))
                .unwrap();
            retries
                .enqueue(
                    &other_peer,
                    duplicate.clone(),
                    ID::from_bytes(i.to_le_bytes()),
                )
                .unwrap();
        }
        queued
            .enqueue(&other_peer, duplicate.clone(), tree.clone())
            .unwrap();
        retries
            .enqueue(&other_peer, duplicate.clone(), tree.clone())
            .unwrap();

        let mut fresh = queued.snapshot();
        let mut retry = retries.snapshot();
        fresh.remove_retried_from_snapshot(&mut retry);

        assert_eq!(fresh.group_count(), MAX_GROUPS);
        assert_eq!(retry.group_count(), MAX_GROUPS);
        assert_eq!(fresh.take_discarded(), 1);
        assert_eq!(retry.take_discarded(), 1);
        let fresh = fresh.state.into_inner().unwrap().groups;
        let retry = retry.state.into_inner().unwrap().groups;
        assert_eq!(fresh[0].ids.len(), MAX_IDS_PER_GROUP - 1);
        assert_eq!(fresh[0].ids[0].id, ID::from_bytes(1usize.to_le_bytes()));
        assert_eq!(retry[0].ids.len(), MAX_IDS_PER_GROUP);
        assert_eq!(retry[0].ids[0].id, duplicate);
        assert_eq!(retry[0].ids[0].attempts, 1);
        assert_eq!(retry[0].ids[0].ready_at_ms, u64::MAX);
    }
}
