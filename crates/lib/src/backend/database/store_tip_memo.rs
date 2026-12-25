//! Disposable memo for Store tips at exact, proof-backed main cuts.
//! Proofs gate reuse; the memo stores neither proofs nor a trust projection.

use std::collections::VecDeque;

use crate::{
    Snapshot,
    backend::{MAX_OBSERVED_MAIN_TIPS, MAX_OBSERVED_STORE_TIPS},
    entry::ID,
};

const CAPACITY: usize = 32;
const MAX_STORE_NAME_BYTES: usize = 1024;

#[derive(Debug, Default)]
pub(super) struct StoreTipMemo {
    entries: VecDeque<(ID, String, Snapshot, Snapshot)>,
}

impl StoreTipMemo {
    pub(super) fn eligible(store: &str, main: &[ID]) -> bool {
        !store.is_empty()
            && store.len() <= MAX_STORE_NAME_BYTES
            && !main.is_empty()
            && main.len() <= MAX_OBSERVED_MAIN_TIPS
    }

    // Both lookup and insertion require the caller to check current closure
    // proofs. FIFO hits and duplicate inserts do not refresh eviction order.
    pub(super) fn get(&self, tree: &ID, store: &str, main: &Snapshot) -> Option<&Snapshot> {
        self.entries
            .iter()
            .find(|(t, s, m, _)| t == tree && s == store && m == main)
            .map(|(_, _, _, tips)| tips)
    }

    pub(super) fn remember(&mut self, tree: &ID, store: &str, main: Snapshot, tips: &[ID]) {
        if tips.len() > MAX_OBSERVED_STORE_TIPS || self.get(tree, store, &main).is_some() {
            return;
        }
        if self.entries.len() == CAPACITY {
            self.entries.pop_front();
        }
        self.entries
            .push_back((tree.clone(), store.to_owned(), main, Snapshot::from(tips)));
    }
}
