//! A writer needs the surviving events, not their origin IDs. That reduction is
//! sufficient along a linear suffix only: at a join we must compare origins
//! again, so fall back to the indexed main-DAG resolver.

use std::{
    collections::VecDeque,
    fmt,
    sync::{Arc, Mutex},
};

use super::{MainHistory, Registrations, checked_entry, distinct};
use crate::{
    Result, Snapshot, Transaction,
    auth::{crypto::PublicKey, types::SigKey},
    constants::INDEX,
    entry::ID,
    store::attribution::{ConfigState, RowDelta, TypeEvent, project, project_legacy},
};

#[derive(Clone)]
pub(super) struct WriterCut {
    pub types: Vec<TypeEvent>,
    pub configs: Vec<ConfigState>,
    pub malformed_path: bool,
}

impl WriterCut {
    fn apply(&mut self, delta: RowDelta) {
        if let Some(event) = delta.type_event {
            self.malformed_path |= event == TypeEvent::Malformed;
            self.types = vec![event];
        }
        if let Some(event) = delta.config {
            self.configs = distinct(self.configs.iter().map(|base| base.apply(&event)));
        }
    }
}

// The signing key need not be the service read identity (e.g. after with_key).
#[derive(PartialEq, Eq)]
pub(super) struct WriterKey {
    account: Option<uuid::Uuid>,
    signer: Option<(PublicKey, SigKey)>,
    #[cfg(all(unix, feature = "service"))]
    remote: Option<(Option<PublicKey>, SigKey)>,
    root: ID,
    unverified: bool,
    store: String,
    literal: bool,
}

struct Witnesses {
    key: WriterKey,
    main: Snapshot,
    tips: Snapshot,
    ids: Vec<ID>,
}

// One writer checkpoint and a bounded history of read witnesses. No staged data,
// decrypted configs, encoder decisions or verification verdicts are cached.
// SigKey has structural equality but no Hash; keep a small recency queue.
#[derive(Default)]
pub(crate) struct WriterCache {
    writers: Mutex<VecDeque<(WriterKey, ID, WriterCut)>>,
    samples: Mutex<VecDeque<Witnesses>>,
}

impl WriterCache {
    fn get(&self, key: &WriterKey) -> Option<(ID, WriterCut)> {
        self.writers
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|(k, ..)| k == key)
            .map(|(_, tip, cut)| (tip.clone(), cut.clone()))
    }

    fn insert(&self, key: WriterKey, tip: ID, cut: WriterCut) {
        let mut entries = self.writers.lock().unwrap();
        if let Some(i) = entries.iter().rposition(|(k, ..)| k == &key) {
            entries.remove(i);
        } else if entries.len() >= 128 {
            entries.pop_front();
        }
        entries.push_back((key, tip, cut));
    }

    // One contribution per distinct registration frontier, not an assertion
    // about Type compatibility. Re-read and interpret each on a warm hit.
    pub(super) fn samples(
        &self,
        key: &WriterKey,
        main: &Snapshot,
        tips: &Snapshot,
        current: bool,
    ) -> Option<(Snapshot, Vec<ID>)> {
        let entries = self.samples.lock().unwrap();
        let mut matching = entries
            .iter()
            .rev()
            .filter(|w| &w.key == key && &w.tips == tips);
        // Only the live Verified frontier can cover a different, still
        // Verified cut. Historical reads require an exact match.
        matching
            .clone()
            .find(|w| &w.main == main)
            .or_else(|| if current { matching.next() } else { None })
            .map(|w| (w.main.clone(), w.ids.clone()))
    }

    pub(super) fn remember(&self, key: WriterKey, main: Snapshot, tips: Snapshot, ids: Vec<ID>) {
        // Never truncate a frontier or its witnesses to fit the cache.
        if main.len() > 256 || tips.len() > 64 || ids.len() > 256 {
            return;
        }
        let mut samples = self.samples.lock().unwrap();
        samples.retain(|w| w.key != key || w.main != main);
        if samples.len() == 128 {
            samples.pop_front();
        }
        samples.push_back(Witnesses {
            key,
            main,
            tips,
            ids,
        });
    }
}

impl fmt::Debug for WriterCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WriterCache").finish_non_exhaustive()
    }
}

impl Transaction {
    pub(super) fn attribution_cache(
        &self,
        store: &str,
        literal: bool,
    ) -> Result<(Arc<WriterCache>, WriterKey)> {
        // open_remote accepts an independent connection. Use the actual read
        // seam's session, never the supplied Instance's cache, for remote ops.
        #[cfg(all(unix, feature = "service"))]
        let conn = self.db.ops().remote_connection();
        #[cfg(all(unix, feature = "service"))]
        let cache = match &conn {
            Some(conn) => conn.writer_cache(),
            None => self.db.instance()?.writer_cache(),
        };
        #[cfg(not(all(unix, feature = "service")))]
        let cache = self.db.instance()?.writer_cache();
        let key = WriterKey {
            account: self.db.writer_scope,
            signer: self
                .provided_signing_key
                .as_ref()
                .map(|(key, identity)| (key.public_key(), identity.clone())),
            #[cfg(all(unix, feature = "service"))]
            remote: conn.map(|c| (c.writer_signer(), self.db.ops().remote_identity())),
            root: self.db.root_id().clone(),
            unverified: self.db.includes_unverified(),
            store: store.to_owned(),
            literal,
        };
        Ok((cache, key))
    }

    pub(super) async fn writer_cut(
        &self,
        store: &str,
        literal: bool,
        parents: &[ID],
        staged: Option<&[u8]>,
    ) -> Result<WriterCut> {
        let literal = literal || !store.contains('.');
        let project = if literal { project } else { project_legacy };
        let (cache, key) = self.attribution_cache(store, literal)?;
        let cached = cache.get(&key);
        let mut inherited = None;
        if let ([tip], Some((boundary, mut cut))) = (parents, cached)
            && self
                .db
                .ops()
                .verified_index_parents(self.db.root_id(), tip)
                .await?
                .is_some()
        {
            // Follow signed links back to the exact checkpoint. A root or join
            // before the checkpoint requires full reconstruction.
            let mut current = tip.clone();
            let mut suffix = Vec::new();
            // A different branch may never reach the checkpoint. Bound the
            // speculative walk before switching to indexed ancestry.
            for _ in 0..8 {
                // Even a zero-length suffix uses the authorized read seam.
                let entry = checked_entry(self, store, &current).await?;
                if current == boundary {
                    for delta in suffix.into_iter().rev() {
                        cut.apply(delta);
                    }
                    inherited = Some(cut);
                    break;
                }
                let links = entry.parents()?;
                let [parent] = links.as_slice() else { break };
                if let Ok(index) = entry.data(INDEX) {
                    suffix.push(project(index, store));
                }
                current = parent.clone();
            }
        }
        let mut cut = match inherited {
            Some(cut) => cut,
            None => {
                #[cfg(any(test, feature = "testing"))]
                crate::testing::record_attribution_rebuild();
                let history = MainHistory::load(self, store, parents).await?;
                let mut registrations = Registrations::with_projection(&history, project);
                let frontier = registrations.inherited(&history.positions(parents)?);
                WriterCut {
                    types: distinct(
                        frontier
                            .types
                            .iter()
                            .map(|n| registrations.types[n].clone()),
                    ),
                    configs: registrations.config_states(&frontier.configs),
                    malformed_path: registrations
                        .types
                        .values()
                        .any(|e| *e == TypeEvent::Malformed),
                }
            }
        };
        if let [tip] = parents {
            cache.insert(key, tip.clone(), cut.clone());
        }
        if let Some(index) = staged {
            cut.apply(project(index, store));
        }
        Ok(cut)
    }
}
