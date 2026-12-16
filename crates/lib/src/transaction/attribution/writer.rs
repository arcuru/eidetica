//! A writer needs the surviving events, not their origin IDs. That reduction is
//! sufficient along a linear suffix only: at a join we must compare origins
//! again, so fall back to the complete main-DAG resolver.

use std::{collections::VecDeque, fmt, sync::Mutex};

use super::{MainHistory, Registrations, checked_entry, distinct};
use crate::{
    Result, Transaction,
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
struct WriterKey {
    account: Option<uuid::Uuid>,
    signer: Option<(PublicKey, SigKey)>,
    #[cfg(all(unix, feature = "service"))]
    remote: Option<(Option<PublicKey>, SigKey)>,
    root: ID,
    unverified: bool,
    store: String,
    literal: bool,
}

// One immutable parent cut per active Store and projection. No staged data,
// decrypted configs, encoder decisions or verification verdicts are cached.
// SigKey has structural equality but no Hash; keep a small recency queue.
#[derive(Default)]
pub(crate) struct WriterCache(Mutex<VecDeque<(WriterKey, ID, WriterCut)>>);

impl WriterCache {
    fn get(&self, key: &WriterKey) -> Option<(ID, WriterCut)> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|(k, ..)| k == key)
            .map(|(_, tip, cut)| (tip.clone(), cut.clone()))
    }

    fn insert(&self, key: WriterKey, tip: ID, cut: WriterCut) {
        let mut entries = self.0.lock().unwrap();
        if let Some(i) = entries.iter().rposition(|(k, ..)| k == &key) {
            entries.remove(i);
        } else if entries.len() >= 128 {
            entries.pop_front();
        }
        entries.push_back((key, tip, cut));
    }
}

impl fmt::Debug for WriterCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WriterCache").finish_non_exhaustive()
    }
}

impl Transaction {
    pub(super) async fn writer_cut(
        &self,
        store: &str,
        literal: bool,
        parents: &[ID],
        staged: Option<&[u8]>,
    ) -> Result<WriterCut> {
        let literal = literal || !store.contains('.');
        let project = if literal { project } else { project_legacy };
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
        let cached = cache.get(&key);
        let mut inherited = None;
        if let ([tip], Some((boundary, mut cut))) = (parents, cached)
            && self.verified_writer_tip(tip).await?
        {
            // Follow signed links back to the exact checkpoint. A root or join
            // before the checkpoint requires full reconstruction.
            let mut current = tip.clone();
            let mut suffix = Vec::new();
            loop {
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

    /// A CID proves content, not current verification. The retained frontier is
    /// ancestor-closed, including after local status downgrades. Never trust a
    /// caller-supplied snapshot as a service verification verdict.
    async fn verified_writer_tip(&self, tip: &ID) -> Result<bool> {
        if let Some(engine) = self.db.ops().local_engine() {
            return Ok(engine
                .verified_snapshot(self.db.root_id())
                .await?
                .tips()
                .contains(tip));
        }
        #[cfg(all(unix, feature = "service"))]
        if let Some(frontier) = &self.verified_frontier {
            return Ok(frontier.tips().contains(tip));
        }
        Ok(false)
    }
}
