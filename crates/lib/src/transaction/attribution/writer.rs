//! A writer needs the surviving events, not their origin IDs. That reduction is
//! sufficient along a linear suffix only: at a join we must compare origins
//! again, so fall back to the complete main-DAG resolver.

use std::{collections::HashMap, fmt, sync::Mutex};

use super::{MainHistory, Registrations, checked_entry, distinct};
use crate::{
    Result, Transaction,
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

// One immutable parent cut per active Store and projection. No staged data,
// decrypted configs, encoder decisions or verification verdicts are cached.
#[derive(Default)]
pub(crate) struct WriterCache(Mutex<HashMap<(String, bool), (ID, WriterCut)>>);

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
        let key = (store.to_owned(), literal);
        let cache = &self.db.writer_cache.0;
        let cached = cache.lock().unwrap().get(&key).cloned();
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
            let mut cache = cache.lock().unwrap();
            if cache.len() >= 128 && !cache.contains_key(&key) {
                cache.clear();
            }
            cache.insert(key, (tip.clone(), cut.clone()));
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
