//! Consumer-side replay for one Store and one immutable reader binding.
//!
//! The embedded engine supplies complete differences today. This fold checks
//! replay consistency, not independent authorization or completeness proofs.

use std::{
    collections::{HashMap, HashSet},
    future::{Future, ready},
};

use tokio::time::{Instant, timeout_at};

use crate::{
    ID, Snapshot,
    crdt::{CRDT, Codec, Doc},
    state::{ReadContext, ReadLimits, ReadScope, StateReader, StoreDifference},
    transaction::{Encryptor, merge_store_entry},
};

use super::{ReadError, server::engine_error};

pub(super) struct StoreFold<'a, T> {
    reader: StateReader<'a>,
    database: ID,
    store: String,
    registration: Doc,
    decryptor: Option<Box<dyn Encryptor>>,
    committed: Replay<T>,
}

#[derive(Default)]
struct Replay<T> {
    state: T,
    // Parents need not be tips: a new contribution can consume an interior node.
    heights: HashMap<ID, u64>,
    last: Option<(u64, ID)>,
    tips: HashSet<ID>,
}

impl<'a, T: CRDT + Codec + Default> StoreFold<'a, T> {
    pub(super) fn new(
        reader: StateReader<'a>,
        database: ID,
        store: String,
        registration: Doc,
        decryptor: Option<Box<dyn Encryptor>>,
    ) -> Self {
        StoreFold {
            reader,
            database,
            store,
            registration,
            decryptor,
            committed: Replay::default(),
        }
    }

    pub(super) async fn read(
        &mut self,
        at: &ReadContext,
        engine_limits: ReadLimits,
        local_limits: ReadLimits,
    ) -> Result<T, ReadError> {
        if at.database() != &self.database || at.scope() != ReadScope::Verified {
            return Err(ReadError::InvalidBoundary);
        }
        let deadline = local_limits.deadline;
        checkpoint(deadline)?;
        let mut budget = local_limits;
        charge(&mut budget.max_tips, at.snapshot().len())?;
        charge(&mut budget.max_tips, self.committed.tips.len())?;
        let offered = Snapshot::new(self.committed.tips.iter().cloned().collect());
        let difference = timeout_at(
            deadline,
            self.reader
                .read_store_difference(at, &self.store, &offered, engine_limits),
        )
        .await
        .map_err(|_| ReadError::LocalLimit)?
        .map_err(engine_error)?;
        // The embedded result is already complete. A transport must instead
        // await its own matching terminal and clean termination here.
        self.finish(at, &offered, difference, local_limits, ready(Ok(())))
            .await
    }

    async fn finish(
        &mut self,
        at: &ReadContext,
        offered: &Snapshot,
        difference: StoreDifference,
        mut budget: ReadLimits,
        terminal: impl Future<Output = Result<(), ReadError>>,
    ) -> Result<T, ReadError> {
        checkpoint(budget.deadline)?;
        if &difference.context != at
            || difference.store != self.store
            || difference.registration != self.registration
        {
            return Err(ReadError::InvalidData("Store difference binding mismatch"));
        }
        let max_live_tips = budget.max_tips;
        charge(&mut budget.max_tips, at.snapshot().len())?;
        charge(&mut budget.max_tips, offered.len())?;
        charge(&mut budget.max_tips, difference.base.len())?;
        charge(&mut budget.max_tips, difference.frontier.len())?;
        charge(&mut budget.max_entries, difference.entries.len())?;
        charge(&mut budget.max_discovered, difference.entries.len())?;
        let mut staged = if difference.base.is_empty() {
            Replay::default()
        } else {
            if &difference.base != offered {
                return Err(ReadError::InvalidData("Store difference base mismatch"));
            }
            charge(&mut budget.max_discovered, self.committed.heights.len())?;
            Replay {
                // Clone may alias interior-mutable custom state.
                state: detach(&self.committed.state)?,
                heights: self.committed.heights.clone(),
                last: self.committed.last.clone(),
                tips: self.committed.tips.clone(),
            }
        };
        for entry in difference.entries {
            checkpoint(budget.deadline)?;
            if !entry.in_tree(&self.database) || !entry.in_subtree(&self.store) {
                return Err(ReadError::InvalidData("foreign Store contribution"));
            }
            let id = entry.id_ref();
            let height = entry
                .subtree_height(&self.store)
                .map_err(|_| ReadError::InvalidData("missing Store height"))?;
            if height > i64::MAX as u64
                || staged.heights.contains_key(id)
                || staged
                    .last
                    .as_ref()
                    .is_some_and(|(h, last)| (height, id) <= (*h, last))
            {
                return Err(ReadError::InvalidData("invalid Store replay order"));
            }
            let parents = entry
                .subtree_parents(&self.store)
                .map_err(|_| ReadError::InvalidData("missing Store parents"))?;
            charge(&mut budget.max_edges, parents.len())?;
            for parent in parents {
                checkpoint(budget.deadline)?;
                if !staged.heights.get(&parent).is_some_and(|h| *h < height) {
                    return Err(ReadError::InvalidData("missing or invalid Store parent"));
                }
                staged.tips.remove(&parent);
            }
            // Bound the live frontier too, even if a later Entry consumes it.
            if staged.tips.len() >= max_live_tips {
                return Err(ReadError::LocalLimit);
            }
            staged.tips.insert(id.clone());
            staged.heights.insert(id.clone(), height);
            staged.last = Some((height, id.clone()));
            let bytes = entry
                .canonical_bytes()
                .map_err(|_| ReadError::InvalidData("invalid canonical Entry"))?;
            charge(&mut budget.max_bytes, bytes.len())?;
            drop(bytes);
            checkpoint(budget.deadline)?;
            staged.state =
                merge_store_entry(&staged.state, &entry, &self.store, |data| {
                    match &self.decryptor {
                        Some(decryptor) => T::decode(&decryptor.decrypt(data)?),
                        None => T::decode(data),
                    }
                })
                .map_err(|_| ReadError::InvalidData("Store reduction failed"))?;
            checkpoint(budget.deadline)?;
        }
        if difference.frontier.len() != staged.tips.len()
            || !difference
                .frontier
                .iter()
                .all(|tip| staged.tips.contains(tip))
        {
            return Err(ReadError::InvalidData("Store difference frontier mismatch"));
        }
        checkpoint(budget.deadline)?;
        timeout_at(budget.deadline, terminal)
            .await
            .map_err(|_| ReadError::LocalLimit)??;
        checkpoint(budget.deadline)?;
        let output = detach(&staged.state)?;
        checkpoint(budget.deadline)?;
        self.committed = staged;
        Ok(output)
    }
}

fn detach<T: Codec>(state: &T) -> Result<T, ReadError> {
    state
        .encode()
        .and_then(|bytes| T::decode(&bytes))
        .map_err(|_| ReadError::InvalidData("Store state codec failed"))
}

fn charge(remaining: &mut usize, n: usize) -> Result<(), ReadError> {
    *remaining = remaining.checked_sub(n).ok_or(ReadError::LocalLimit)?;
    Ok(())
}

fn checkpoint(deadline: Instant) -> Result<(), ReadError> {
    if Instant::now() >= deadline {
        Err(ReadError::LocalLimit)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests;
