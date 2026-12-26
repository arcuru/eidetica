//! Explicit Verified reads. The index proves membership only between two
//! observations of the same raw = Verified frontier, never Read permission.

use super::*;
use crate::{
    constants::INDEX,
    state::{ComputedDoc, check_projection, legacy_store_row},
    store::Registry,
};

/// Embedded-engine result, not available as a service v1 operation or a proof
/// of completeness for an independent replica. Entries are in native Store
/// replay order and remain intact, including any other Stores they touch.
#[derive(Debug)]
pub struct StoreDifference {
    pub context: ReadContext,
    pub store: String,
    /// Registration at the requested cut. Consumers must check compatibility
    /// with their private reducer and encryption context before extending.
    pub registration: Doc,
    /// Whether the row was selected by its literal key. For an undotted name,
    /// literal and path lookup address the same row.
    pub registration_is_literal: bool,
    /// Agreed prefix. Empty means replay from scratch, not an empty root cut.
    pub base: Snapshot,
    pub frontier: Snapshot,
    pub entries: Vec<Entry>,
}

impl StateReader<'_> {
    /// Plaintext [`Self::read_doc`] with one cumulative input budget. An index
    /// miss may require walking the pinned main history under the same limits.
    pub async fn read_doc_bounded(
        &self,
        context: &ReadContext,
        store: &str,
        limits: ReadLimits,
    ) -> Result<ComputedDoc> {
        self.read_doc_bounded_with_cut_mask(context, store, limits, |_| {})
            .await
    }

    /// Report mask transitions so a caller that cancels this future at its
    /// deadline can preserve the same error classification.
    pub(crate) async fn read_doc_bounded_with_cut_mask(
        &self,
        context: &ReadContext,
        store: &str,
        limits: ReadLimits,
        on_cut_mask: impl FnMut(bool),
    ) -> Result<ComputedDoc> {
        self.authorized(
            context,
            StateOperation::ReadDoc { store },
            limits,
            on_cut_mask,
            async |read, changed, settings| {
                let cut = context.snapshot();
                let unchanged =
                    |name: &str| changed.as_ref().is_some_and(|names| !names.contains(name));
                let value = match (store, settings) {
                    (SETTINGS, Some(doc)) => doc,
                    (INDEX | SETTINGS, _) => read.fold(cut, store, unchanged(store)).await?,
                    ("", _) => return Err(StateError::UnsupportedProjection.into()),
                    _ => {
                        read.project(cut, store, unchanged(INDEX), unchanged(store))
                            .await?
                    }
                };
                Ok(ComputedDoc {
                    context: context.clone(),
                    store: store.to_owned(),
                    value,
                })
            },
        )
        .await
    }

    /// Select the suffix only if `base` is exactly the frontier of a complete
    /// replay prefix. Otherwise select the whole Store under the same limits.
    /// The offered frontier never grants access or attests to consumer state.
    /// This is an embedded-engine read; service v1 does not expose it.
    pub async fn read_store_difference(
        &self,
        context: &ReadContext,
        store: &str,
        base: &Snapshot,
        limits: ReadLimits,
    ) -> Result<StoreDifference> {
        self.authorized(
            context,
            StateOperation::StoreDifference { store },
            limits,
            |_| {},
            async |read, changed, _| {
                if matches!(store, "" | SETTINGS | INDEX) {
                    return Err(StateError::UnsupportedProjection.into());
                }
                charge(read.budget.tips(), base.len())?;
                let unchanged =
                    |name: &str| changed.as_ref().is_some_and(|names| !names.contains(name));
                let (index, mut entries) = read
                    .selected(
                        context.snapshot(),
                        store,
                        unchanged(INDEX),
                        unchanged(store),
                    )
                    .await?;
                // Only real legacy registrations can conflict with an exact
                // literal name. Aliases, config fields and List data do not.
                let literal = index.get_literal(store);
                let mut path = store.split('.');
                let first = path.next().unwrap_or_default();
                let legacy = if store.contains('.')
                    && !first.is_empty()
                    && !path.clone().any(|segment| matches!(segment, "" | "config"))
                {
                    match legacy_store_row(&index, first, path) {
                        // A Doc without a type may just hold descendant Stores.
                        // A present but malformed type still conflicts.
                        Ok(Value::Doc(row))
                            if literal.is_some() && row.get_literal("type").is_none() =>
                        {
                            None
                        }
                        Ok(row) => Some(row),
                        Err(StateError::StoreNotFound) => None,
                        Err(StateError::UnsupportedProjection) if literal.is_some() => None,
                        Err(error) => return Err(error.into()),
                    }
                } else {
                    None
                };
                let registration = match (literal, legacy) {
                    (Some(_), Some(_)) => return Err(StateError::UnsupportedProjection.into()),
                    (Some(row), None) | (None, Some(row)) => row,
                    (None, None) => return Err(StateError::StoreNotFound.into()),
                }
                .as_doc()
                .ok_or(StateError::UnsupportedProjection)?;
                if Registry::decode_row(INDEX, store, registration)
                    .map_err(|_| StateError::UnsupportedProjection)?
                    .type_id
                    .is_empty()
                {
                    return Err(StateError::UnsupportedProjection.into());
                }
                let (prefix, frontier) = read.budget.prefix(&entries, store, base)?;
                entries.drain(..prefix);
                Ok(StoreDifference {
                    context: context.clone(),
                    store: store.to_owned(),
                    registration: registration.clone(),
                    registration_is_literal: literal.is_some(),
                    base: if prefix == 0 {
                        Snapshot::EMPTY
                    } else {
                        base.clone()
                    },
                    frontier,
                    entries,
                })
            },
        )
        .await
    }

    async fn authorized<T>(
        &self,
        context: &ReadContext,
        operation: StateOperation<'_>,
        limits: ReadLimits,
        mut on_cut_mask: impl FnMut(bool),
        compute: impl AsyncFnOnce(&mut Read<'_>, Option<HashSet<String>>, Option<Doc>) -> Result<T>,
    ) -> Result<T> {
        self.admit(context.database(), operation)?;
        let mut budget = CaptureBudget(limits, Some(limits.max_tips));
        budget.checkpoint()?;
        let backend = self
            .instance
            .require_local_engine()
            .map_err(|_| StateError::Refused)?;
        // After current Read is denied, all remaining work is cut-dependent.
        // Keep this outside the timed future so cancellation cannot reveal it.
        let mut hide_cut_errors = false;
        let mut set_cut_mask = |hide| {
            hide_cut_errors = hide;
            on_cut_mask(hide);
        };
        let result = timeout_at(limits.deadline, async {
            let tree = context.database();
            let anchor = backend
                .verified_snapshot_bounded(tree, limits.max_tips)
                .await
                .map_err(backend_failure)?;
            if anchor.is_empty() {
                return Err(StateError::Denied.into());
            }
            charge(budget.tips(), anchor.len())?;
            let mut read = Read {
                backend: backend.as_ref(),
                tree,
                anchor: &anchor,
                budget: &mut budget,
            };
            let settings = read.fold(&anchor, SETTINGS, true).await.map_err(mask)?;
            let current = self.allowed(&settings, read.budget).await?;
            if !current {
                set_cut_mask(true);
            }
            if context.scope() != ReadScope::Verified {
                return Err(if current {
                    StateError::UnsupportedProjection
                } else {
                    StateError::Denied
                }
                .into());
            }
            let cut = context.snapshot();
            charge(read.budget.tips(), cut.len())?;
            let changed = read.suffix(cut).await?;
            let unchanged =
                |name: &str| changed.as_ref().is_some_and(|names| !names.contains(name));
            let settings = if unchanged(SETTINGS) {
                if !current {
                    return Err(StateError::Denied.into());
                }
                Some(settings)
            } else if !current {
                let historical = read.fold(cut, SETTINGS, false).await?;
                if !self.allowed(&historical, read.budget).await? {
                    return Err(StateError::Denied.into());
                }
                read.budget.checkpoint()?;
                set_cut_mask(false);
                Some(historical)
            } else {
                None
            };
            compute(&mut read, changed, settings).await
        })
        .await;
        budget
            .checkpoint()
            .and_then(|()| result.map_err(|_| StateError::Limit)?)
            .map_err(|error| {
                if hide_cut_errors {
                    StateError::Denied.into()
                } else {
                    error
                }
            })
    }

    async fn allowed(&self, settings: &Doc, budget: &mut CaptureBudget) -> Result<bool> {
        let auth = auth_settings(settings);
        match resolve_permission(
            &self.pubkey,
            self.identity,
            &auth,
            Authority::Bounded(self.instance, budget),
        )
        .await
        {
            Ok(_) => Ok(true),
            Err(e @ Error::State(StateError::Limit | StateError::Refused)) => Err(e),
            Err(_) => Ok(false),
        }
    }
}

impl CaptureBudget {
    // store_order already proved strict heights and complete Store closure.
    // A prefix ending at C must end with a member of C. Check equality once,
    // when the last offered tip appears, never just membership or max height.
    pub(super) fn prefix(
        &mut self,
        entries: &[Entry],
        store: &str,
        base: &Snapshot,
    ) -> Result<(usize, Snapshot)> {
        let tip_allowance = *self.tips();
        let mut tips = HashSet::new();
        let mut remaining = base.len();
        let mut prefix = 0;
        for (i, entry) in entries.iter().enumerate() {
            self.checkpoint()?;
            let parents = entry.subtree_parents(store)?;
            charge(&mut self.0.max_edges, parents.len())?;
            for parent in parents {
                tips.remove(&parent);
            }
            // A wide intermediate prefix can collapse to a small final cut.
            if tips.len() >= tip_allowance {
                return Err(StateError::Limit.into());
            }
            tips.insert(entry.id());
            if base.binary_search(entry.id_ref()).is_ok() {
                remaining -= 1;
                if remaining == 0
                    && tips.len() == base.len()
                    && base.iter().all(|id| tips.contains(id))
                {
                    prefix = i + 1;
                }
            }
        }
        charge(self.tips(), tips.len())?;
        Ok((prefix, Snapshot::new(tips.into_iter().collect())))
    }

    fn tips(&mut self) -> &mut usize {
        self.1.as_mut().expect("explicit reads budget frontier IDs")
    }
}

struct Read<'a> {
    backend: &'a dyn BackendImpl,
    tree: &'a ID,
    anchor: &'a Snapshot,
    budget: &'a mut CaptureBudget,
}

impl Read<'_> {
    async fn load_in_tree(&mut self, id: &ID) -> Result<Entry> {
        self.budget.cooperate().await?;
        charge(&mut self.budget.0.max_entries, 1)?;
        let (entry, bytes) = self
            .backend
            .get_bounded(id, self.budget.0.max_bytes)
            .await
            .map_err(history_failure)?;
        charge(&mut self.budget.0.max_bytes, bytes)?;
        if entry.id_ref() != id || !entry.in_tree(self.tree) {
            return Err(StateError::InvalidBoundary.into());
        }
        Ok(entry)
    }

    async fn load(&mut self, id: &ID) -> Result<Entry> {
        let entry = self.load_in_tree(id).await?;
        if self
            .backend
            .get_verification_status(id)
            .await
            .map_err(history_failure)?
            != VerificationStatus::Verified
        {
            return Err(StateError::UnavailableHistory.into());
        }
        Ok(entry)
    }

    // Stop at the requested tips. A redundant ancestor may be hidden behind
    // another requested tip; in that case prove reachability on the cold path.
    async fn suffix(&mut self, cut: &Snapshot) -> Result<Option<HashSet<String>>> {
        if cut.is_empty() {
            return Err(StateError::InvalidBoundary.into());
        }
        let mut changed = HashSet::new();
        if cut == self.anchor {
            return Ok(Some(changed));
        }
        let mut reached = 0;
        let mut walk = Walk::new(self.anchor, self.budget)?;
        while let Some(id) = walk.pending.pop() {
            if cut.tips().binary_search(&id).is_ok() {
                reached += 1;
                continue;
            }
            let entry = self.load(&id).await?;
            let parents = entry.parents()?;
            if parents.is_empty() && &id != self.tree {
                return Err(StateError::UnavailableHistory.into());
            }
            walk.extend(parents, self.budget)?;
            changed.extend(entry.subtrees());
        }
        if reached != cut.len() {
            let unresolved: Vec<_> = if reached != 0 {
                let all = self
                    .budget
                    .verified_entries(self.backend, self.tree, self.anchor)
                    .await?;
                let ids: HashSet<_> = all.iter().map(Entry::id_ref).collect();
                cut.iter().filter(|id| !ids.contains(id)).collect()
            } else {
                cut.iter().collect()
            };
            if unresolved.is_empty() {
                return Ok(None);
            }

            // These IDs were not reached from Verified. Like native reachability,
            // check only presence and tree membership, not their own status.
            // A foreign target invalidates the cut even if another is absent.
            let mut missing = false;
            for id in unresolved {
                charge(&mut self.budget.0.max_discovered, 1)?;
                match self.load_in_tree(id).await {
                    Ok(_) => {}
                    Err(Error::State(StateError::UnavailableHistory)) => missing = true,
                    Err(error) => return Err(error),
                }
            }
            return Err(if missing {
                StateError::UnavailableHistory
            } else {
                StateError::InvalidBoundary
            }
            .into());
        }
        Ok(Some(changed))
    }

    async fn boundary(&mut self, store: &str) -> Result<Option<Snapshot>> {
        self.budget.checkpoint()?;
        let tips = self.budget.tips();
        let pair = self
            .backend
            .try_verified_store_boundary_budgeted(self.tree, store, tips)
            .await
            .map_err(history_failure)?;
        let Some((main, frontier)) = pair else {
            return Ok(None);
        };
        Ok((main == *self.anchor).then_some(frontier))
    }

    async fn indexed(&mut self, store: &str, unchanged: bool) -> Result<Option<Vec<Entry>>> {
        if !unchanged {
            return Ok(None);
        }
        let attempt = async {
            let Some(tips) = self.boundary(store).await? else {
                return Ok(None);
            };
            self.indexed_at(store, tips).await
        };
        match attempt.await {
            // Only the pinned closure can establish a history gap.
            Err(Error::State(StateError::InvalidBoundary | StateError::UnavailableHistory)) => {
                Ok(None)
            }
            result => result,
        }
    }

    async fn indexed_at(&mut self, store: &str, tips: Snapshot) -> Result<Option<Vec<Entry>>> {
        let mut walk = Walk::new(&tips, self.budget)?;
        let mut entries = Vec::new();
        while let Some(id) = walk.pending.pop() {
            let entry = self.load(&id).await?;
            if !entry.in_subtree(store) {
                return Err(StateError::InvalidBoundary.into());
            }
            walk.extend(entry.subtree_parents(store)?, self.budget)?;
            entries.push(entry);
        }
        if self.boundary(store).await?.as_ref() != Some(&tips) {
            return Ok(None);
        }
        self.budget.store_order(&mut entries, store)?;
        Ok(Some(entries))
    }

    async fn selected(
        &mut self,
        cut: &Snapshot,
        store: &str,
        index_unchanged: bool,
        unchanged: bool,
    ) -> Result<(Doc, Vec<Entry>)> {
        if let Some(index) = self.indexed(INDEX, index_unchanged).await?
            && let Some(entries) = self.indexed(store, unchanged).await?
        {
            return Ok((self.budget.fold_ordered(&index, INDEX).await?, entries));
        }
        let mut entries = self
            .budget
            .verified_entries(self.backend, self.tree, cut)
            .await?;
        let index = self.budget.store_order(&mut entries, INDEX)?;
        let registration = self.budget.fold_ordered(index, INDEX).await?;
        let count = self.budget.store_order(&mut entries, store)?.len();
        entries.truncate(count);
        Ok((registration, entries))
    }

    async fn project(
        &mut self,
        cut: &Snapshot,
        store: &str,
        index_unchanged: bool,
        unchanged: bool,
    ) -> Result<Doc> {
        if let Some(entries) = self.indexed(INDEX, index_unchanged).await? {
            check_projection(&self.budget.fold_ordered(&entries, INDEX).await?, store)?;
            return self.fold(cut, store, unchanged).await;
        }
        // A registration changes the Index even when the requested Store
        // hasn't moved. Its pinned main closure already covers both Stores.
        let mut entries = self
            .budget
            .verified_entries(self.backend, self.tree, cut)
            .await?;
        let index = self.budget.store_order(&mut entries, INDEX)?;
        check_projection(&self.budget.fold_ordered(index, INDEX).await?, store)?;
        let ordered = self.budget.store_order(&mut entries, store)?;
        self.budget.fold_ordered(ordered, store).await
    }

    async fn fold(&mut self, cut: &Snapshot, store: &str, unchanged: bool) -> Result<Doc> {
        if let Some(entries) = self.indexed(store, unchanged).await? {
            return self.budget.fold_ordered(&entries, store).await;
        }
        let mut entries = self
            .budget
            .verified_entries(self.backend, self.tree, cut)
            .await?;
        let ordered = self.budget.store_order(&mut entries, store)?;
        self.budget.fold_ordered(ordered, store).await
    }
}

#[tokio::test]
async fn bounded_doc_discards_a_changed_fence_and_charges_the_miss() -> Result<()> {
    use crate::{Database, auth::crypto::generate_keypair, store::DocStore};
    let instance = super::tests::instance().await?;
    let db = Database::create(&instance, generate_keypair().0, Doc::new()).await?;
    let backend = instance.require_local_engine()?;
    let anchor = db.snapshot().await?;
    let limits = super::tests::limits();
    let mut budget = CaptureBudget(limits, Some(limits.max_tips));
    let mut read = Read {
        backend: backend.as_ref(),
        tree: db.root_id(),
        anchor: &anchor,
        budget: &mut budget,
    };
    let tips = read.boundary(SETTINGS).await?.expect("indexed Settings");
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("advance")
            .await?
            .set("value", "new")
            .await
    })
    .await?;
    // Settings tips did not change, but raw main did.
    assert!(read.indexed_at(SETTINGS, tips).await?.is_none());
    assert_eq!(read.budget.0.max_entries, limits.max_entries - 1);
    assert_eq!(*read.budget.tips(), limits.max_tips - 6);
    let old = read.fold(&anchor, "advance", true).await?;
    assert!(old.is_empty());
    assert_eq!(read.budget.0.max_entries, limits.max_entries - 2);
    Ok(())
}

#[tokio::test]
async fn bounded_doc_retries_an_index_gap_but_reports_a_pinned_gap() -> Result<()> {
    use crate::{
        Database, Instance, NewAccount, auth::crypto::generate_keypair,
        backend::database::InMemory, database::DatabaseKey, store::DocStore,
    };
    let (instance, _) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
            .await?;
    let (owner, _) = generate_keypair();
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let key = DatabaseKey::new(owner);
    let reader = StateReader::new(&instance, &key);
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("payload")
            .await?
            .set("value", "pinned")
            .await
    })
    .await?;
    let cut = reader.capture(db.root_id(), ReadScope::Verified).await?;
    db.with_transaction(|tx| async move {
        tx.get_store::<DocStore>("advance")
            .await?
            .set("value", "new")
            .await
    })
    .await?;
    let anchor = db.snapshot().await?;
    let backend = instance.require_local_engine()?;
    let memory = backend
        .as_any()
        .downcast_ref::<InMemory>()
        .expect("in-memory fixture");
    let native = reader.read_doc(&cut, "payload").await?;
    for bogus_tip in [
        ID::from_dagcbor_bytes(b"lost index tip"),
        anchor.tips()[0].clone(),
    ] {
        // Change only the optional Store index, leaving main/Verified and
        // the pinned Entries intact. Cover missing and wrong-Store tips.
        memory
            .inner
            .write()
            .unwrap()
            .tips
            .get_mut(db.root_id())
            .unwrap()
            .subtree_tips
            .insert("payload".into(), HashSet::from([bogus_tip]));
        let got = reader
            .read_doc_bounded(&cut, "payload", super::tests::limits())
            .await?;
        assert_eq!(got.value, native.value);

        // Two Entries can load the pinned closure alone, but cannot also
        // pay for the failed indexed load.
        let mut limits = super::tests::limits();
        limits.max_entries = 2;
        let mut budget = CaptureBudget(limits, Some(limits.max_tips));
        let mut read = Read {
            backend: backend.as_ref(),
            tree: db.root_id(),
            anchor: &anchor,
            budget: &mut budget,
        };
        assert_eq!(
            read.fold(cut.snapshot(), "payload", false).await?,
            native.value
        );
        let mut budget = CaptureBudget(limits, Some(limits.max_tips));
        read.budget = &mut budget;
        let result = read.fold(cut.snapshot(), "payload", true).await;
        assert!(
            matches!(result, Err(Error::State(StateError::Limit))),
            "{result:?}"
        );
    }
    memory
        .inner
        .write()
        .unwrap()
        .entries
        .remove(&cut.snapshot().tips()[0]);
    super::tests::compare_doc_error(&reader, &cut, "payload", StateError::UnavailableHistory).await;
    Ok(())
}

struct Walk {
    pending: Vec<ID>,
    seen: HashSet<ID>,
}

impl Walk {
    fn new(tips: &Snapshot, budget: &mut CaptureBudget) -> Result<Self> {
        charge(&mut budget.0.max_discovered, tips.len())?;
        Ok(Self {
            pending: tips.tips().to_vec(),
            seen: tips.iter().cloned().collect(),
        })
    }

    fn extend(&mut self, parents: Vec<ID>, budget: &mut CaptureBudget) -> Result<()> {
        charge(&mut budget.0.max_edges, parents.len())?;
        for parent in parents {
            budget.checkpoint()?;
            if !self.seen.contains(&parent) {
                charge(&mut budget.0.max_discovered, 1)?;
                self.seen.insert(parent.clone());
                self.pending.push(parent);
            }
        }
        Ok(())
    }
}
