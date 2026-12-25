//! Explicit Verified reads. The index proves membership only between two
//! observations of the same raw = Verified frontier, never Read permission.

use super::*;
use crate::{
    backend::database::sorting::sort_ids_by_height,
    constants::INDEX,
    state::{ComputedDoc, check_projection},
};

mod table;
pub(crate) use table::{Cursor, DeltaCursor, DeltaRequest, PageRequest};
use table::{DeltaPage, Page};

enum ProjectionRequest<'a> {
    StoreParents,
    StoreDoc,
    Doc,
    Table(PageRequest<'a>),
    Delta(&'a ReadContext, DeltaRequest<'a>),
}

enum Projection {
    StoreParents(Snapshot),
    StoreDoc(ComputedDoc),
    Doc(ComputedDoc),
    Table(Page),
    Delta(DeltaPage),
}

impl StateReader<'_> {
    /// Store parents for a transaction pinned to this exact Verified main cut.
    /// Unlike a State projection, this requires current Read at every hop and
    /// does not require a registered Store. An absent Store has no parents.
    pub async fn read_store_parents_bounded(
        &self,
        context: &ReadContext,
        store: &str,
        limits: ReadLimits,
    ) -> Result<Snapshot> {
        match self
            .read_bounded_inner(
                context,
                store,
                limits,
                ProjectionRequest::StoreParents,
                |_| {},
            )
            .await?
        {
            Projection::StoreParents(parents) => Ok(parents),
            _ => unreachable!(),
        }
    }

    /// Ordinary plaintext Store history as a Doc at this exact Verified main
    /// cut. Requires current Read at every delegation hop. Like a transaction's
    /// historical Doc read, this does not consult the Store registry, returns
    /// an empty Doc when there is no history, and propagates decode errors.
    pub async fn read_store_doc_bounded(
        &self,
        context: &ReadContext,
        store: &str,
        limits: ReadLimits,
    ) -> Result<ComputedDoc> {
        match self
            .read_bounded_inner(context, store, limits, ProjectionRequest::StoreDoc, |_| {})
            .await?
        {
            Projection::StoreDoc(doc) => Ok(doc),
            _ => unreachable!(),
        }
    }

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
        match self
            .read_bounded_inner(context, store, limits, ProjectionRequest::Doc, on_cut_mask)
            .await?
        {
            Projection::Doc(doc) => Ok(doc),
            _ => unreachable!(),
        }
    }

    async fn read_bounded_inner(
        &self,
        context: &ReadContext,
        store: &str,
        limits: ReadLimits,
        request: ProjectionRequest<'_>,
        mut on_cut_mask: impl FnMut(bool),
    ) -> Result<Projection> {
        self.admit(context.database(), StateOperation::ReadDoc { store })?;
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
            let cold = !matches!(request, ProjectionRequest::Doc);
            let settings = read.settings(&anchor, true, cold).await.map_err(mask)?;
            let live = matches!(
                request,
                ProjectionRequest::StoreParents | ProjectionRequest::StoreDoc
            );
            let mut delegated = Vec::new();
            let authority = if live {
                BoundedDelegation::Current(&mut *read.budget, &mut delegated)
            } else {
                BoundedDelegation::Committed(&mut *read.budget)
            };
            let current = self.allowed(&settings, authority).await?;
            if live {
                if !current {
                    return Err(StateError::Denied.into());
                }
                read.recheck_authority(self.instance, &delegated).await?;
            }
            if !current {
                set_cut_mask(true);
            }
            let (changed, historical) = self.prove_cut(&mut read, context, current, cold).await?;
            if let ProjectionRequest::Delta(after, _) = &request {
                self.prove_cut(&mut read, after, current, true).await?;
            }
            // A historical grant for one cut does not unmask anything
            // about the other cut, including exhaustion during its proof.
            if !current {
                read.budget.checkpoint()?;
                set_cut_mask(false);
            }
            match request {
                ProjectionRequest::StoreParents => {
                    if store.is_empty() {
                        return Err(StateError::UnsupportedProjection.into());
                    }
                    return read
                        .store_parents(context.snapshot(), store)
                        .await
                        .map(Projection::StoreParents);
                }
                ProjectionRequest::StoreDoc => {
                    if store.is_empty() {
                        return Err(StateError::UnsupportedProjection.into());
                    }
                    let value = read.fold_cold(context.snapshot(), store).await?;
                    return Ok(Projection::StoreDoc(ComputedDoc {
                        context: context.clone(),
                        store: store.to_owned(),
                        value,
                    }));
                }
                ProjectionRequest::Table(request) => {
                    return read
                        .page(context, store, request)
                        .await
                        .map(Projection::Table);
                }
                ProjectionRequest::Delta(after, request) => {
                    return read
                        .table_delta(context, after, store, request)
                        .await
                        .map(Projection::Delta);
                }
                ProjectionRequest::Doc => {}
            }
            let cut = context.snapshot();
            let unchanged =
                |name: &str| changed.as_ref().is_some_and(|names| !names.contains(name));
            let settings = if unchanged(SETTINGS) {
                Some(settings)
            } else {
                historical
            };
            let value = match (store, settings) {
                (SETTINGS, Some(doc)) => doc,
                (INDEX | SETTINGS, _) => read.fold(cut, store, unchanged(store)).await?,
                ("", _) => return Err(StateError::UnsupportedProjection.into()),
                _ => {
                    read.project(cut, store, unchanged(INDEX), unchanged(store))
                        .await?
                }
            };
            Ok(Projection::Doc(ComputedDoc {
                context: context.clone(),
                store: store.to_owned(),
                value,
            }))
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

    async fn prove_cut(
        &self,
        read: &mut Read<'_>,
        context: &ReadContext,
        current: bool,
        cold: bool,
    ) -> Result<(Option<HashSet<String>>, Option<Doc>)> {
        if context.database() != read.tree {
            return Err(StateError::InvalidBoundary.into());
        }
        if context.scope() != ReadScope::Verified {
            return Err(StateError::UnsupportedProjection.into());
        }
        let cut = context.snapshot();
        charge(read.budget.tips(), cut.len())?;
        let changed = read.suffix(cut, cold).await?;
        let historical = if current {
            None
        } else {
            if changed
                .as_ref()
                .is_some_and(|names| !names.contains(SETTINGS))
            {
                return Err(StateError::Denied.into());
            }
            let settings = read.settings(cut, false, cold).await?;
            if !self
                .allowed(&settings, BoundedDelegation::Committed(read.budget))
                .await?
            {
                return Err(StateError::Denied.into());
            }
            Some(settings)
        };
        Ok((changed, historical))
    }

    async fn allowed(&self, settings: &Doc, authority: BoundedDelegation<'_>) -> Result<bool> {
        let auth = auth_settings(settings);
        match resolve_permission(
            &self.pubkey,
            self.identity,
            &auth,
            Authority::Bounded(self.instance, authority),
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
    pub(super) fn tips(&mut self) -> &mut usize {
        self.1.as_mut().expect("explicit reads budget frontier IDs")
    }
}

struct StoreHistory {
    members: HashMap<ID, u64>,
    parent_bounds: HashMap<ID, u64>,
}

struct Read<'a> {
    backend: &'a dyn BackendImpl,
    tree: &'a ID,
    anchor: &'a Snapshot,
    budget: &'a mut CaptureBudget,
}

impl Read<'_> {
    // Only after collecting the whole path can we establish a common point
    // of authority. Hold each checked tree through the last comparison, not
    // through the historical projection. Never wait on a second tree lock:
    // concurrent paths may visit the same trees in opposite orders.
    async fn recheck_authority(
        &mut self,
        instance: &crate::Instance,
        delegated: &[(ID, Snapshot)],
    ) -> Result<()> {
        let mut guards = HashMap::new();
        let target = std::iter::once((self.tree, self.anchor, usize::MAX));
        let hops = delegated
            .iter()
            .map(|(tree, cut)| (tree, cut, MAX_DELEGATION_TIPS));
        for (tree, expected, cap) in target.chain(hops) {
            self.budget.checkpoint()?;
            if !delegated.is_empty()
                && let std::collections::hash_map::Entry::Vacant(slot) = guards.entry(tree)
            {
                let guard = instance
                    .tree_lock(tree)
                    .try_lock_owned()
                    .map_err(|_| StateError::Denied)?;
                slot.insert(guard);
            }
            let remaining = self.budget.tips();
            let current = self
                .backend
                .verified_snapshot_bounded(tree, cap.min(*remaining))
                .await
                .map_err(backend_failure)?;
            charge(remaining, current.len())?;
            if &current != expected {
                return Err(StateError::Denied.into());
            }
        }
        Ok(())
    }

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

    /// Cold Store order at a pinned cut, keeping only ID/height metadata.
    async fn ordered_ids(&mut self, cut: &Snapshot, store: &str) -> Result<Vec<ID>> {
        let history = self.walk_ids(cut, Some(store), None).await?;
        let mut rows: Vec<_> = history.members.into_iter().collect();
        self.budget.checkpoint()?;
        sort_ids_by_height(&mut rows);
        let ids = rows.into_iter().map(|(id, _)| id).collect();
        self.budget.checkpoint()?;
        Ok(ids)
    }

    /// Keep only order metadata in the cold walk, then charge each reload
    /// while folding. No cached state or registration participates.
    async fn fold_cold(&mut self, cut: &Snapshot, store: &str) -> Result<Doc> {
        let mut doc = Doc::new();
        for id in self.ordered_ids(cut, store).await? {
            let entry = self.load(&id).await?;
            self.budget.checkpoint()?;
            if let Ok(data) = entry.data(store) {
                doc = doc.merge(&Doc::decode(data)?)?;
            }
        }
        Ok(doc)
    }

    async fn store_parents(&mut self, cut: &Snapshot, store: &str) -> Result<Snapshot> {
        let history = self.walk_ids(cut, Some(store), None).await?;
        // Only explicit Store edges consume contributions, not main ancestry.
        // Every distinct parent was proved to be a member by the walk.
        let count = history.members.len() - history.parent_bounds.len();
        charge(self.budget.tips(), count)?;
        let mut tips = Vec::with_capacity(count);
        for id in history.members.into_keys() {
            self.budget.checkpoint()?;
            if !history.parent_bounds.contains_key(&id) {
                tips.push(id);
            }
        }
        Ok(Snapshot::new(tips))
    }

    async fn walk_ids(
        &mut self,
        cut: &Snapshot,
        store: Option<&str>,
        unresolved: Option<&mut Vec<&ID>>,
    ) -> Result<StoreHistory> {
        self.budget.checkpoint()?;
        if cut.is_empty() {
            return Err(StateError::InvalidBoundary.into());
        }
        if cut.len() > self.budget.0.max_tips {
            return Err(StateError::Limit.into());
        }

        let mut walk = Walk::new(cut, self.budget)?;
        let mut main = HashMap::new();
        let mut members = HashMap::new();
        let mut main_bounds = HashMap::new();
        let mut store_bounds = HashMap::new();
        // All edges to a parent must descend, so only the lowest child
        // height matters. Still charge every reference, including repeats.
        fn require_below(
            budget: &CaptureBudget,
            bounds: &mut HashMap<ID, u64>,
            parents: Vec<ID>,
            child: u64,
        ) -> Result<()> {
            for parent in parents {
                budget.checkpoint()?;
                bounds
                    .entry(parent)
                    .and_modify(|bound| *bound = (*bound).min(child))
                    .or_insert(child);
            }
            Ok(())
        }
        while let Some(id) = walk.pending.pop() {
            let entry = self.load(&id).await?;
            self.budget.checkpoint()?;
            let parents = entry.parents()?;
            if &id == self.tree {
                if !entry.is_root() {
                    return Err(StateError::InvalidBoundary.into());
                }
            } else if parents.is_empty() {
                return Err(StateError::UnavailableHistory.into());
            }
            walk.extend(parents.clone(), self.budget)?;
            // Match the full-entry walk: charge edge validation separately
            // from discovery, including repeated references.
            charge(&mut self.budget.0.max_edges, parents.len())?;
            require_below(self.budget, &mut main_bounds, parents, entry.height())?;
            if let Some(store) = store
                && entry.in_subtree(store)
            {
                let height = entry.subtree_height(store)?;
                if height > i64::MAX as u64 {
                    return Err(StateError::Refused.into());
                }
                let parents = entry.subtree_parents(store)?;
                charge(&mut self.budget.0.max_edges, parents.len())?;
                require_below(self.budget, &mut store_bounds, parents, height)?;
                members.insert(id.clone(), height);
            }
            main.insert(id, entry.height());
        }
        if !main.contains_key(self.tree) {
            return Err(StateError::UnavailableHistory.into());
        }
        for (bounds, heights) in [(&main_bounds, &main), (&store_bounds, &members)] {
            for (parent, child) in bounds {
                self.budget.checkpoint()?;
                if !heights.get(parent).is_some_and(|height| height < child) {
                    return Err(StateError::UnavailableHistory.into());
                }
            }
        }
        if let Some(unresolved) = unresolved {
            unresolved.retain(|id| !main.contains_key(*id));
        }
        self.budget.checkpoint()?;
        Ok(StoreHistory {
            members,
            parent_bounds: store_bounds,
        })
    }

    // Stop at the requested tips. A redundant ancestor may be hidden behind
    // another requested tip; in that case prove reachability on the cold path.
    async fn suffix(&mut self, cut: &Snapshot, cold: bool) -> Result<Option<HashSet<String>>> {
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
            let unresolved: Vec<_> = if reached != 0 && cold {
                let mut unresolved = cut.iter().collect();
                self.walk_ids(self.anchor, None, Some(&mut unresolved))
                    .await?;
                unresolved
            } else if reached != 0 {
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

    async fn settings(&mut self, cut: &Snapshot, current: bool, cold: bool) -> Result<Doc> {
        if cold {
            self.fold_cold(cut, SETTINGS).await
        } else {
            self.fold(cut, SETTINGS, current).await
        }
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

#[cfg(test)]
mod ordered_ids_tests {
    use super::super::tests::{instance, limits};
    use super::*;
    use crate::{
        Database, auth::crypto::generate_keypair, backend::database::InMemory, store::Table,
    };

    #[tokio::test]
    async fn matches_cold_order_at_current_and_historical_forks() -> Result<()> {
        let instance = instance().await?;
        let db = Database::create(&instance, generate_keypair().0, Doc::new()).await?;
        let tx = db.new_transaction().await?;
        tx.get_store::<Table<String>>("rows")
            .await?
            .set("base", "v".into())
            .await?;
        let base = Snapshot::from([tx.commit().await?]);
        let mut siblings = Vec::new();
        for key in ["left", "right"] {
            let tx = db.new_transaction_at(&base).await?;
            tx.get_store::<Table<String>>("rows")
                .await?
                .set(key, "v".into())
                .await?;
            siblings.push(tx.commit().await?);
        }
        let fork = Snapshot::new(siblings);
        assert_eq!(db.snapshot().await?, fork);
        let tx = db.new_transaction().await?;
        tx.get_store::<Table<String>>("rows")
            .await?
            .set("latest", "v".into())
            .await?;
        tx.commit().await?;
        let anchor = db.snapshot().await?;
        assert_ne!(anchor, fork);
        let backend = instance.require_local_engine()?;

        for (cut, store, count) in [
            (&anchor, "rows", 4),
            (&fork, "rows", 3),
            (&fork, "absent", 0),
        ] {
            let limits = limits();
            let mut oracle = CaptureBudget(limits, None);
            let mut entries = oracle
                .verified_entries(backend.as_ref(), db.root_id(), cut)
                .await?;
            let expected: Vec<_> = oracle
                .store_order(&mut entries, store)?
                .iter()
                .map(Entry::id)
                .collect();
            assert_eq!(expected.len(), count);
            // Exact oracle cost fits; one less of any allowance must refuse.
            // The fork charges each sibling's reference to the same parent.
            let exact = ReadLimits {
                max_entries: limits.max_entries - oracle.0.max_entries,
                max_bytes: limits.max_bytes - oracle.0.max_bytes,
                max_discovered: limits.max_discovered - oracle.0.max_discovered,
                max_edges: limits.max_edges - oracle.0.max_edges,
                ..limits
            };
            for label in ["exact", "entries", "bytes", "discovered", "edges"] {
                let mut limits = exact;
                match label {
                    "exact" => (),
                    "entries" => limits.max_entries -= 1,
                    "bytes" => limits.max_bytes -= 1,
                    "discovered" => limits.max_discovered -= 1,
                    "edges" => limits.max_edges -= 1,
                    _ => unreachable!(),
                }
                let mut budget = CaptureBudget(limits, Some(limits.max_tips));
                let mut read = Read {
                    backend: backend.as_ref(),
                    tree: db.root_id(),
                    anchor: &anchor,
                    budget: &mut budget,
                };
                let result = read.ordered_ids(cut, store).await;
                if label == "exact" {
                    assert_eq!(result?, expected);
                } else {
                    assert!(
                        matches!(result, Err(Error::State(StateError::Limit))),
                        "{label}: {result:?}"
                    );
                }
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn rejects_inconsistent_verified_edges() -> Result<()> {
        let backend = InMemory::new();
        let root = Entry::root_builder().build()?;
        let tree = root.id();
        let parent = Entry::builder(tree.clone())
            .set_parents(vec![tree.clone()])
            .set_height(1)
            .set_subtree_height("rows", Some(1))
            .build()?;
        let parent_id = parent.id();
        for entry in [root, parent] {
            let id = entry.id();
            backend.put(entry).await?;
            backend
                .update_verification_status(&id, VerificationStatus::Verified)
                .await?;
        }
        for (label, main_height, store_parent, store_height, expected) in [
            (
                "nonmember",
                2,
                tree.clone(),
                2,
                StateError::UnavailableHistory,
            ),
            (
                "missing",
                2,
                ID::from_dagcbor_bytes(b"missing Store parent"),
                2,
                StateError::UnavailableHistory,
            ),
            (
                "main height",
                1,
                parent_id.clone(),
                2,
                StateError::UnavailableHistory,
            ),
            (
                "Store height",
                2,
                parent_id.clone(),
                1,
                StateError::UnavailableHistory,
            ),
            (
                "Store range",
                2,
                parent_id.clone(),
                i64::MAX as u64 + 1,
                StateError::Refused,
            ),
        ] {
            let entry = Entry::builder(tree.clone())
                .set_parents(vec![parent_id.clone()])
                .set_height(main_height)
                .set_subtree_parents("rows", vec![store_parent])
                .set_subtree_height("rows", Some(store_height))
                .build()?;
            let id = entry.id();
            // Inject a Verified closure directly to exercise the reader's
            // defensive checks rather than the normal admission path.
            backend.put(entry).await?;
            backend
                .update_verification_status(&id, VerificationStatus::Verified)
                .await?;
            let cut = Snapshot::from([id]);
            let limits = limits();
            let mut budget = CaptureBudget(limits, Some(limits.max_tips));
            let mut read = Read {
                backend: &backend,
                tree: &tree,
                anchor: &cut,
                budget: &mut budget,
            };
            let result = read.ordered_ids(&cut, "rows").await;
            assert!(
                matches!(result, Err(Error::State(error)) if error == expected),
                "{label}: {result:?}"
            );
        }
        Ok(())
    }
}
