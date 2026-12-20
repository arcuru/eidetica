//! Disposable, per-entry authorization frontiers. Only locally Verified parents
//! can contribute to a child's floor; the cache is never an authority.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use super::ValidationWork;

use crate::{
    Entry, Error, Result, Snapshot,
    auth::{
        errors::AuthError,
        settings::AuthSettings,
        types::{DelegatedTreeRef, SigKey},
    },
    backend::{
        BackendError, BackendImpl, CacheScope, ProjectionDescriptor, RecordMutations,
        StoreStateLifecycle, StoreStateRequest, VerificationStatus,
    },
    constants::SETTINGS,
    crdt::doc::Value,
    entry::ID,
};

#[derive(Clone, Default, Serialize, Deserialize)]
struct State {
    // Exact post-entry frontier, derived from main ancestry, never metadata.
    // Only meaningful for a materialized entry, not an intermediate floor join.
    settings: Snapshot,
    // Direct declarations/claims are reset on effective removal. Observations
    // through deeper paths survive even when the same root is also direct.
    direct: HashMap<ID, Snapshot>,
    nested: HashMap<ID, Snapshot>,
}

pub(crate) struct DerivedFloors {
    backend: std::sync::Arc<dyn BackendImpl>,
    tree: ID,
    state: State,
    // Effective removal resets the output, not the removing entry's authority.
    // Retain these inherited observations only for its signature coverage gate.
    removed_direct: HashMap<ID, Snapshot>,
}

/// Derive the complete canonical settings frontier at the specified main tips.
/// `entries` must be a complete, root-first main ancestry for those tips.
/// A signed settings write must consume exactly its main parents' frontier.
pub(crate) fn causal_settings_frontier(entries: &[Entry], tips: &[ID]) -> Result<Snapshot> {
    causal_settings_frontier_with_work(entries, tips, ValidationWork::default())
}

pub(crate) fn causal_settings_frontier_with_work(
    entries: &[Entry],
    tips: &[ID],
    work: ValidationWork,
) -> Result<Snapshot> {
    fn prune(
        candidates: Vec<ID>,
        nodes: &HashMap<ID, &Entry>,
        work: ValidationWork,
    ) -> Result<Snapshot> {
        let candidates = Snapshot::from(candidates);
        if candidates.len() <= 1 {
            return Ok(candidates);
        }
        let mut dominated = HashSet::new();
        for tip in &candidates {
            work.checkpoint()?;
            let mut stack = vec![tip.clone()];
            let mut seen = HashSet::new();
            while let Some(id) = stack.pop() {
                if !seen.insert(id.clone()) {
                    continue;
                }
                if id != *tip && candidates.tips().contains(&id) {
                    dominated.insert(id.clone());
                }
                if let Some(ancestor) = nodes.get(&id) {
                    stack.extend(ancestor.subtree_parents(SETTINGS)?);
                }
            }
        }
        Ok(Snapshot::from(
            candidates
                .iter()
                .filter(|id| !dominated.contains(*id))
                .cloned()
                .collect::<Vec<_>>(),
        ))
    }

    let mut frontiers: HashMap<ID, Snapshot> = HashMap::new();
    let mut settings_nodes: HashMap<ID, &Entry> = HashMap::new();
    for node in entries {
        work.checkpoint()?;
        let mut candidates = Vec::new();
        for parent in node.parents()? {
            let frontier =
                frontiers
                    .get(&parent)
                    .ok_or_else(|| AuthError::InvalidAuthConfiguration {
                        reason: "incomplete main ancestry for settings frontier".to_string(),
                    })?;
            candidates.extend(frontier.iter().cloned());
        }
        let expected = prune(candidates, &settings_nodes, work)?;
        let frontier = if node.in_subtree(SETTINGS) {
            if Snapshot::from(node.subtree_parents(SETTINGS)?) != expected {
                return Err(AuthError::InvalidAuthConfiguration {
                    reason: "settings parents differ from main-parent causal frontier".to_string(),
                }
                .into());
            }
            settings_nodes.insert(node.id(), node);
            Snapshot::from(vec![node.id()])
        } else {
            expected
        };
        frontiers.insert(node.id(), frontier);
    }
    let mut candidates = Vec::new();
    for tip in tips {
        let frontier = frontiers
            .get(tip)
            .ok_or_else(|| AuthError::InvalidAuthConfiguration {
                reason: "missing main tip for settings frontier".to_string(),
            })?;
        candidates.extend(frontier.iter().cloned());
    }
    prune(candidates, &settings_nodes, work)
}

impl DerivedFloors {
    pub(crate) fn for_entry(backend: std::sync::Arc<dyn BackendImpl>, entry: &Entry) -> Self {
        Self {
            backend,
            tree: entry.root().unwrap_or_else(|| entry.id()),
            state: State::default(),
            removed_direct: HashMap::new(),
        }
    }

    /// Effective delegation observations at an already checked Verified cut.
    /// Include the tips' own signed claims, not just their parents' floors.
    pub(crate) async fn at_verified_cut(
        backend: std::sync::Arc<dyn BackendImpl>,
        tree: &ID,
        cut: &Snapshot,
    ) -> Result<Self> {
        let mut floors = Self {
            backend,
            tree: tree.clone(),
            state: State::default(),
            removed_direct: HashMap::new(),
        };
        let mut tips = Vec::with_capacity(cut.len());
        for tip in cut {
            tips.push(floors.parent_state(tip).await?);
        }
        floors.state = floors.join(tips.iter(), ValidationWork::default())?;
        Ok(floors)
    }

    fn request(&self, id: &ID) -> StoreStateRequest {
        StoreStateRequest {
            database: self.tree.clone(),
            store: "_auth_floors".to_string(),
            lifecycle: StoreStateLifecycle::Derived,
            scope: CacheScope::Shared,
            projection: ProjectionDescriptor {
                name: "auth-frontier".to_string(),
                version: 3,
            },
            source_key: Snapshot::from([id.clone()]).cache_key_bytes(),
        }
    }

    async fn cached(&self, id: &ID) -> Result<Option<State>> {
        for _ in 0..2 {
            let result: Result<Option<State>> = async {
                let Some(view) = self.backend.resolve_store_state(&self.request(id)).await? else {
                    return Ok(None);
                };
                let bytes = self
                    .backend
                    .store_state_record_get(&view, b"state")
                    .await?
                    .ok_or(BackendError::InvalidStoreStateView)?;
                Ok(Some(serde_json::from_slice(&bytes)?))
            }
            .await;
            match result {
                Err(error) if error.is_invalid_store_state_view() => continue,
                Err(error) if error.is_optional_store_state_unavailable() => return Ok(None),
                result => return result,
            }
        }
        Ok(None)
    }

    /// The caller must establish Verified membership independently. Projection
    /// publication can precede promotion and survives loss of that status.
    pub(crate) async fn cached_settings(&self, id: &ID) -> Result<Option<Snapshot>> {
        Ok(self.cached(id).await?.map(|state| state.settings))
    }

    async fn publish(&self, id: &ID, state: &State) -> Result<()> {
        let token = match self
            .backend
            .begin_store_state_staging(self.request(id))
            .await
        {
            Ok(token) => token,
            Err(e) if e.is_optional_store_state_unavailable() => {
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        let mut records = RecordMutations::new();
        records.insert(b"state".to_vec(), Some(serde_json::to_vec(state)?));
        let result: Result<()> = async {
            self.backend
                .stage_store_state_records(&token, records)
                .await?;
            self.backend.publish_store_state(token.clone()).await?;
            Ok(())
        }
        .await;
        if result.is_err() {
            let _ = self.backend.abort_store_state(token).await;
        }
        match result {
            Err(error) if error.is_optional_store_state_unavailable() => Ok(()),
            result => result,
        }
    }

    fn unsynced(&self, missing: Vec<ID>) -> Error {
        AuthError::DelegatedTreeUnsynced {
            tree_id: self.tree.clone(),
            missing,
        }
        .into()
    }

    async fn verified(&self, id: &ID) -> Result<()> {
        match self.backend.get_verification_status(id).await {
            Ok(VerificationStatus::Verified) => Ok(()),
            Ok(VerificationStatus::Unverified) => Err(self.unsynced(vec![id.clone()])),
            Err(e) if e.is_not_found() => Err(self.unsynced(vec![id.clone()])),
            Err(e) => Err(e),
            Ok(VerificationStatus::Failed) => Err(AuthError::InvalidDelegationTips {
                tree_id: self.tree.clone(),
                claimed_tips: vec![id.clone()],
            }
            .into()),
        }
    }

    /// Complete locally verified ancestry, not just tip membership. A bad
    /// entry is a verdict; an existing Unverified one is a retry dependency.
    pub(crate) async fn proof_on(
        backend: &dyn BackendImpl,
        root: &ID,
        tips: &Snapshot,
    ) -> Result<()> {
        Self::verified_history(backend, root, tips)
            .await
            .map(|_| ())
    }

    pub(crate) async fn verified_history(
        backend: &dyn BackendImpl,
        root: &ID,
        tips: &Snapshot,
    ) -> Result<Vec<Entry>> {
        if tips.is_empty() {
            return Err(AuthError::InvalidDelegationTips {
                tree_id: root.clone(),
                claimed_tips: vec![],
            }
            .into());
        }
        let entries = match backend.get_tree_from_tips(root, tips).await {
            Ok(entries) => entries,
            Err(e) if e.is_not_found() => {
                return Err(AuthError::DelegatedTreeUnsynced {
                    tree_id: root.clone(),
                    missing: e
                        .entry_id()
                        .cloned()
                        .map_or_else(|| tips.tips().to_vec(), |id| vec![id]),
                }
                .into());
            }
            Err(Error::Backend(e)) if matches!(*e, BackendError::EntryNotInTree { .. }) => {
                return Err(AuthError::InvalidDelegationTips {
                    tree_id: root.clone(),
                    claimed_tips: tips.tips().to_vec(),
                }
                .into());
            }
            Err(e) => return Err(e),
        };
        if !entries.iter().any(|entry| entry.id() == *root) {
            return Err(AuthError::InvalidDelegationTips {
                tree_id: root.clone(),
                claimed_tips: tips.tips().to_vec(),
            }
            .into());
        }
        let mut pending = Vec::new();
        for entry in &entries {
            // A backend must not turn a foreign ancestor into a complete
            // delegated proof, even if that ancestor is locally Verified.
            if !entry.in_tree(root) {
                return Err(AuthError::InvalidDelegationTips {
                    tree_id: root.clone(),
                    claimed_tips: tips.tips().to_vec(),
                }
                .into());
            }
            match backend.get_verification_status(&entry.id()).await? {
                VerificationStatus::Verified => {}
                VerificationStatus::Unverified => pending.push(entry.id()),
                VerificationStatus::Failed => {
                    return Err(AuthError::InvalidDelegationTips {
                        tree_id: root.clone(),
                        claimed_tips: tips.tips().to_vec(),
                    }
                    .into());
                }
            }
        }
        if !pending.is_empty() {
            return Err(AuthError::DelegatedTreeUnsynced {
                tree_id: root.clone(),
                missing: pending,
            }
            .into());
        }
        Ok(entries)
    }

    // A complete main ancestry scan supplies the expected causal settings
    // frontier. Check signed subtree edges before trusting the post-entry
    // settings state; then fold only the actual settings DAG, not main ancestry.
    async fn settings_at(&self, entry: &Entry) -> Result<(Snapshot, AuthSettings)> {
        let parents = entry.parents()?;
        let mut entries = if parents.is_empty() {
            vec![]
        } else {
            match self
                .backend
                .get_tree_from_tips(&self.tree, &Snapshot::from(parents))
                .await
            {
                Ok(entries) => entries,
                Err(e) if e.is_not_found() => {
                    return Err(self.unsynced(e.entry_id().cloned().into_iter().collect()));
                }
                Err(e) => return Err(e),
            }
        };
        entries.push(entry.clone());

        let frontier = causal_settings_frontier(&entries, &[entry.id()])?;
        let settings_nodes: HashMap<ID, &Entry> = entries
            .iter()
            .filter(|node| node.in_subtree(SETTINGS))
            .map(|node| (node.id(), node))
            .collect();

        let mut reachable = HashSet::new();
        let mut stack = frontier.tips().to_vec();
        while let Some(id) = stack.pop() {
            if reachable.insert(id.clone()) {
                let node = settings_nodes
                    .get(&id)
                    .ok_or_else(|| self.unsynced(vec![id]))?;
                stack.extend(node.subtree_parents(SETTINGS)?);
            }
        }
        let settings = crate::database::fold_settings_entries(
            &entries
                .into_iter()
                .filter(|e| reachable.contains(&e.id()))
                .collect::<Vec<_>>(),
        )?;
        Ok((frontier, settings))
    }

    fn claim(entry: &Entry) -> impl Iterator<Item = (ID, Snapshot)> + '_ {
        let steps = match &entry.auth().key {
            SigKey::Delegation { path, .. } => path.as_slice(),
            _ => &[],
        };
        steps
            .iter()
            .map(|step| (step.tree.clone(), Snapshot::from(&step.tips)))
    }

    fn active(
        settings: &AuthSettings,
        work: ValidationWork,
    ) -> Result<HashMap<ID, DelegatedTreeRef>> {
        let mut active = HashMap::new();
        let Some(value) = settings.as_doc().get("delegations") else {
            return Ok(active);
        };
        let Value::Doc(delegations) = value else {
            return Err(AuthError::InvalidAuthConfiguration {
                reason: "delegations must be a document".to_string(),
            }
            .into());
        };
        for (key, value) in delegations.iter() {
            work.checkpoint()?;
            let root = ID::parse(key).map_err(|_| AuthError::InvalidAuthConfiguration {
                reason: "delegation key must be a tree root ID".to_string(),
            })?;
            let Value::Doc(doc) = value else {
                return Err(AuthError::InvalidAuthConfiguration {
                    reason: "delegation must be a document".to_string(),
                }
                .into());
            };
            let reference = DelegatedTreeRef::try_from(doc).map_err(|_| {
                AuthError::InvalidAuthConfiguration {
                    reason: "invalid delegation reference".to_string(),
                }
            })?;
            if root != reference.tree.root {
                return Err(AuthError::InvalidAuthConfiguration {
                    reason: "delegation key differs from its tree root".to_string(),
                }
                .into());
            }
            active.insert(root, reference);
        }
        Ok(active)
    }

    fn apply_claims(entry: &Entry, state: &mut State) {
        let mut direct: HashMap<ID, Vec<ID>> = HashMap::new();
        let mut nested: HashMap<ID, Vec<ID>> = HashMap::new();
        for (index, (root, tips)) in Self::claim(entry).enumerate() {
            let claims = if index == 0 { &mut direct } else { &mut nested };
            claims.entry(root).or_default().extend(tips.into_tips());
        }
        for (root, tips) in direct {
            if state.direct.contains_key(&root) {
                state.direct.insert(root, Snapshot::from(tips));
            }
        }
        for (root, tips) in nested {
            state.nested.insert(root, Snapshot::from(tips));
        }
    }

    async fn transition(
        &self,
        entry: &Entry,
        mut state: State,
        check_pointer: bool,
    ) -> Result<State> {
        let (frontier, settings) = self.settings_at(entry).await?;
        state.settings = frontier;
        let active = Self::active(&settings, ValidationWork::default())?;
        if check_pointer && (entry.in_subtree(SETTINGS) || entry.parents()?.is_empty()) {
            for (root, reference) in &active {
                let pointer = Self::checked_pointer(root, reference)?;
                Self::proof_on(self.backend.as_ref(), root, &pointer).await?;
            }
        }
        Self::advance(
            entry,
            state,
            &active,
            check_pointer,
            ValidationWork::default(),
        )
    }

    fn checked_pointer(root: &ID, reference: &DelegatedTreeRef) -> Result<Snapshot> {
        let pointer = Snapshot::from(reference.tree.tips.clone());
        if pointer.len() > super::delegation::MAX_DELEGATION_TIPS {
            return Err(AuthError::DelegationTipsTooMany {
                tree_id: root.clone(),
                len: pointer.len(),
                max: super::delegation::MAX_DELEGATION_TIPS,
            }
            .into());
        }
        Ok(pointer)
    }

    fn advance(
        entry: &Entry,
        mut state: State,
        active: &HashMap<ID, DelegatedTreeRef>,
        candidate: bool,
        work: ValidationWork,
    ) -> Result<State> {
        // Only the direct component is reset by effective absence. A nested
        // observation of that same root is independent of the direct grant.
        state.direct.retain(|root, _| active.contains_key(root));
        if entry.in_subtree(SETTINGS) || entry.parents()?.is_empty() {
            for (root, reference) in active {
                work.checkpoint()?;
                let pointer = Snapshot::from(reference.tree.tips.clone());
                let old = state.direct.remove(root).unwrap_or_default();
                state.direct.insert(
                    root.clone(),
                    Snapshot::from(
                        old.iter()
                            .chain(pointer.iter())
                            .cloned()
                            .collect::<Vec<_>>(),
                    ),
                );
            }
        }
        // Cold Verified parents already passed their signature gate. For the
        // entry being validated, keep inherited tips until its claim is checked.
        if !candidate {
            Self::apply_claims(entry, &mut state);
        }
        Ok(state)
    }

    /// Rebuild a cold Verified parent's state from its own Verified parents,
    /// never from an empty default at a non-root. No partial state is published.
    async fn parent_state(&self, id: &ID) -> Result<State> {
        let mut built: HashMap<ID, State> = HashMap::new();
        let mut stack = vec![(id.clone(), false)];
        let mut seen = HashSet::new();
        while let Some((current, ready)) = stack.pop() {
            if built.contains_key(&current) {
                continue;
            }
            self.verified(&current).await?;
            if let Some(state) = self.cached(&current).await? {
                built.insert(current, state);
                continue;
            }
            let entry = match self.backend.get(&current).await {
                Ok(entry) => entry,
                Err(e) if e.is_not_found() => return Err(self.unsynced(vec![current])),
                Err(e) => return Err(e),
            };
            if !entry.in_tree(&self.tree) {
                return Err(BackendError::EntryNotInTree {
                    entry_id: current,
                    tree_id: self.tree.clone(),
                }
                .into());
            }
            let parents = entry.parents()?;
            if !ready {
                if !seen.insert(current.clone()) {
                    continue;
                }
                stack.push((current, true));
                for parent in parents {
                    stack.push((parent, false));
                }
                continue;
            }
            let state = self.join(
                parents
                    .iter()
                    .map(|p| built.get(p).expect("verified parent was built")),
                ValidationWork::default(),
            )?;
            let state = self.transition(&entry, state, false).await?;
            self.publish(&current, &state).await?;
            built.insert(current, state);
        }
        built
            .remove(id)
            .ok_or_else(|| self.unsynced(vec![id.clone()]))
    }

    fn join<'b>(
        &self,
        parents: impl Iterator<Item = &'b State>,
        work: ValidationWork,
    ) -> Result<State> {
        let mut state = State::default();
        for parent in parents {
            for (ours, theirs) in [
                (&mut state.direct, &parent.direct),
                (&mut state.nested, &parent.nested),
            ] {
                for (root, tips) in theirs {
                    work.checkpoint()?;
                    let old = ours.remove(root).unwrap_or_default();
                    ours.insert(
                        root.clone(),
                        Snapshot::from(old.iter().chain(tips.iter()).cloned().collect::<Vec<_>>()),
                    );
                }
            }
        }
        Ok(state)
    }

    /// Load all immediate-parent states, then account for this entry's
    /// resulting settings before checking its signed claims.
    pub(crate) async fn prepare(&mut self, entry: &Entry) -> Result<()> {
        let mut parents = Vec::new();
        for parent in entry.parents()? {
            parents.push(self.parent_state(&parent).await?);
        }
        // Without a join or settings delta the parent's post-write frontier
        // and active grants are unchanged. Its claims are already applied;
        // this entry's claims still pass the normal coverage gate in finish.
        if parents.len() == 1 && !entry.in_subtree(SETTINGS) {
            self.state = parents.pop().expect("one parent");
            self.removed_direct.clear();
            return Ok(());
        }
        let inherited = self.join(parents.iter(), ValidationWork::default())?;
        let inherited_direct = inherited.direct.clone();
        self.state = self.transition(entry, inherited, true).await?;
        self.removed_direct = inherited_direct
            .into_iter()
            .filter(|(root, _)| !self.state.direct.contains_key(root))
            .collect();
        Ok(())
    }

    /// Replay cold transitions without reading or publishing cache records.
    /// `ancestry` is complete, Verified and height ordered with checked causal
    /// Settings edges. Each node folds only its own ancestors, not siblings.
    #[cfg(all(unix, feature = "service-read-v1"))]
    pub(crate) fn prepare_bounded(
        &mut self,
        ancestry: &[Entry],
        entry: &Entry,
        work: ValidationWork,
    ) -> Result<Vec<(ID, Snapshot)>> {
        let mut states = HashMap::new();
        let mut closures: HashMap<ID, HashSet<ID>> = HashMap::new();
        // A large shared Settings ancestor can otherwise be decoded and
        // retained once per descendant despite a small input byte count.
        let mut replay_bytes = 32 * 1024 * 1024;
        for node in ancestry.iter().chain([entry]) {
            work.checkpoint()?;
            let parents = node.parents()?;
            let inherited = self.join(parents.iter().map(|id| &states[id]), work)?;
            let mut closure: HashSet<_> = parents
                .iter()
                .flat_map(|id| closures[id].iter().cloned())
                .collect();
            closure.insert(node.id());
            // Exact causal edges make every Settings contribution in this
            // closure reachable from the node's Settings frontier.
            let mut settings = Vec::new();
            for contribution in ancestry.iter().chain([entry]) {
                work.checkpoint()?;
                if closure.contains(contribution.id_ref()) && contribution.in_subtree(SETTINGS) {
                    replay_bytes -= contribution
                        .bounded_canonical_len(replay_bytes)
                        .ok_or(crate::state::StateError::Limit)?;
                    settings.push(contribution.clone());
                }
            }
            let auth = crate::database::fold_settings_entries_with_work(&settings, work)?;
            let active = Self::active(&auth, work)?;
            let candidate = node.id_ref() == entry.id_ref();
            let previous = candidate.then(|| inherited.direct.clone());
            let state = Self::advance(node, inherited, &active, candidate, work)?;
            if let Some(previous) = previous {
                self.state = state;
                self.removed_direct = previous
                    .into_iter()
                    .filter(|(root, _)| !self.state.direct.contains_key(root))
                    .collect();
                let mut pointers = Vec::new();
                if entry.in_subtree(SETTINGS) || parents.is_empty() {
                    for (root, reference) in active {
                        work.checkpoint()?;
                        let pointer = Self::checked_pointer(&root, &reference)?;
                        pointers.push((root, pointer));
                    }
                }
                return Ok(pointers);
            }
            states.insert(node.id(), state);
            closures.insert(node.id(), closure);
        }
        unreachable!("candidate follows its ancestry")
    }

    pub(crate) fn floor_for(&self, root: &ID) -> Snapshot {
        Snapshot::from(
            self.state
                .direct
                .get(root)
                .into_iter()
                .chain(self.removed_direct.get(root))
                .chain(self.state.nested.get(root))
                .flat_map(|snapshot| snapshot.iter())
                .cloned()
                .collect::<Vec<_>>(),
        )
    }

    /// Called only after the entry passed signature and permission checks.
    pub(crate) async fn finish(&mut self, entry: &Entry) -> Result<()> {
        Self::apply_claims(entry, &mut self.state);
        self.publish(&entry.id(), &self.state).await
    }
}

#[cfg(test)]
mod cache_bypass_tests {
    use super::*;
    use crate::backend::{DerivedCachePolicy, database::InMemory};

    #[tokio::test]
    async fn disabled_floor_cache_preserves_proof_requirements() {
        let backend = std::sync::Arc::new(InMemory::new_with_cache_policy(DerivedCachePolicy {
            max_namespaces: 0,
            max_bytes: 0,
        }));
        let root = Entry::root_builder().build().unwrap();
        backend.put(root.clone()).await.unwrap();
        let floors = DerivedFloors::for_entry(backend.clone(), &root);
        floors.publish(&root.id(), &State::default()).await.unwrap();
        assert!(floors.cached(&root.id()).await.unwrap().is_none());
        let boundary = Snapshot::from([root.id()]);
        let error = DerivedFloors::proof_on(backend.as_ref(), &root.id(), &boundary)
            .await
            .unwrap_err();
        assert!(!error.is_optional_store_state_unavailable());
        assert!(
            matches!(error, Error::Auth(ref e) if matches!(**e, AuthError::DelegatedTreeUnsynced { .. }))
        );
        backend
            .update_verification_status(&root.id(), VerificationStatus::Verified)
            .await
            .unwrap();
        DerivedFloors::proof_on(backend.as_ref(), &root.id(), &boundary)
            .await
            .unwrap();
        let foreign = Entry::root_builder()
            .set_subtree_data("foreign", b"other")
            .build()
            .unwrap();
        backend.put(foreign.clone()).await.unwrap();
        backend
            .update_verification_status(&foreign.id(), VerificationStatus::Verified)
            .await
            .unwrap();
        assert!(
            DerivedFloors::proof_on(
                backend.as_ref(),
                &root.id(),
                &Snapshot::from([foreign.id()])
            )
            .await
            .is_err()
        );
    }
}
