//! Disposable, per-entry authorization frontiers. Only locally Verified parents
//! can contribute to a child's floor; the cache is never an authority.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::{
    Entry, Error, Result, Snapshot,
    auth::{
        errors::AuthError,
        settings::AuthSettings,
        types::{DelegatedTreeRef, Permission, SigKey},
    },
    backend::{
        BackendError, BackendImpl, CacheScope, ProjectionDescriptor, RecordMutations,
        StoreStateLifecycle, StoreStateRequest, VerificationStatus,
    },
    constants::SETTINGS,
    crdt::doc::Value,
    database::scoped::{
        Decision, Need, ScopedEvidence, in_database, partial_delegated_history, strict_settings,
    },
    entry::ID,
};

#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct State {
    // Direct declarations/claims are reset on effective removal. Observations
    // through deeper paths survive even when the same root is also direct.
    direct: HashMap<ID, Snapshot>,
    nested: HashMap<ID, Snapshot>,
}

pub(crate) struct DerivedFloors<'a> {
    pub(super) evidence: Option<ScopedEvidence<'a>>,
    // Bound from the resolved prefix only. Never published in State.
    pub(super) signer_ceiling: Option<Permission>,
    backend: std::sync::Arc<dyn BackendImpl>,
    tree: ID,
    state: State,
    // Effective removal resets the output, not the removing entry's authority.
    // Retain these inherited observations only for its signature coverage gate.
    removed_direct: HashMap<ID, Snapshot>,
}

pub(crate) fn prune_settings<'a>(
    candidates: Vec<ID>,
    node: impl Fn(&ID) -> Option<&'a Entry>,
) -> Result<Snapshot> {
    let candidates = Snapshot::from(candidates);
    if candidates.len() <= 1 {
        return Ok(candidates);
    }
    let mut dominated = HashSet::new();
    let mut stack = candidates.tips().to_vec();
    let mut seen = HashSet::new();
    while let Some(id) = stack.pop() {
        if seen.insert(id.clone())
            && let Some(ancestor) = node(&id)
        {
            for parent in ancestor.subtree_parents(SETTINGS)? {
                dominated.insert(parent.clone());
                stack.push(parent);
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

/// Derive the complete canonical settings frontier at the specified main tips.
/// `entries` must be a complete, root-first main ancestry for those tips.
/// A signed settings write must consume exactly its main parents' frontier.
pub(crate) fn causal_settings_frontier<'a>(
    entries: impl IntoIterator<Item = &'a Entry>,
    tips: &[ID],
) -> Result<Snapshot> {
    let mut frontiers: HashMap<ID, Snapshot> = HashMap::new();
    let mut settings_nodes: HashMap<ID, &Entry> = HashMap::new();
    for node in entries {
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
        let expected = prune_settings(candidates, |id| settings_nodes.get(id).copied())?;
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
    prune_settings(candidates, |id| settings_nodes.get(id).copied())
}

impl<'a> DerivedFloors<'a> {
    pub(crate) fn for_entry(backend: std::sync::Arc<dyn BackendImpl>, entry: &Entry) -> Self {
        Self {
            evidence: None,
            signer_ceiling: None,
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
            evidence: None,
            signer_ceiling: None,
            backend,
            tree: tree.clone(),
            state: State::default(),
            removed_direct: HashMap::new(),
        };
        let mut tips = Vec::with_capacity(cut.len());
        for tip in cut {
            tips.push(floors.parent_state(tip).await?);
        }
        floors.state = floors.join(tips.iter());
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
                version: 2,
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
        match proof_status(self.backend.as_ref(), &self.tree, id, self.evidence).await {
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
    #[cfg(test)]
    pub(crate) async fn proof_on(
        backend: &dyn BackendImpl,
        root: &ID,
        tips: &Snapshot,
    ) -> Result<()> {
        Self::proof_on_with(backend, root, tips, None).await
    }

    pub(crate) async fn proof_on_with(
        backend: &dyn BackendImpl,
        root: &ID,
        tips: &Snapshot,
        evidence: Option<ScopedEvidence<'_>>,
    ) -> Result<()> {
        Self::verified_history_with(backend, root, tips, evidence)
            .await
            .map(|_| ())
    }

    pub(crate) async fn verified_history(
        backend: &dyn BackendImpl,
        root: &ID,
        tips: &Snapshot,
    ) -> Result<Vec<Entry>> {
        Self::verified_history_with(backend, root, tips, None).await
    }

    pub(crate) async fn verified_history_with(
        backend: &dyn BackendImpl,
        root: &ID,
        tips: &Snapshot,
        evidence: Option<ScopedEvidence<'_>>,
    ) -> Result<Vec<Entry>> {
        Self::checked_history(backend, root, tips, evidence, None).await
    }

    async fn checked_history(
        backend: &dyn BackendImpl,
        root: &ID,
        tips: &Snapshot,
        evidence: Option<ScopedEvidence<'_>>,
        floor: Option<&Snapshot>,
    ) -> Result<Vec<Entry>> {
        if tips.is_empty() {
            return Err(AuthError::InvalidDelegationTips {
                tree_id: root.clone(),
                claimed_tips: vec![],
            }
            .into());
        }
        let (entries, mut pending) = match backend.get_tree_from_tips(root, tips).await {
            Ok(entries) => (entries, Vec::new()),
            Err(e) if e.is_not_found() && evidence.is_some_and(|e| !e.allows_legacy()) => {
                partial_delegated_history(backend, root, tips).await?
            }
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
        if !entries.iter().any(|entry| entry.id_ref() == root) {
            // A hole can hide the path to the mandatory root, not its
            // identity. A complete walk must reach the root itself.
            let invalid = || AuthError::InvalidDelegationTips {
                tree_id: root.clone(),
                claimed_tips: tips.tips().to_vec(),
            };
            if pending.is_empty() {
                return Err(invalid().into());
            }
            match proof_status(backend, root, root, evidence).await? {
                VerificationStatus::Failed => return Err(invalid().into()),
                VerificationStatus::Unverified => pending.push(root.clone()),
                VerificationStatus::Verified => {}
            }
        }
        // A complete walk proves noncoverage even if a target itself is
        // missing or some held entries still await authentication. A hole
        // in the claimed ancestry, by contrast, could hide the target.
        if pending.is_empty()
            && let Some(floor) = floor.filter(|f| !f.is_empty())
        {
            let covered: HashSet<_> = entries.iter().map(Entry::id_ref).collect();
            if floor.iter().any(|id| !covered.contains(id)) {
                return Err(AuthError::DelegationSnapshotRegressed {
                    tree_id: Box::new(root.clone()),
                    claimed_tips: tips.tips().to_vec(),
                }
                .into());
            }
        }
        for entry in &entries {
            // A backend must not turn a foreign ancestor into a complete
            // delegated proof, even if that ancestor is locally Verified.
            if !(if evidence.is_some() {
                in_database(entry, root)
            } else {
                entry.in_tree(root)
            }) {
                return Err(AuthError::InvalidDelegationTips {
                    tree_id: root.clone(),
                    claimed_tips: tips.tips().to_vec(),
                }
                .into());
            }
            match proof_status(backend, root, entry.id_ref(), evidence).await? {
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
    async fn settings_at(&self, entry: &Entry) -> Result<AuthSettings> {
        if let Some(pass) = self.evidence.and_then(|e| e.pass) {
            return pass
                .settings_at(self.backend.as_ref(), &self.tree, entry)
                .await;
        }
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
        let mut stack = frontier.into_tips();
        while let Some(id) = stack.pop() {
            if reachable.insert(id.clone()) {
                let node = settings_nodes
                    .get(&id)
                    .ok_or_else(|| self.unsynced(vec![id]))?;
                stack.extend(node.subtree_parents(SETTINGS)?);
            }
        }
        let selected = &entries
            .into_iter()
            .filter(|e| reachable.contains(&e.id()))
            .collect::<Vec<_>>();
        if self.evidence.is_some() {
            strict_settings(selected)
        } else {
            crate::database::fold_settings_entries(selected)
        }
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

    fn active(settings: &AuthSettings) -> Result<BTreeMap<ID, DelegatedTreeRef>> {
        let mut active = BTreeMap::new();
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

    async fn check_pointer(
        &self,
        root: &ID,
        pointer: &Snapshot,
        floor: Option<&Snapshot>,
        needs: &mut Vec<Need>,
    ) -> Result<()> {
        if pointer.len() > super::delegation::MAX_DELEGATION_TIPS {
            return Err(AuthError::DelegationTipsTooMany {
                tree_id: root.clone(),
                len: pointer.len(),
                max: super::delegation::MAX_DELEGATION_TIPS,
            }
            .into());
        }
        let result =
            Self::checked_history(self.backend.as_ref(), root, pointer, self.evidence, floor)
                .await
                .map(|_| ());
        // Only exact scoped verification collects dependencies. Legacy callers
        // still get the original retry error, and a bad pointer always fails.
        if self.evidence.is_none_or(ScopedEvidence::allows_legacy) {
            return result;
        }
        let Err(Error::Auth(error)) = result else {
            return result;
        };
        needs.extend(Need::delegated(*error)?);
        Ok(())
    }

    /// Resolution can stop at a missing hop or an indeterminate reachability
    /// check. Each signed snapshot still has to belong to its named tree.
    pub(super) async fn check_claims(&self, entry: &Entry, needs: &mut Vec<Need>) -> Result<()> {
        let SigKey::Delegation { path, .. } = &entry.auth().key else {
            return Ok(());
        };
        // The resolver already bounded path depth, but may not have visited
        // every step. Bound raw fan-out before canonicalizing each snapshot.
        for step in path {
            if step.tips.len() > super::delegation::MAX_DELEGATION_TIPS {
                return Err(AuthError::DelegationTipsTooMany {
                    tree_id: step.tree.clone(),
                    len: step.tips.len(),
                    max: super::delegation::MAX_DELEGATION_TIPS,
                }
                .into());
            }
            self.check_pointer(
                &step.tree,
                &Snapshot::from(&step.tips),
                Some(&self.floor_for(&step.tree)),
                needs,
            )
            .await?;
        }
        Ok(())
    }

    async fn transition(
        &self,
        entry: &Entry,
        mut state: State,
        mut pointer_needs: Option<&mut Vec<Need>>,
    ) -> Result<State> {
        let settings = self.settings_at(entry).await?;
        let active = Self::active(&settings)?;
        // Only the direct component is reset by effective absence. A nested
        // observation of that same root is independent of the direct grant.
        state.direct.retain(|root, _| active.contains_key(root));
        if entry.in_subtree(SETTINGS) || entry.parents()?.is_empty() {
            for (root, reference) in &active {
                let pointer = Snapshot::from(reference.tree.tips.clone());
                if let Some(needs) = pointer_needs.as_deref_mut() {
                    self.check_pointer(root, &pointer, None, needs).await?;
                }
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
        if pointer_needs.is_none() {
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
            let pass = self.evidence.and_then(|e| e.pass);
            if let Some(pass) = pass
                && let Some(state) = pass.floors.lock().unwrap().get(&current).cloned()
            {
                built.insert(current, state);
                continue;
            }
            if self.evidence.is_none()
                && let Some(state) = self.cached(&current).await?
            {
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
            );
            let state = self.transition(&entry, state, None).await?;
            if let Some(pass) = pass {
                pass.floors
                    .lock()
                    .unwrap()
                    .insert(current.clone(), state.clone());
            } else if self.evidence.is_none() {
                self.publish(&current, &state).await?;
            }
            built.insert(current, state);
        }
        built
            .remove(id)
            .ok_or_else(|| self.unsynced(vec![id.clone()]))
    }

    fn join<'b>(&self, parents: impl Iterator<Item = &'b State>) -> State {
        let mut state = State::default();
        for parent in parents {
            for (ours, theirs) in [
                (&mut state.direct, &parent.direct),
                (&mut state.nested, &parent.nested),
            ] {
                for (root, tips) in theirs {
                    let old = ours.remove(root).unwrap_or_default();
                    ours.insert(
                        root.clone(),
                        Snapshot::from(old.iter().chain(tips.iter()).cloned().collect::<Vec<_>>()),
                    );
                }
            }
        }
        state
    }

    /// Load all immediate-parent states, then account for this entry's
    /// resulting settings before checking its signed claims.
    pub(crate) async fn prepare(&mut self, entry: &Entry) -> Result<Vec<Need>> {
        let mut parents = Vec::new();
        for parent in entry.parents()? {
            parents.push(self.parent_state(&parent).await?);
        }
        let inherited = self.join(parents.iter());
        let inherited_direct = inherited.direct.clone();
        let mut needs = Vec::new();
        // Even when a pointer is pending, the signer's claim must cover the
        // full provisional floor. Only finish may publish this entry's state.
        self.state = self.transition(entry, inherited, Some(&mut needs)).await?;
        self.removed_direct = inherited_direct
            .into_iter()
            .filter(|(root, _)| !self.state.direct.contains_key(root))
            .collect();
        Ok(needs)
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

    /// A valid signer cannot discharge an outstanding pointer requirement.
    pub(super) async fn finish(&mut self, entry: &Entry, needs: Vec<Need>) -> Result<Decision> {
        if !needs.is_empty() {
            return Ok(Decision::pending(needs));
        }
        Self::apply_claims(entry, &mut self.state);
        if let Some(pass) = self.evidence.and_then(|e| e.pass) {
            pass.floors
                .lock()
                .unwrap()
                .insert(entry.id(), self.state.clone());
        } else if self.evidence.is_none() {
            self.publish(&entry.id(), &self.state).await?;
        }
        Ok(Decision::Accepted)
    }
}

pub(crate) async fn proof_status(
    backend: &dyn BackendImpl,
    tree: &ID,
    id: &ID,
    evidence: Option<ScopedEvidence<'_>>,
) -> Result<VerificationStatus> {
    if let Some(evidence) = evidence {
        Ok(match evidence.shared(backend, tree, id).await? {
            Some(Decision::Accepted) => VerificationStatus::Verified,
            Some(Decision::Invalid(_)) => VerificationStatus::Failed,
            // An independently Verified legacy entry may fill an unexamined
            // part of a live cut, never overrule an outstanding proof need.
            None if evidence.allows_legacy() => backend.get_verification_status(id).await?,
            _ => VerificationStatus::Unverified,
        })
    } else {
        backend.get_verification_status(id).await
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
