//! Historical attribution is evaluated in the signed main DAG. Store links
//! determine replay order and cache boundaries, never the declaration frontier.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    sync::{Arc, Mutex},
};

use super::{Transaction, TransactionError};
use crate::{
    Entry, Error, Result, Snapshot,
    backend::{CacheScope, VerificationStatus},
    constants::INDEX,
    crdt::{CRDT, Codec, Doc},
    database::scoped::{Decision, ScopedView},
    entry::{EntryBuilder, ID},
    store::{
        PASSWORD_TYPE, Registry, Store, StoreError, StructuredStore,
        attribution::{self, ConfigState, RowDelta, TypeEvent},
        schema::{ContributionType, StructuredState, StructuredType},
        state,
    },
};

mod writer;
pub(crate) use writer::WriterCache;

struct MainHistory {
    store: String,
    entries: Vec<Entry>,
    by_id: HashMap<ID, usize>,
    parents: Vec<Vec<usize>>,
}

impl MainHistory {
    async fn load(tx: &Transaction, store: &str, tips: &[ID]) -> Result<Self> {
        Self::walk(tx, store, tips, true, None).await
    }

    // For registration, contract paths through entries without an index payload:
    // they add no events, and reachability among event origins is unchanged.
    async fn walk(
        tx: &Transaction,
        store: &str,
        tips: &[ID],
        indexed: bool,
        contributions: Option<&Snapshot>,
    ) -> Result<Self> {
        let invalid = |reason: &str| unavailable(store, reason);
        if let Some(view) = &tx.scoped {
            view.check(&tx.db).await?;
            if contributions.is_some() || Snapshot::from(tips.to_vec()) != view.report().original {
                return Err(invalid("attribution requires the frozen main cut"));
            }
        }
        let backend = tx.db.ops();
        let local = backend.local_engine();

        // Iterative postorder: topological order, without depending on a
        // timestamp/height policy or recursion depth. Every dependency is
        // fetched through this handle's same authorized read seam.
        let mut history = Self {
            store: store.into(),
            entries: Vec::new(),
            by_id: HashMap::new(),
            parents: Vec::new(),
        };
        let root = tx.db.root_id();
        let mut seeds = tips.to_vec();
        if let Some(snapshot) = contributions {
            seeds.extend_from_slice(snapshot.tips());
        }
        let mut pending = Vec::new();
        let mut visiting = HashSet::new();
        while let Some((id, ready)) = pending
            .pop()
            .or_else(|| seeds.pop().map(|id| (id, None::<(Entry, Vec<ID>)>)))
        {
            if history.by_id.contains_key(&id) {
                continue;
            }
            if let Some((entry, links)) = ready {
                let parents = history.positions(&links)?;
                history.parents.push(parents);
                history.by_id.insert(id.clone(), history.entries.len());
                // Replay dependencies are additional seeds, never causal edges.
                if contributions.is_some() && entry.in_subtree(store) {
                    seeds.extend(entry.subtree_parents(store)?);
                }
                history.entries.push(entry);
                visiting.remove(&id);
                continue;
            }
            if !visiting.insert(id.clone()) {
                return Err(invalid("cyclic main history"));
            }
            let entry = checked_entry(tx, store, &id).await?;
            let mut parents = entry.parents()?;
            if parents.is_empty() != (&id == root) {
                return Err(invalid("main attribution history does not end at its root"));
            }
            if let Some(view) = &tx.scoped {
                // Declarations follow the full shared DAG, even through Entries
                // with rejected or unselected ordinary Store contributions.
                if !view
                    .report()
                    .entries
                    .get(&id)
                    .is_some_and(|facts| facts.shared == Decision::Accepted)
                {
                    return Err(invalid("attribution history is not accepted"));
                }
            } else if (indexed || local.is_none())
                && let Some(links) = backend.verified_index_parents(root, &id).await?
            {
                if indexed {
                    parents = links;
                }
            } else {
                // Custom local engines may only support the full status walk.
                let engine = local
                    .as_ref()
                    .ok_or_else(|| invalid("attribution history is not verified"))?;
                if engine.get_verification_status(&id).await? != VerificationStatus::Verified {
                    return Err(invalid("attribution history is not verified"));
                }
            }
            pending.push((id, Some((entry, parents.clone()))));
            pending.extend(parents.into_iter().map(|parent| (parent, None)));
        }
        tx.check_scope().await?;
        Ok(history)
    }

    fn position(&self, id: &ID) -> Result<usize> {
        self.by_id.get(id).copied().ok_or_else(|| {
            unavailable(
                &self.store,
                "Entry is outside the captured verified history",
            )
        })
    }

    fn positions(&self, ids: &[ID]) -> Result<Vec<usize>> {
        ids.iter().map(|id| self.position(id)).collect()
    }

    fn contribution(&self, registration: Registration) -> ContributionType {
        ContributionType {
            type_id: registration.type_id,
            declared_by: registration
                .declared_by
                .into_iter()
                .map(|n| self.entries[n].id())
                .collect(),
        }
    }

    fn store_order(&self, tips: &[ID], scope: Option<&ScopedView>) -> Result<Vec<usize>> {
        let mut seen = HashSet::new();
        let mut pending = tips.to_vec();
        while let Some(id) = pending.pop() {
            let n = self.position(&id)?;
            if seen.insert(n) {
                if let Some(view) = scope
                    && view
                        .report()
                        .entries
                        .get(&id)
                        .and_then(|facts| facts.stores.get(&self.store))
                        != Some(&Decision::Accepted)
                {
                    return Err(unavailable(&self.store, "Store history is not accepted"));
                }
                pending.extend(self.entries[n].subtree_parents(&self.store)?);
            }
        }
        let mut order = seen
            .into_iter()
            .map(|n| {
                Ok((
                    self.entries[n].subtree_height(&self.store)?,
                    self.entries[n].id_ref(),
                    n,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        order.sort_unstable();
        Ok(order.into_iter().map(|(_, _, n)| n).collect())
    }

    fn contribution_position(&self, tx: &Transaction, entry: &ID) -> Result<usize> {
        let n = self.position(entry)?;
        if let Some(view) = &tx.scoped
            && !self
                .store_order(view.tips(&self.store)?.tips(), Some(view))?
                .contains(&n)
        {
            return Err(unavailable(
                &self.store,
                "Entry is outside the selected Store history",
            ));
        }
        Ok(n)
    }

    fn store_tips(&self) -> Result<Snapshot> {
        // Compressed main order need not order Store edges.
        let mut tips: BTreeSet<_> = self
            .entries
            .iter()
            .filter(|e| e.in_subtree(&self.store))
            .map(Entry::id)
            .collect();
        for entry in &self.entries {
            if entry.in_subtree(&self.store) {
                for p in entry.subtree_parents(&self.store)? {
                    // Never treat an omitted/missing dependency as a branch.
                    if !self.entries[self.position(&p)?].in_subtree(&self.store) {
                        return Err(unavailable(
                            &self.store,
                            "a Store parent does not contribute to the Store",
                        ));
                    }
                    tips.remove(&p);
                }
            }
        }
        Ok(Snapshot::from(tips.into_iter().collect::<Vec<_>>()))
    }
}

fn unavailable(store: &str, reason: &str) -> Error {
    StoreError::HistoryUnavailable {
        store: store.into(),
        reason: reason.into(),
    }
    .into()
}

fn unresolved(store: &str, reason: &str) -> Error {
    StoreError::UnresolvedType {
        store: store.into(),
        reason: reason.into(),
    }
    .into()
}

async fn checked_entry(tx: &Transaction, store: &str, id: &ID) -> Result<Entry> {
    #[cfg(any(test, feature = "testing"))]
    crate::testing::record_attribution_entry_load();
    let entry = tx.db.ops().get(id).await?;
    if entry.id_ref() != id || !entry.in_tree(tx.db.root_id()) {
        return Err(unavailable(store, "wrong source Entry"));
    }
    Ok(entry)
}

/// Surviving declarations of one Store at one cut. The two halves move
/// independently: a config edit does not declare a Type.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
struct Frontier {
    types: BTreeSet<usize>,
    configs: BTreeSet<usize>,
}

struct Registrations<'a> {
    history: &'a MainHistory,
    project: fn(&[u8], &str) -> RowDelta,
    types: HashMap<usize, TypeEvent>,
    configs: HashMap<usize, Vec<ConfigState>>,
    frontiers: Vec<Frontier>,
    reachability: HashMap<(usize, usize), bool>,
}

/// One cut's unique Type, and every distinct config its history leaves there.
struct Registration {
    type_id: String,
    declared_by: Vec<usize>,
    configs: Vec<ConfigState>,
}

impl<'a> Registrations<'a> {
    fn new(history: &'a MainHistory) -> Self {
        Self::with_projection(history, attribution::project)
    }

    fn with_projection(history: &'a MainHistory, project: fn(&[u8], &str) -> RowDelta) -> Self {
        let mut registrations = Self {
            history,
            project,
            types: HashMap::new(),
            configs: HashMap::new(),
            frontiers: Vec::with_capacity(history.entries.len()),
            reachability: HashMap::new(),
        };
        for (n, entry) in history.entries.iter().enumerate() {
            let frontier = registrations.step(
                &history.parents[n],
                n,
                entry.data(INDEX).ok().map(Vec::as_slice),
            );
            registrations.frontiers.push(frontier);
        }
        registrations
    }

    /// The registration an Entry with these main parents and row delta would have.
    fn staged(&mut self, parents: &[usize], index: Option<&[u8]>) -> Result<Registration> {
        // One past the history: a position no committed Entry can reach.
        let n = self.history.entries.len();
        let frontier = self.step(parents, n, index);
        self.resolve(&frontier)
    }

    /// Inherited declarations, then this Entry's own row delta last.
    fn step(&mut self, parents: &[usize], n: usize, index: Option<&[u8]>) -> Frontier {
        let mut frontier = self.inherited(parents);
        let delta = index.map_or_else(RowDelta::default, |bytes| {
            (self.project)(bytes, &self.history.store)
        });
        if let Some(event) = delta.type_event {
            self.types.insert(n, event);
            frontier.types = BTreeSet::from([n]);
        }
        if let Some(event) = delta.config {
            let states = distinct(
                self.config_states(&frontier.configs)
                    .iter()
                    .map(|base| base.apply(&event)),
            );
            self.configs.insert(n, states);
            frontier.configs = BTreeSet::from([n]);
        }
        frontier
    }

    fn config_states(&self, origins: &BTreeSet<usize>) -> Vec<ConfigState> {
        if origins.is_empty() {
            return vec![ConfigState::Absent];
        }
        distinct(origins.iter().flat_map(|n| self.configs[n].iter().cloned()))
    }

    fn inherited(&mut self, parents: &[usize]) -> Frontier {
        if let [parent] = parents {
            return self.frontiers[*parent].clone();
        }
        let mut union = Frontier::default();
        for parent in parents {
            union.types.extend(&self.frontiers[*parent].types);
            union.configs.extend(&self.frontiers[*parent].configs);
        }
        Frontier {
            types: self.latest(union.types),
            configs: self.latest(union.configs),
        }
    }

    /// Drop an origin only if a later one descends from it. Parent sets were
    /// already reduced, so this compares origins only at joins. The topological
    /// index is a pruning bound, never a winner rule.
    fn latest(&mut self, candidates: BTreeSet<usize>) -> BTreeSet<usize> {
        let mut latest = BTreeSet::new();
        for origin in candidates.into_iter().rev() {
            if !latest.iter().any(|&later| self.is_ancestor(origin, later)) {
                latest.insert(origin);
            }
        }
        latest
    }

    fn is_ancestor(&mut self, earlier: usize, later: usize) -> bool {
        let parents = &self.history.parents;
        *self
            .reachability
            .entry((earlier, later))
            .or_insert_with(|| {
                let mut pending = vec![later];
                let mut seen = HashSet::new();
                while let Some(n) = pending.pop() {
                    if n == earlier {
                        return true;
                    }
                    if n > earlier && seen.insert(n) {
                        pending.extend(&parents[n]);
                    }
                }
                false
            })
    }

    /// Follow config edits backwards through unrelated patches. Reduce again
    /// at the end: one branch may carry a declaration superseded on another.
    fn inner_origins(
        &mut self,
        n: usize,
        declares: fn(&attribution::ConfigEvent) -> Option<bool>,
    ) -> Result<BTreeSet<usize>> {
        let store = &self.history.store;
        let mut pending = self.frontiers[n].configs.clone();
        let mut seen = HashSet::new();
        let mut origins = BTreeSet::new();
        while let Some(i) = pending.pop_last() {
            if !seen.insert(i) {
                continue;
            }
            let event = (self.project)(self.history.entries[i].data(INDEX)?, store);
            match event.config.as_ref().and_then(declares) {
                Some(true) => {
                    origins.insert(i);
                }
                Some(false) => {
                    let parents = &self.history.parents[i];
                    pending.extend(self.inherited(parents).configs);
                }
                None => return Err(unresolved(store, "incomplete protected declaration")),
            }
        }
        if origins.is_empty() {
            return Err(unresolved(store, "missing protected declaration"));
        }
        Ok(self.latest(origins))
    }

    fn at(&self, n: usize) -> Result<Registration> {
        self.resolve(&self.frontiers[n])
    }

    fn resolve(&self, frontier: &Frontier) -> Result<Registration> {
        Ok(Registration {
            type_id: resolve_type(
                &self.history.store,
                frontier.types.iter().map(|origin| &self.types[origin]),
            )?,
            declared_by: frontier.types.iter().copied().collect(),
            configs: self.config_states(&frontier.configs),
        })
    }
}

fn resolve_type<'a>(store: &str, events: impl Iterator<Item = &'a TypeEvent>) -> Result<String> {
    let mut type_id: Option<&String> = None;
    for event in events {
        let declared = match event {
            TypeEvent::Declared(declared) => declared,
            TypeEvent::Malformed => return Err(unresolved(store, "malformed registration")),
            // Alone this is an unregistered Store. Beside a declaration it is
            // a conflict. Neither has a Type.
            TypeEvent::Removed => return Err(unresolved(store, "registration was removed")),
        };
        if type_id.is_some_and(|previous| previous != declared) {
            return Err(unresolved(store, "concurrent declarations disagree"));
        }
        type_id = Some(declared);
    }
    type_id
        .cloned()
        .ok_or_else(|| unresolved(store, "no Type was declared"))
}

fn distinct<T: PartialEq>(values: impl Iterator<Item = T>) -> Vec<T> {
    let mut distinct = Vec::new();
    for value in values {
        if !distinct.contains(&value) {
            distinct.push(value);
        }
    }
    distinct
}

/// Bytes an encoder produced, with what it produced them for. Commit compares
/// them with the final declaration instead of trusting the order of API calls.
#[derive(Clone)]
pub(crate) struct StagedContribution {
    type_id: &'static str,
    grammar_of: fn(&[Doc]) -> Result<Doc>,
    grammar: Doc,
    bytes: Vec<u8>,
}

/// Everything a typed handle needs from the captured history.
pub(crate) struct StructuredHistory<T: StructuredType> {
    pub(crate) state: StructuredState<T>,
    /// Grammar shared by all contributions, if there are any.
    pub(crate) grammar: Option<Doc>,
    /// Grammar the next value would be encoded for, or why there is none.
    pub(crate) writer_grammar: Result<Doc>,
}

impl Transaction {
    /// Detach staged state from cloned handles, so nothing can change between the
    /// final Type check and signing.
    pub(super) fn freeze_staging(&mut self) -> Result<bool> {
        let (builder, literals, staged, config_writers, encryptors, record_deltas, native_writers) = {
            let mut builder = self.entry_builder.lock().unwrap();
            let literals = self.literal_registrations.lock().unwrap();
            let builder = builder
                .take()
                .ok_or(TransactionError::TransactionAlreadyCommitted)?;
            (
                builder,
                literals.clone(),
                self.structured_staging.lock().unwrap().clone(),
                self.structured_config_writers.lock().unwrap().clone(),
                self.encryptors.lock().unwrap().clone(),
                self.logical_record_mutations.lock().unwrap().clone(),
                self.native_writers.lock().unwrap().clone(),
            )
        };
        // Even an ordinary transaction could otherwise acquire its first
        // structured write through a clone during the first await.
        let structured = !literals.is_empty() || !native_writers.is_empty();
        self.native_writers = Arc::new(Mutex::new(native_writers));
        self.entry_builder = Arc::new(Mutex::new(Some(builder)));
        self.literal_registrations = Arc::new(Mutex::new(literals));
        self.structured_staging = Arc::new(Mutex::new(staged));
        self.structured_config_writers = Arc::new(Mutex::new(config_writers));
        self.encryptors = Arc::new(Mutex::new(encryptors));
        self.logical_record_mutations = Arc::new(Mutex::new(record_deltas));
        Ok(structured)
    }

    pub(crate) fn structured_is_encrypted(&self, store: &str) -> bool {
        self.encryptors.lock().unwrap().contains_key(store)
    }

    pub(crate) fn structured_error(&self, store: &str, operation: &str, error: Error) -> Error {
        // Application serializers and mergers can return arbitrary errors, and an
        // inner Type is private. No error text from an encrypted structured
        // operation is safe to echo.
        if self.structured_is_encrypted(store) {
            StoreError::InvalidOperation {
                store: store.into(),
                operation: operation.into(),
                reason: "encrypted structured operation failed".into(),
            }
            .into()
        } else {
            error
        }
    }

    /// Serialize decode/compose/preview/replace across cloned handles.
    ///
    /// `apply` sees the value and grammar staged by this Type's encoder. Bytes
    /// from anything else are never decoded.
    #[allow(clippy::type_complexity)]
    pub(crate) fn with_structured_staging<T: StructuredType, R>(
        &self,
        store: &str,
        apply: impl FnOnce(
            Option<StructuredState<T>>,
            Option<&Doc>,
        ) -> Result<(R, Option<(Vec<u8>, Doc)>)>,
    ) -> Result<R> {
        let mut guard = self.entry_builder.lock().unwrap();
        let builder = guard
            .as_mut()
            .ok_or(TransactionError::TransactionAlreadyCommitted)?;
        let mut staging = self.structured_staging.lock().unwrap();
        let current = match builder.data(store).ok() {
            None => None,
            Some(bytes) => Some(
                staging
                    .get(store)
                    .filter(|staged| staged.type_id == T::TYPE_ID && &staged.bytes == bytes)
                    .ok_or_else(|| unresolved(store, "staged bytes are not of this Type"))?,
            ),
        };
        if let (Some(staged), Some(expected)) = (current, T::fixed_grammar())
            && staged.grammar != expected
        {
            return Err(unresolved(store, "incompatible staged Store grammar"));
        }
        let value = current
            .map(|staged| StructuredState::decode(&staged.bytes))
            .transpose()?;
        let (result, replacement) = apply(value, current.map(|staged| &staged.grammar))?;
        if let Some((bytes, grammar)) = replacement {
            builder.set_subtree_data_mut(store.to_string(), bytes.clone());
            staging.insert(
                store.into(),
                StagedContribution {
                    type_id: T::TYPE_ID,
                    grammar_of: T::grammar,
                    grammar,
                    bytes,
                },
            );
            // Freeze must see the obligation and its encoded bytes together.
            // Read-only handles and failed encoders never publish a mark.
            self.literal_registrations
                .lock()
                .unwrap()
                .insert(store.into());
        }
        Ok(result)
    }

    /// An explicit choice can settle conflicting plaintext Types, but must not
    /// silently end encryption, even when the displayed row is plaintext.
    pub(crate) async fn stage_plain_declaration(
        &self,
        store: &str,
        type_id: &str,
        config: Doc,
    ) -> Result<()> {
        self.init_subtree_parents(INDEX).await?;
        let history = self.main_history(store, true).await?;
        let mut registrations = Registrations::new(&history);
        let mut guard = self.entry_builder.lock().unwrap();
        let builder = guard
            .as_mut()
            .ok_or(TransactionError::TransactionAlreadyCommitted)?;
        let parents = history.positions(&builder.parents()?)?;
        let inherited = registrations.inherited(&parents);
        let staged = builder
            .data(INDEX)
            .ok()
            .and_then(|bytes| attribution::project(bytes, store).type_event);
        // Check the staged row under the same lock as its replacement. A staged
        // edit cannot mask a password declaration on a concurrent branch.
        if self.structured_is_encrypted(store)
            || inherited
                .types
                .iter()
                .map(|n| &registrations.types[n])
                .chain(staged.iter())
                .any(|event| matches!(event, TypeEvent::Declared(id) if id == PASSWORD_TYPE))
        {
            return Err(StoreError::InvalidOperation {
                store: store.into(),
                operation: "declare".into(),
                reason: "change a wrapped Type through the unlocked PasswordStore".into(),
            }
            .into());
        }
        self.merge_registry_patch(
            builder,
            INDEX,
            Registry::literal_declaration(store, type_id, config),
            Some(store),
        )
    }

    /// The caller holds the builder lock, so freeze sees the patch and mark together.
    fn merge_registry_patch(
        &self,
        builder: &mut EntryBuilder,
        index: &str,
        patch: Doc,
        literal_registration: Option<&str>,
    ) -> Result<()> {
        let rows = builder
            .data(index)
            .ok()
            .map(|bytes| Doc::decode(bytes))
            .transpose()?
            .unwrap_or_default();
        builder.set_subtree_data_mut(index.to_string(), rows.merge(&patch)?.encode()?);
        if let Some(name) = literal_registration {
            self.literal_registrations
                .lock()
                .unwrap()
                .insert(name.into());
        }
        Ok(())
    }

    /// Publish initialization as one operation with respect to commit. Literal
    /// Stores patch only config; legacy registrations replace the staged path.
    pub(crate) fn initialize_encrypted_store(
        &self,
        store: &str,
        literal: bool,
        config: Doc,
        encryptor: Box<dyn super::Encryptor>,
    ) -> Result<()> {
        let mut guard = self.entry_builder.lock().unwrap();
        let builder = guard
            .as_mut()
            .ok_or(TransactionError::TransactionAlreadyCommitted)?;
        let mut row = Doc::new();
        row.set("config", config);
        if literal {
            let mut patch = Doc::new();
            patch.set_literal(store, row);
            self.merge_registry_patch(builder, INDEX, patch, Some(store))?;
        } else {
            row.set("type", PASSWORD_TYPE);
            let mut rows = builder
                .data(INDEX)
                .ok()
                .map(|bytes| Doc::decode(bytes))
                .transpose()?
                .unwrap_or_default();
            rows.set(store, row);
            builder.set_subtree_data_mut(INDEX.to_string(), rows.encode()?);
        }
        self.encryptors
            .lock()
            .unwrap()
            .insert(store.into(), Arc::from(encryptor));
        Ok(())
    }

    pub(crate) async fn stage_registry_patch(
        &self,
        index: &str,
        patch: Doc,
        writer: Option<(&str, &'static str)>,
        literal_registration: Option<&str>,
    ) -> Result<()> {
        self.init_subtree_parents(index).await?;
        let mut guard = self.entry_builder.lock().unwrap();
        let builder = guard
            .as_mut()
            .ok_or(TransactionError::TransactionAlreadyCommitted)?;
        self.merge_registry_patch(builder, index, patch, literal_registration)?;
        // Publish the edit and its writer under the same lock as freeze_staging.
        if let Some((store, type_id)) = writer {
            self.structured_config_writers
                .lock()
                .unwrap()
                .entry(store.into())
                .or_default()
                .insert(type_id);
        }
        Ok(())
    }

    /// Turn the public declaration into the Type that owns the bytes. Only an
    /// unlocked wrapper can open its protected metadata, at this same cut.
    fn interpret(&self, store: &str, outer: &Registration) -> Result<(String, Vec<Doc>)> {
        self.interpret_config(store, &outer.type_id, &outer.configs)
    }

    fn interpret_config(
        &self,
        store: &str,
        outer_type: &str,
        states: &[ConfigState],
    ) -> Result<(String, Vec<Doc>)> {
        let configs = states
            .iter()
            .map(|state| match state {
                ConfigState::Present(doc) => Ok(doc.clone()),
                ConfigState::Absent => Ok(Doc::new()),
                ConfigState::Malformed => Err(unresolved(store, "malformed Store config")),
            })
            .collect::<Result<Vec<_>>>()?;
        let encryptors = self.encryptors.lock().unwrap();
        let Some(encryptor) = encryptors.get(store) else {
            return Ok((outer_type.to_owned(), distinct(configs.into_iter())));
        };
        let mut type_id = None;
        let mut inner_configs = Vec::new();
        for config in configs {
            let (inner, config) = encryptor.inner_registration(outer_type, &config)?;
            if type_id.as_ref().is_some_and(|previous| previous != &inner) {
                return Err(unresolved(store, "concurrent declarations disagree"));
            }
            type_id = Some(inner);
            inner_configs.push(config);
        }
        Ok((
            type_id.ok_or_else(|| unresolved(store, "no Type was declared"))?,
            distinct(inner_configs.into_iter()),
        ))
    }

    /// Check every staged structured value against the final declaration of the
    /// Entry that will carry it, using the frozen plaintext before signing.
    pub(super) async fn finalize_structured(&self, builder: &EntryBuilder) -> Result<()> {
        let native = self.native_writers.lock().unwrap().clone();
        for (store, checks) in native {
            self.check_native_writers(builder, &store, &checks)
                .await
                .map_err(|e| self.structured_error(&store, "commit", e))?;
        }
        let names = self.literal_registrations.lock().unwrap().clone();
        for store in names {
            let writers = self
                .structured_config_writers
                .lock()
                .unwrap()
                .get(&store)
                .cloned()
                .unwrap_or_default();
            let data = builder.data(&store).ok();
            if data.is_none() && writers.is_empty() {
                continue;
            }
            self.check_declaration(builder, &store, data, &writers)
                .await
                .map_err(|e| self.structured_error(&store, "commit", e))?;
        }
        Ok(())
    }

    async fn check_native_writers(
        &self,
        builder: &EntryBuilder,
        store: &str,
        checks: &[fn(&str) -> bool],
    ) -> Result<()> {
        let parents = builder.parents()?;
        let cut = self
            .writer_cut(
                store,
                false,
                &parents,
                builder.data(INDEX).ok().map(Vec::as_slice),
            )
            .await?;
        // A later path declaration cannot overwrite a separate literal
        // registration. Never let it hide evidence of an alias in history.
        if store.contains('.') && cut.malformed_path {
            return Err(unresolved(
                store,
                "ambiguous or malformed Store registration path",
            ));
        }
        if cut.types.is_empty() && !self.structured_is_encrypted(store) {
            return Ok(()); // Preserve raw writes to genuinely unregistered Stores.
        }
        let outer_type = resolve_type(store, cut.types.iter())?;
        // Native writers do not interpret config. Only a wrapper
        // needs its config decoded to establish the actual inner Type.
        let id = if self.structured_is_encrypted(store) {
            self.interpret_config(store, &outer_type, &cut.configs)?.0
        } else {
            outer_type
        };
        if id == PASSWORD_TYPE || !checks.iter().all(|accepts| accepts(&id)) {
            return Err(unresolved(
                store,
                "staged bytes have no encoder Type compatible with the declaration",
            ));
        }
        Ok(())
    }

    async fn check_declaration(
        &self,
        builder: &EntryBuilder,
        store: &str,
        data: Option<&Vec<u8>>,
        config_writers: &BTreeSet<&'static str>,
    ) -> Result<()> {
        let parents = builder.parents()?;
        let history = MainHistory::load(self, store, &parents).await?;
        let positions = history.positions(&parents)?;
        let registration = Registrations::new(&history)
            .staged(&positions, builder.data(INDEX).ok().map(Vec::as_slice))?;
        // Structured config writers stage public patches. Unlocking a wrapper
        // does not protect a patch already in the frozen Entry.
        if registration.type_id == PASSWORD_TYPE && !config_writers.is_empty() {
            return Err(unresolved(
                store,
                "wrapped configuration must be changed through PasswordStore",
            ));
        }
        let (type_id, configs) = self.interpret(store, &registration)?;
        if config_writers.iter().any(|writer| *writer != type_id) {
            return Err(unresolved(
                store,
                "config was edited for a different Type than the one declared",
            ));
        }
        let Some(data) = data else {
            return Ok(());
        };
        let staged = self
            .structured_staging
            .lock()
            .unwrap()
            .get(store)
            .filter(|staged| &staged.bytes == data)
            .cloned()
            .ok_or_else(|| unresolved(store, "staged bytes have no encoder Type"))?;
        if staged.type_id != type_id {
            return Err(unresolved(
                store,
                "value was encoded for a different Type than the one declared",
            ));
        }
        if (staged.grammar_of)(&configs)? != staged.grammar {
            return Err(unresolved(
                store,
                "value was encoded for a different Store config than the one declared",
            ));
        }
        Ok(())
    }

    /// Identify the declared Type of one contribution without decoding its value
    /// or needing code for the Type.
    ///
    /// Uses this transaction's captured parents and the handle's read access.
    /// `Ok(None)` means that the Entry has no data for `store`. A wrapped Store
    /// reports its wrapper's Type.
    ///
    /// # Errors
    /// [`StoreError::UnresolvedType`] if the complete verified history gives the
    /// contribution no unique Type. [`StoreError::HistoryUnavailable`] or a
    /// backend error if that history is incomplete, which is not evidence that no
    /// Type was declared.
    pub async fn inspect_contribution(
        &self,
        store: impl AsRef<str> + Send,
        entry: &ID,
    ) -> Result<Option<ContributionType>> {
        Ok(self
            .contribution_registration(store.as_ref(), entry)
            .await?
            .map(|(history, registration)| history.contribution(registration)))
    }

    /// `inspect_contribution` through an unlocked wrapper.
    pub(crate) async fn inspect_wrapped(
        &self,
        store: &str,
        entry: &ID,
        declares: fn(&attribution::ConfigEvent) -> Option<bool>,
    ) -> Result<Option<ContributionType>> {
        async {
            let history = self.main_history(store, false).await?;
            let n = history.contribution_position(self, entry)?;
            if history.entries[n].data(store).is_err() {
                return Ok(None);
            }
            let mut registrations = Registrations::new(&history);
            let (type_id, _) = self.interpret(store, &registrations.at(n)?)?;
            Ok(Some(ContributionType {
                type_id,
                declared_by: registrations
                    .inner_origins(n, declares)?
                    .into_iter()
                    .map(|n| history.entries[n].id())
                    .collect(),
            }))
        }
        .await
        .map_err(|e| self.structured_error(store, "inspect", e))
    }

    async fn contribution_registration(
        &self,
        store: &str,
        entry: &ID,
    ) -> Result<Option<(MainHistory, Registration)>> {
        let history = self.main_history(store, false).await?;
        let n = history.contribution_position(self, entry)?;
        if history.entries[n].data(store).is_err() {
            return Ok(None);
        }
        let registration = Registrations::new(&history).at(n)?;
        Ok(Some((history, registration)))
    }

    /// Only a complete cut without a declaration can authorize creation.
    /// A tombstone is history too: require an explicit fresh declaration.
    pub(super) async fn structured_registration(&self, store: &str) -> Result<Option<String>> {
        let (parents, index) = {
            let guard = self.entry_builder.lock().unwrap();
            let builder = guard
                .as_ref()
                .ok_or(TransactionError::TransactionAlreadyCommitted)?;
            (builder.parents()?, builder.data(INDEX).ok().cloned())
        };
        let history = MainHistory::load(self, store, &parents).await?;
        let positions = history.positions(&parents)?;
        let mut registrations = Registrations::new(&history);
        let frontier = registrations.step(&positions, history.entries.len(), index.as_deref());
        if frontier.types.is_empty() {
            return Ok(None);
        }
        Ok(Some(registrations.resolve(&frontier)?.type_id))
    }

    async fn current_writer_cut(&self, store: &str, literal: bool) -> Result<writer::WriterCut> {
        let (parents, index) = {
            let guard = self.entry_builder.lock().unwrap();
            let builder = guard
                .as_ref()
                .ok_or(TransactionError::TransactionAlreadyCommitted)?;
            (builder.parents()?, builder.data(INDEX).ok().cloned())
        };
        self.writer_cut(store, literal, &parents, index.as_deref())
            .await
    }

    pub(super) async fn check_creation(&self, store: &str, literal: bool) -> Result<()> {
        let cut = self.current_writer_cut(store, literal).await?;
        if !cut.types.is_empty() {
            return Err(unresolved(
                store,
                "registration history requires an explicit declaration",
            ));
        }
        Ok(())
    }

    /// A settings patch need not resolve ordinary config divergence. Password
    /// configs, however, can hide different inner Type declarations.
    pub(crate) async fn check_settings_type(&self, store: &str, literal: bool) -> Result<()> {
        let cut = self.current_writer_cut(store, literal).await?;
        if cut.types.len() > 1
            || (matches!(cut.types.as_slice(), [TypeEvent::Declared(id)] if id == PASSWORD_TYPE)
                && cut.configs.len() > 1)
        {
            return Err(unresolved(store, "concurrent declarations disagree"));
        }
        Ok(())
    }

    async fn main_history(&self, store: &str, indexed: bool) -> Result<MainHistory> {
        let parents = {
            let guard = self.entry_builder.lock().unwrap();
            guard
                .as_ref()
                .ok_or(TransactionError::TransactionAlreadyCommitted)?
                .parents()?
        };
        MainHistory::walk(self, store, &parents, indexed, None).await
    }

    pub(crate) async fn read_structured<T: StructuredType>(
        &self,
        store: &str,
    ) -> Result<StructuredHistory<T>> {
        self.init_subtree_parents(store).await?;
        let (parents, captured, index) = {
            let guard = self.entry_builder.lock().unwrap();
            let builder = guard
                .as_ref()
                .ok_or(TransactionError::TransactionAlreadyCommitted)?;
            (
                builder.parents()?,
                Snapshot::from(builder.subtree_parents(store)?),
                builder.data(INDEX).ok().cloned(),
            )
        };
        let backend = self.db.ops();
        let root = self.db.root_id();
        let (cache, key) = self.attribution_cache(store, true)?;
        let request = state::opaque_request(
            root,
            store,
            self.encrypted_projection_descriptor(
                store,
                StructuredStore::<T>::state_model().descriptor(),
            ),
            captured.store_cache_key_bytes(),
            CacheScope::Shared,
        );
        let boundary = Snapshot::from(parents.clone());
        // Store links can point outside a historical main cut. At the current
        // verified frontier every verified contribution belongs to the cut;
        // otherwise prove membership by walking the exact captured ancestry.
        let current = async || match backend.local_engine() {
            Some(engine) => engine.verified_snapshot(root).await,
            None => backend.snapshot(root).await,
        };
        let scoped = self.scoped.is_some();
        let mut indexed = !scoped && !parents.is_empty() && current().await? == boundary;
        let cached = if indexed && !captured.tips().is_empty() {
            state::load_cached(backend, &request).await?
        } else {
            None
        };
        let mut samples = cached.as_ref().and_then(|_| cache.samples(&key, &captured));
        let mut history = if let Some(ids) = &samples {
            let mut seeds = parents.clone();
            seeds.extend_from_slice(ids);
            seeds.extend_from_slice(captured.tips());
            MainHistory::load(self, store, &seeds).await?
        } else {
            MainHistory::walk(self, store, &parents, indexed, indexed.then_some(&captured)).await?
        };
        // A new branch may have become verified during the Store walk. Do
        // not let it supply a dependency outside this transaction's cut.
        if indexed && current().await? != boundary {
            history = MainHistory::walk(self, store, &parents, false, None).await?;
            samples = None;
            indexed = false;
        }
        if let Some(view) = &self.scoped {
            if view.tips(store)? != captured {
                return Err(unavailable(
                    store,
                    "Store tips differ from the selected closure",
                ));
            }
        } else if (samples.is_none() && history.store_tips()? != captured)
            || (indexed && backend.store_snapshot_at(root, store, &boundary).await? != captured)
        {
            return Err(unavailable(
                store,
                "captured Store tips do not cover the verified main history",
            ));
        }
        let mut registrations = Registrations::new(&history);

        // Equal origin sets imply identical historical Type/config inputs.
        // Cache only the IDs witnessing these sets, never decrypted grammar,
        // acceptance decisions, or any state supplied by a cache client.
        let order = match &samples {
            Some(ids) => history.positions(ids)?,
            None => history.store_order(captured.tips(), self.scoped.as_ref())?,
        };
        let mut seen = HashSet::new();
        let mut witnesses = Vec::new();
        let mut contributions = Vec::new();
        let mut grammar: Option<Doc> = None;
        for n in order {
            let Ok(data) = history.entries[n].data(store) else {
                continue;
            };
            contributions.push(data);
            if !seen.insert(&registrations.frontiers[n]) {
                continue;
            }
            witnesses.push(history.entries[n].id());
            let (type_id, configs) = self.interpret(store, &registrations.at(n)?)?;
            if type_id != T::TYPE_ID {
                return Err(unresolved(
                    store,
                    "history contains a contribution of an unsupported Type",
                ));
            }
            let found = T::grammar(&configs)?;
            if grammar.as_ref().is_some_and(|previous| previous != &found) {
                return Err(unresolved(
                    store,
                    "history combines incompatible Store configs",
                ));
            }
            grammar = Some(found);
        }

        // A handle may encode before its Type is declared in this Entry. Commit
        // still requires the final config to mean the same grammar.
        let positions = history.positions(&parents)?;
        let writer_grammar = match registrations
            .staged(&positions, index.as_deref())
            .and_then(|registration| self.interpret(store, &registration))
        {
            Ok((type_id, configs)) if type_id == T::TYPE_ID => T::grammar(&configs),
            _ => T::grammar(&[StructuredStore::<T>::default_config()]),
        };
        let state = if contributions.is_empty() {
            StructuredState::default()
        } else if let Some(bytes) = if indexed || scoped {
            cached
        } else {
            // Historical cuts cannot use witnesses, but can still reuse cached
            // state after proving attribution against the exact main history.
            state::load_cached(backend, &request).await?
        } {
            StructuredState::decode_cached(&self.decrypt_if_needed(store, &bytes)?)?
        } else {
            let mut state = StructuredState::default();
            for bytes in contributions {
                let bytes = self.decrypt_if_needed(store, bytes)?;
                state = state.merge(&StructuredState::decode(&bytes)?)?;
            }
            if scoped {
                state
            } else {
                state::store_cached(backend, request, state, |state| {
                    self.encrypt_if_needed(store, &state.encode_cached()?)
                })
                .await?
            }
        };
        self.check_scope().await?;
        if indexed && samples.is_none() {
            cache.remember(key, captured, witnesses);
        }
        Ok(StructuredHistory {
            state,
            grammar,
            writer_grammar,
        })
    }
}
