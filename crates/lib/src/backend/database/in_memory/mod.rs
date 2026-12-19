//! In-memory database backend implementation
//!
//! This module provides an in-memory implementation of the Database trait,
//! suitable for testing, development, or scenarios where data persistence
//! is not strictly required or is handled externally.

mod persistence;
mod storage;
mod traversal;

use std::{
    any::Any,
    collections::{BTreeMap, HashMap, HashSet},
    path::Path,
    sync::{
        Mutex, RwLock,
        atomic::{AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::{
    Result,
    backend::{
        BackendImpl, DerivedCachePolicy, InstanceMetadata, InstanceSecrets, MAX_OBSERVED_MAIN_TIPS,
        MAX_OBSERVED_STORE_TIPS, RecordMutations, RecordPage, RecordRange, RecordView,
        StagingToken, StoreStateLifecycle, StoreStateRequest, VerificationStatus,
        errors::BackendError, private_cache,
    },
    database::scoped::{Decision, ScopedEntry, ScopedError},
    entry::{Entry, ID},
    snapshot::Snapshot,
};

use super::{recency::RecencyState, verification::StoreTips};
use crate::backend::database::sorting;

/// Grouped tree tips cache: (tree_tips, subtree_name -> subtree_tips)
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct TreeTipsCache {
    pub(crate) tree_tips: HashSet<ID>,
    pub(crate) subtree_tips: HashMap<String, HashSet<ID>>,
}

/// Retained verified frontier. Authoritative per-entry statuses prove ancestry.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct VerifiedState {
    pub(crate) frontier: HashSet<ID>,
    /// None when a persisted frontier could not be certified on load.
    #[serde(skip)]
    store_state: Option<StoreTips>,
}

/// Selected non-Failed vertices and same-tree direct-child counts. Counts also
/// cover missing parents, so child-before-parent insertion needs no history walk.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NonFailedState {
    pub(crate) frontier: HashSet<ID>,
    pub(crate) children: HashMap<ID, usize>,
}

/// Core data protected by a single lock.
///
/// All fields that participate in entry storage and tip tracking are grouped
/// together to eliminate lock ordering concerns. A single `RwLock` on the
/// outer `InMemory` struct protects all fields atomically.
#[derive(Debug)]
pub(crate) struct InMemoryInner {
    #[cfg(feature = "testing")]
    main_ancestry_walks: AtomicUsize,
    pub(crate) entries: HashMap<ID, Entry>,
    pub(crate) store_state_namespaces: HashMap<String, RecordNamespace>,
    pub(crate) verification_status: HashMap<ID, VerificationStatus>,
    pub(crate) scoped: HashMap<ID, ScopedEntry>,
    pub(crate) scoped_generation: i64,
    pub(crate) scoped_tips: HashMap<ID, HashSet<ID>>,
    pub(crate) scoped_required: HashMap<ID, HashSet<ID>>,
    /// Instance metadata containing device public key and system database IDs.
    ///
    /// When `None`, the backend is uninitialized. When `Some`, contains the
    /// device public key and root IDs for system databases.
    pub(crate) instance_metadata: Option<InstanceMetadata>,
    /// Instance secrets containing the device signing key.
    ///
    /// **Security Warning**: The signing key is stored in memory without encryption.
    /// This is suitable for development/testing only. Production systems should use
    /// proper key management with encryption at rest.
    pub(crate) instance_secrets: Option<InstanceSecrets>,
    /// Installation-local account records, never part of an Entry tree.
    pub(crate) local_accounts: BTreeMap<String, Vec<u8>>,
    /// Cached tips grouped by tree: tree_id -> (tree_tips, subtree_name -> subtree_tips)
    pub(crate) tips: HashMap<ID, TreeTipsCache>,
    /// Retained verified frontier per tree, maintained under this same lock.
    pub(crate) verified: HashMap<ID, VerifiedState>,
    /// Nearest INDEX ancestors (excluding self). Presence proves verified main closure.
    verified_index_parents: HashMap<ID, Vec<ID>>,
    pub(crate) non_failed: HashMap<ID, NonFailedState>,
}

impl InMemoryInner {
    fn invalidate_scoped(&mut self, source: Option<&ID>) {
        self.scoped_generation += 1;
        let owner = |id: &ID| self.entries[id].root().unwrap_or_else(|| id.clone());
        let mut affected = HashSet::new();
        if let Some(source) = source {
            let mut dependents = HashMap::<_, HashSet<ID>>::new();
            for (id, facts) in &self.scoped {
                for tree in &facts.sources {
                    dependents
                        .entry(tree.clone())
                        .or_default()
                        .insert(owner(id));
                }
            }
            let mut pending = vec![source.clone()];
            while let Some(tree) = pending.pop() {
                if affected.insert(tree.clone())
                    && let Some(children) = dependents.remove(&tree)
                {
                    pending.extend(children);
                }
            }
            self.scoped.retain(|id, _| !affected.contains(&owner(id)));
        } else {
            self.scoped.clear();
            affected.extend(self.scoped_tips.keys().cloned());
        }
        for tree in affected {
            if let Some(mut tips) = self.scoped_tips.remove(&tree) {
                // A future proof of an outstanding tip must already prove
                // all of its ancestors. Don't accumulate old prefixes.
                let required = self.scoped_required.entry(tree).or_default();
                let mut pending: Vec<_> = required.iter().cloned().collect();
                let mut seen = HashSet::new();
                while let Some(id) = pending.pop() {
                    if seen.insert(id.clone()) {
                        tips.remove(&id);
                        if let Some(entry) = self.entries.get(&id)
                            && let Ok(parents) = entry.parents()
                        {
                            pending.extend(parents);
                        }
                    }
                }
                required.extend(tips);
            }
        }
    }

    fn publish_scoped(&mut self, id: &ID, decision: ScopedEntry) -> Result<()> {
        let eligible = decision.shared == Decision::Accepted
            && self
                .scoped
                .get(id)
                .is_none_or(|old| matches!(old.shared, Decision::Unchecked | Decision::Pending(_)));
        if eligible {
            let entry = self
                .entries
                .get(id)
                .ok_or_else(|| BackendError::EntryNotFound { id: id.clone() })?;
            let tree = entry.root().unwrap_or_else(|| id.clone());
            if let Some(required) = self.scoped_required.get_mut(&tree) {
                required.remove(id);
            }
            let tips = self.scoped_tips.entry(tree).or_default();
            for parent in entry.parents()? {
                tips.remove(&parent);
            }
            tips.insert(id.clone());
        }
        self.scoped
            .entry(id.clone())
            .and_modify(|old| old.extend(decision.clone()))
            .or_insert(decision);
        Ok(())
    }
}

#[derive(Debug)]
pub(crate) struct RecordNamespace {
    request: StoreStateRequest,
    ready: bool,
    /// Unlinked by a derived clear: no longer resolvable, still readable
    /// through views resolved before the clear. Reclaimed only by the
    /// following clear — eviction never touches this generation.
    unlinked: bool,
    /// Unlinked by cache eviction: no longer resolvable, still readable
    /// through views resolved before the eviction. Reclaimed by the next
    /// eviction pass (or any clear).
    evicted: bool,
    records: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    /// Total record bytes (key plus value) at publish time. Bounds the
    /// derived cache by bytes without rescanning records on eviction.
    size_bytes: u64,
}

/// A simple in-memory database implementation using a `HashMap` for storage.
///
/// This database is suitable for testing, development, or scenarios where
/// data persistence is not strictly required or is handled externally
/// (e.g., by saving/loading the entire state to/from a file).
///
/// It provides basic persistence capabilities via `save_to_file` and
/// `load_from_file`, serializing the `HashMap` to JSON.
///
/// **Security Note**: The device key is stored in memory in plaintext in this implementation.
/// This is acceptable for development and testing but should not be used in production
/// without proper encryption or hardware security module integration.
#[derive(Debug)]
pub struct InMemory {
    /// Core data protected by a single lock for atomic access and
    /// to eliminate lock ordering concerns between entries, verification
    /// status, and tips.
    pub(crate) inner: RwLock<InMemoryInner>,
    store_state_point_reads: AtomicUsize,
    store_state_scan_reads: AtomicUsize,
    #[cfg(feature = "testing")]
    store_history_reads: AtomicUsize,
    #[cfg(feature = "testing")]
    entry_loads: AtomicUsize,
    #[cfg(test)]
    read_trace: Mutex<Option<Vec<ReadEvent>>>,
    #[cfg(test)]
    pub(crate) fail_generation_read: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    /// Bounds for the derived Store-state materialization cache (one policy
    /// surface; see [`DerivedCachePolicy`]).
    derived_cache_policy: RwLock<DerivedCachePolicy>,
    /// Exact access order while open. A leaf lock: never acquire `inner`
    /// while holding it (publish/eviction take it under the `inner` write
    /// lock; record reads may take it under the `inner` read lock).
    cache_recency: Mutex<RecencyState>,
}

#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReadEvent {
    Entry(ID),
    Status(ID),
    Indexed(String),
    IndexedCopies(usize),
    General(&'static str),
}

#[cfg(test)]
tokio::task_local! {
    // Capture the frontier observed by the injected failure.
    pub(crate) static FAIL_NON_FAILED_SNAPSHOT: std::cell::OnceCell<Snapshot>;
}

impl InMemory {
    fn read_verified_store_boundary(
        &self,
        tree: &ID,
        store: &str,
        bounded: bool,
    ) -> Option<(Snapshot, Snapshot)> {
        #[cfg(test)]
        self.record_read(ReadEvent::Indexed(store.to_owned()));
        let inner = self.inner.read().unwrap();
        let raw = inner.tips.get(tree)?;
        let verified = &inner.verified.get(tree)?.frontier;
        let tips = raw.subtree_tips.get(store)?;

        // Check all widths under the same guard, before comparing or copying IDs.
        if bounded
            && (raw.tree_tips.len() > MAX_OBSERVED_MAIN_TIPS
                || verified.len() > MAX_OBSERVED_MAIN_TIPS
                || tips.len() > MAX_OBSERVED_STORE_TIPS)
        {
            return None;
        }
        if verified.is_empty()
            || tips.is_empty()
            || inner
                .scoped_required
                .get(tree)
                .is_some_and(|tips| !tips.is_empty())
            || &raw.tree_tips != verified
        {
            return None;
        }

        let main = verified.iter().cloned().collect::<Vec<_>>();
        let store = tips.iter().cloned().collect::<Vec<_>>();
        #[cfg(test)]
        self.record_read(ReadEvent::IndexedCopies(main.len() + store.len()));
        Some((Snapshot::new(main), Snapshot::new(store)))
    }

    #[cfg(test)]
    pub(crate) fn start_read_trace(&self) {
        assert!(
            self.read_trace
                .lock()
                .unwrap()
                .replace(Vec::new())
                .is_none()
        );
    }

    #[cfg(test)]
    pub(crate) fn take_read_trace(&self) -> Vec<ReadEvent> {
        self.read_trace.lock().unwrap().take().unwrap()
    }

    #[cfg(test)]
    fn record_read(&self, event: ReadEvent) {
        if let Some(trace) = self.read_trace.lock().unwrap().as_mut() {
            trace.push(event);
        }
    }

    #[cfg(feature = "testing")]
    pub fn store_state_record_count(&self, database: &ID, store: &str) -> usize {
        self.inner
            .read()
            .unwrap()
            .store_state_namespaces
            .values()
            .filter(|record_set| {
                record_set.ready
                    && record_set.request.database == *database
                    && record_set.request.store == store
                    && matches!(
                        record_set.request.projection.name.as_str(),
                        "eidetica/table/rows" | "eidetica/password/eidetica/table/rows"
                    )
            })
            .map(|record_set| record_set.records.len())
            .max()
            .unwrap_or(0)
    }

    #[cfg(feature = "testing")]
    pub fn store_state_records(
        &self,
        database: &ID,
        store: &str,
    ) -> Option<crate::backend::RecordMutations> {
        self.inner
            .read()
            .unwrap()
            .store_state_namespaces
            .values()
            .find(|namespace| {
                namespace.ready
                    && namespace.request.database == *database
                    && namespace.request.store == store
            })
            .map(|namespace| namespace.records.clone())
    }

    #[cfg(feature = "testing")]
    pub fn store_state_read_counts(&self) -> (usize, usize) {
        (
            self.store_state_point_reads.load(Ordering::Relaxed),
            self.store_state_scan_reads.load(Ordering::Relaxed),
        )
    }

    #[cfg(feature = "testing")]
    pub fn store_history_read_count(&self) -> usize {
        self.store_history_reads.load(Ordering::Relaxed)
    }

    /// Counts of point Entry loads and full main-ancestry walks since creation.
    #[cfg(feature = "testing")]
    pub fn main_history_read_counts(&self) -> (usize, usize) {
        (
            self.entry_loads.load(Ordering::Relaxed),
            self.inner
                .read()
                .unwrap()
                .main_ancestry_walks
                .load(Ordering::Relaxed),
        )
    }
}

impl InMemory {
    /// Creates a new, empty `InMemory` database.
    pub fn new() -> Self {
        Self::new_with_cache_policy(DerivedCachePolicy::default())
    }

    /// Create a backend with explicit live derived-payload and namespace bounds.
    pub fn new_with_cache_policy(policy: DerivedCachePolicy) -> Self {
        Self {
            inner: RwLock::new(InMemoryInner {
                #[cfg(feature = "testing")]
                main_ancestry_walks: Default::default(),
                entries: HashMap::new(),
                store_state_namespaces: HashMap::new(),
                verification_status: HashMap::new(),
                scoped: HashMap::new(),
                scoped_generation: 0,
                scoped_tips: HashMap::new(),
                scoped_required: HashMap::new(),
                instance_metadata: None,
                instance_secrets: None,
                local_accounts: BTreeMap::new(),
                tips: HashMap::new(),
                verified: HashMap::new(),
                verified_index_parents: HashMap::new(),
                non_failed: HashMap::new(),
            }),
            store_state_point_reads: AtomicUsize::new(0),
            store_state_scan_reads: AtomicUsize::new(0),
            #[cfg(feature = "testing")]
            store_history_reads: AtomicUsize::new(0),
            #[cfg(feature = "testing")]
            entry_loads: Default::default(),
            #[cfg(test)]
            read_trace: Mutex::new(None),
            #[cfg(test)]
            fail_generation_read: Mutex::new(None),
            derived_cache_policy: RwLock::new(policy),
            cache_recency: Mutex::new(RecencyState::default()),
        }
    }

    /// Test-only knob shrinking derived-cache bounds for eviction fixtures.
    #[cfg(feature = "testing")]
    pub fn testing_set_derived_cache_policy(&self, policy: DerivedCachePolicy) {
        *self.derived_cache_policy.write().unwrap() = policy;
    }

    /// Record a derived-namespace hit in memory (exact LRU while open).
    fn cache_touch(&self, namespace_id: &str) {
        self.cache_recency.lock().unwrap().touch(namespace_id);
    }

    /// Assign a fresh recency tick and record it as already accounted for
    /// (the caller persists it; InMemory namespaces are ephemeral, so the
    /// live order simply stores it).
    fn cache_assign_tick(&self, namespace_id: &str) -> u64 {
        let mut recency = self.cache_recency.lock().unwrap();
        let tick = recency.now().saturating_add(1).min(i64::MAX as u64);
        recency.touch_with_tick(namespace_id, tick);
        tick
    }

    /// Trim live derived namespaces to the cache policy; the caller holds
    /// the `inner` write lock.
    ///
    /// Mirrors the SQL eviction order semantics: reclaim the generation
    /// evicted by the previous pass, then unlink the oldest live derived
    /// namespaces (untouched-while-open sorts as 0, coldest) until both
    /// the row and byte bounds hold. Rows unlinked by a clear are never
    /// reclaimed here — the clear contract keeps them readable until the
    /// following clear. `protect` (the namespace just published) is never
    /// a victim; the hot current frontiers survive by recency because
    /// every read re-touches them.
    fn evict_derived_locked(&self, inner: &mut InMemoryInner, protect: Option<&str>) {
        let policy = *self.derived_cache_policy.read().unwrap();
        inner.store_state_namespaces.retain(|_, namespace| {
            !(namespace.evicted
                && !namespace.unlinked
                && namespace.request.lifecycle == StoreStateLifecycle::Derived)
        });
        let is_live = |namespace: &RecordNamespace| {
            namespace.ready
                && !namespace.unlinked
                && !namespace.evicted
                && namespace.request.lifecycle == StoreStateLifecycle::Derived
        };
        let live_bytes: u64 = inner
            .store_state_namespaces
            .values()
            .filter(|namespace| is_live(namespace))
            .map(|namespace| namespace.size_bytes)
            .sum();
        let live_count = inner
            .store_state_namespaces
            .values()
            .filter(|namespace| is_live(namespace))
            .count();
        let over_rows = live_count.saturating_sub(policy.max_namespaces);
        let over_bytes = live_bytes.saturating_sub(policy.max_bytes);
        if over_rows > 0 || over_bytes > 0 {
            let recency = self.cache_recency.lock().unwrap();
            let mut candidates: Vec<(String, u64, u64)> = inner
                .store_state_namespaces
                .iter()
                .filter(|(_, namespace)| is_live(namespace))
                .map(|(id, namespace)| {
                    (
                        id.clone(),
                        recency.live_tick(id).unwrap_or(0),
                        namespace.size_bytes,
                    )
                })
                .collect();
            drop(recency);
            candidates.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
            let mut freed_bytes: u64 = 0;
            let mut victims: Vec<String> = Vec::new();
            for (id, _, size) in &candidates {
                if victims.len() >= over_rows && freed_bytes >= over_bytes {
                    break;
                }
                if protect == Some(id.as_str()) {
                    continue;
                }
                victims.push(id.clone());
                freed_bytes += *size;
            }
            for id in &victims {
                if let Some(namespace) = inner.store_state_namespaces.get_mut(id) {
                    namespace.evicted = true;
                }
            }
        }
        let live_ids: HashSet<String> = inner.store_state_namespaces.keys().cloned().collect();
        self.cache_recency
            .lock()
            .unwrap()
            .retain_existing(&live_ids);
    }

    /// Returns a vector containing the IDs of all entries currently stored in the database.
    pub async fn all_ids(&self) -> Vec<ID> {
        let inner = self.inner.read().unwrap();
        inner.entries.keys().cloned().collect()
    }

    /// Saves the entire database state (all entries) to a specified file as JSON.
    ///
    /// The write is atomic on POSIX (writes to `<path>.tmp` then renames
    /// into place). On Windows the final rename is not atomic when the
    /// destination already exists.
    ///
    /// This is synchronous — the body is just `std::fs::write` + `rename`
    /// with no await points — so it's safe to call from `Drop` impls and
    /// other non-async contexts. Callers on a tokio runtime should be
    /// aware that the write briefly blocks the calling worker thread.
    ///
    /// # Arguments
    /// * `path` - The path to the file where the state should be saved.
    ///
    /// # Returns
    /// A `Result` indicating success or an I/O or serialization error.
    pub fn save_to_file<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        persistence::save_to_file(self, path)
    }

    /// Loads the database state from a specified JSON file.
    ///
    /// If the file does not exist, a new, empty `InMemory` database is returned.
    /// Callers that need to tell "missing" apart from "loaded empty" should
    /// use [`Self::try_load_from_file`].
    ///
    /// # Arguments
    /// * `path` - The path to the file from which to load the state.
    ///
    /// # Returns
    /// A `Result` containing the loaded `InMemory` database or an I/O or deserialization error.
    pub async fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        persistence::load_from_file(path)
    }

    /// Load with explicit bounds. Derived records are ephemeral, so policy is
    /// installed before the backend is exposed without changing persisted state.
    pub async fn load_from_file_with_cache_policy<P: AsRef<Path>>(
        path: P,
        policy: DerivedCachePolicy,
    ) -> Result<Self> {
        let backend = persistence::load_from_file(path)?;
        *backend.derived_cache_policy.write().unwrap() = policy;
        Ok(backend)
    }

    /// Like [`Self::load_from_file`], but returns `Ok(None)` when the file
    /// does not exist instead of falling back to an empty backend. Lets
    /// callers distinguish "no snapshot yet" from "snapshot loaded as
    /// empty" without a separate `path.exists()` round-trip (and the TOCTOU
    /// window that comes with it).
    pub async fn try_load_from_file<P: AsRef<Path>>(path: P) -> Result<Option<Self>> {
        persistence::try_load_from_file(path)
    }

    /// Sort entries by their height within a tree (exposed for testing)
    ///
    /// Heights are stored directly in entries, so this just reads and sorts.
    ///
    /// # Arguments
    /// * `_tree` - The ID of the tree context (unused, kept for API compatibility)
    /// * `entries` - The vector of entries to be sorted in place
    pub fn sort_entries_by_height(&self, _tree: &ID, entries: &mut [Entry]) {
        sorting::sort_entries_by_height(entries)
    }

    /// Sort entries by their height within a subtree (exposed for testing)
    ///
    /// Heights are stored directly in entries, so this just reads and sorts.
    ///
    /// # Arguments
    /// * `_tree` - The ID of the tree context (unused, kept for API compatibility)
    /// * `subtree` - The name of the subtree context
    /// * `entries` - The vector of entries to be sorted in place
    pub fn sort_entries_by_subtree_height(&self, _tree: &ID, subtree: &str, entries: &mut [Entry]) {
        sorting::sort_entries_by_store_height(subtree, entries)
    }

    /// Check if an entry is a tip within its tree (exposed for benchmarks)
    ///
    /// An entry is a tip if no other entry in the same tree lists it as a parent.
    ///
    /// # Arguments
    /// * `tree` - The ID of the tree to check within
    /// * `entry_id` - The ID of the entry to check
    ///
    /// # Returns
    /// `true` if the entry is a tip, `false` otherwise
    pub async fn is_tip(&self, tree: &ID, entry_id: &ID) -> bool {
        let inner = self.inner.read().unwrap();
        storage::is_tip(&inner.entries, tree, entry_id)
    }
}

impl Default for InMemory {
    fn default() -> Self {
        Self::new()
    }
}

fn check_private_staging(
    inner: &InMemoryInner,
    login: &str,
    new_count: usize,
    charge: u64,
) -> Result<()> {
    let (mut count, mut bytes) = (new_count, charge);
    let (mut login_count, mut login_bytes) = (new_count, charge);
    for ns in inner.store_state_namespaces.values().filter(|ns| !ns.ready) {
        if let Some(scope) = ns
            .request
            .scope
            .storage_key()
            .filter(|scope| !scope.is_empty())
        {
            count += 1;
            bytes += ns.size_bytes;
            if private_cache::bucket(scope) == login {
                login_count += 1;
                login_bytes += ns.size_bytes;
            }
        }
    }
    private_cache::check(
        private_cache::STAGING_TOTAL,
        count,
        bytes,
        "daemon private staging budget",
    )?;
    private_cache::check(
        private_cache::STAGING_PER_LOGIN,
        login_count,
        login_bytes,
        "login private staging budget",
    )
}

#[async_trait]
impl BackendImpl for InMemory {
    fn supports_private_cache_admission(&self) -> bool {
        true
    }

    async fn resolve_store_state(&self, request: &StoreStateRequest) -> Result<Option<RecordView>> {
        let view = {
            let inner = self.inner.read().unwrap();
            inner
                .store_state_namespaces
                .iter()
                .find(|(_, namespace)| {
                    namespace.ready
                        && !namespace.unlinked
                        && !namespace.evicted
                        && namespace.request == *request
                })
                .map(|(namespace_id, _)| RecordView {
                    namespace_id: namespace_id.clone(),
                })
        };
        if let Some(view) = &view
            && request.lifecycle == StoreStateLifecycle::Derived
        {
            self.cache_touch(&view.namespace_id);
        }
        Ok(view)
    }

    async fn begin_store_state_staging(
        &self,
        mut request: StoreStateRequest,
    ) -> Result<StagingToken> {
        if request.lifecycle == StoreStateLifecycle::Staging {
            return Err(BackendError::InvalidStoreStateStagingToken.into());
        }
        if request.lifecycle == StoreStateLifecycle::Derived
            && !self.derived_cache_policy.read().unwrap().admits(0)
        {
            return Err(BackendError::StoreStateNotRetained {
                reason: "derived retention disabled".into(),
            }
            .into());
        }
        let mut inner = self.inner.write().unwrap();
        if let Some(login) = private_cache::login(&request) {
            private_cache::check_target(&request)?;
            check_private_staging(&inner, login, 1, 0)?;
        }
        let target = request.clone();
        request.lifecycle = StoreStateLifecycle::Staging;
        let namespace_id = uuid::Uuid::new_v4().to_string();
        inner.store_state_namespaces.insert(
            namespace_id.clone(),
            RecordNamespace {
                request,
                ready: false,
                unlinked: false,
                evicted: false,
                records: BTreeMap::new(),
                size_bytes: 0,
            },
        );
        Ok(StagingToken {
            namespace_id,
            target,
        })
    }

    async fn stage_store_state_records(
        &self,
        token: &StagingToken,
        records: RecordMutations,
    ) -> Result<()> {
        let mut inner = self.inner.write().unwrap();
        let namespace = inner
            .store_state_namespaces
            .get(&token.namespace_id)
            .ok_or(BackendError::InvalidStoreStateStagingToken)?;
        if namespace.ready || namespace.request.lifecycle != StoreStateLifecycle::Staging {
            return Err(BackendError::StoreStateNamespaceImmutable.into());
        }
        let charge = if let Some(login) = private_cache::login(&token.target) {
            let charge = private_cache::chunk_charge(&records);
            check_private_staging(&inner, login, 0, charge)?;
            charge
        } else {
            0
        };
        let namespace = inner
            .store_state_namespaces
            .get_mut(&token.namespace_id)
            .unwrap();
        namespace.size_bytes += charge;
        namespace.records.extend(records);
        Ok(())
    }

    async fn publish_store_state(&self, token: StagingToken) -> Result<RecordView> {
        let target_lifecycle = token.target.lifecycle;
        let mut inner = self.inner.write().unwrap();
        // A repeat publish of an already-published token is idempotent: the
        // namespace is still ready for the same target, so hand back its view.
        // Removing it first would turn a retry into data loss.
        if inner
            .store_state_namespaces
            .get(&token.namespace_id)
            .is_some_and(|namespace| namespace.ready && namespace.request == token.target)
        {
            return Ok(RecordView {
                namespace_id: token.namespace_id,
            });
        }
        if inner
            .store_state_namespaces
            .get(&token.namespace_id)
            .is_some_and(|ns| ns.ready)
        {
            return Err(BackendError::InvalidStoreStateStagingToken.into());
        }
        let staged = inner.store_state_namespaces.remove(&token.namespace_id);
        if let Some(namespace) = &staged {
            let mut expected = namespace.request.clone();
            expected.lifecycle = token.target.lifecycle;
            if expected != token.target {
                return Err(BackendError::InvalidStoreStateStagingToken.into());
            }
        }
        // A concurrent materializer may have made this exact target ready
        // first. Both derived the same state from the same source, so adopt the
        // winner and discard this namespace rather than failing the loser.
        if let Some((winner_id, _)) = inner.store_state_namespaces.iter().find(|(_, ready)| {
            ready.ready && !ready.unlinked && !ready.evicted && ready.request == token.target
        }) {
            return Ok(RecordView {
                namespace_id: winner_id.clone(),
            });
        }
        let mut namespace = staged.ok_or(BackendError::InvalidStoreStateStagingToken)?;
        if namespace.request.lifecycle != StoreStateLifecycle::Staging {
            return Err(BackendError::InvalidStoreStateStagingToken.into());
        }
        if namespace.records.values().any(Option::is_none) {
            return Err(BackendError::InvalidStoreStateStagingToken.into());
        }
        namespace.request = token.target;
        namespace.ready = true;
        namespace.size_bytes = namespace
            .records
            .iter()
            .map(|(key, value)| {
                key.len() as u64 + value.as_ref().map_or(0, |bytes| bytes.len() as u64)
            })
            .sum();
        if target_lifecycle == StoreStateLifecycle::Derived
            && !self
                .derived_cache_policy
                .read()
                .unwrap()
                .admits(namespace.size_bytes)
        {
            return Err(BackendError::StoreStateNotRetained {
                reason: "disabled or oversized materialization".into(),
            }
            .into());
        }
        if let Some(login) = private_cache::login(&namespace.request) {
            let (count, bytes) = inner
                .store_state_namespaces
                .values()
                .filter(|ns| {
                    ns.ready
                        && !ns.unlinked
                        && !ns.evicted
                        && private_cache::login(&ns.request) == Some(login)
                })
                .fold((1, namespace.size_bytes), |(count, bytes), ns| {
                    (count + 1, bytes + ns.size_bytes)
                });
            private_cache::check(
                private_cache::RETAINED,
                count,
                bytes,
                "private cache retention budget",
            )?;
        }
        let namespace_id = token.namespace_id.clone();
        inner
            .store_state_namespaces
            .insert(token.namespace_id.clone(), namespace);
        let is_derived = target_lifecycle == StoreStateLifecycle::Derived;
        if is_derived {
            // Single write lock held throughout: sizing, recency, and
            // eviction commit together, so concurrent publishers cannot
            // interleave a miss between them.
            self.cache_assign_tick(&namespace_id);
            self.evict_derived_locked(&mut inner, Some(namespace_id.as_str()));
        }
        Ok(RecordView {
            namespace_id: token.namespace_id,
        })
    }

    async fn abort_store_state(&self, token: StagingToken) -> Result<()> {
        let mut inner = self.inner.write().unwrap();
        if inner
            .store_state_namespaces
            .get(&token.namespace_id)
            .is_some_and(|namespace| !namespace.ready)
        {
            inner.store_state_namespaces.remove(&token.namespace_id);
        }
        Ok(())
    }

    async fn store_state_record_get(
        &self,
        view: &RecordView,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        self.store_state_point_reads.fetch_add(1, Ordering::Relaxed);
        let value = {
            let inner = self.inner.read().unwrap();
            let namespace = inner
                .store_state_namespaces
                .get(&view.namespace_id)
                .filter(|namespace| namespace.ready)
                .ok_or(BackendError::InvalidStoreStateView)?;
            if namespace.request.lifecycle == StoreStateLifecycle::Derived {
                self.cache_touch(&view.namespace_id);
            }
            namespace.records.get(key).and_then(Clone::clone)
        };
        Ok(value)
    }

    async fn store_state_record_scan(
        &self,
        view: &RecordView,
        range: &RecordRange,
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<RecordPage> {
        let page = {
            let inner = self.inner.read().unwrap();
            let namespace = inner
                .store_state_namespaces
                .get(&view.namespace_id)
                .filter(|namespace| namespace.ready)
                .ok_or(BackendError::InvalidStoreStateView)?;
            if limit == 0 {
                return Ok(RecordPage::default());
            }
            if namespace.request.lifecycle == StoreStateLifecycle::Derived {
                self.cache_touch(&view.namespace_id);
            }
            self.store_state_scan_reads.fetch_add(1, Ordering::Relaxed);
            let mut records = namespace
                .records
                .iter()
                .filter(|(key, value)| {
                    value.is_some()
                        && range
                            .start
                            .as_deref()
                            .is_none_or(|start| key.as_slice() >= start)
                        && range.end.as_deref().is_none_or(|end| key.as_slice() < end)
                        && after.is_none_or(|after| key.as_slice() > after)
                })
                .take(limit.saturating_add(1))
                .filter_map(|(key, value)| value.clone().map(|value| (key.clone(), value)))
                .collect::<Vec<_>>();
            let has_more = records.len() > limit;
            records.truncate(limit);
            let next = if has_more {
                records.last().map(|record| record.0.clone())
            } else {
                None
            };
            RecordPage { records, next }
        };
        Ok(page)
    }

    async fn scoped_generation(&self) -> Result<i64> {
        #[cfg(test)]
        if let Some(failed) = self.fail_generation_read.lock().unwrap().take() {
            let _ = failed.send(());
            return Err(ScopedError::StaleView.into());
        }
        Ok(self.inner.read().unwrap().scoped_generation)
    }

    async fn scoped_shared_snapshot(&self, tree: &ID, generation: i64) -> Result<Snapshot> {
        let inner = self.inner.read().unwrap();
        if generation != inner.scoped_generation {
            return Err(ScopedError::StaleView.into());
        }
        Ok(Snapshot::new(
            inner
                .scoped_tips
                .get(tree)
                .into_iter()
                .flatten()
                .cloned()
                .collect(),
        ))
    }

    async fn scoped_required_snapshot(&self, tree: &ID, generation: i64) -> Result<Snapshot> {
        let inner = self.inner.read().unwrap();
        if generation != inner.scoped_generation {
            return Err(ScopedError::StaleView.into());
        }
        Ok(Snapshot::new(
            inner
                .scoped_required
                .get(tree)
                .into_iter()
                .flatten()
                .cloned()
                .collect(),
        ))
    }

    async fn scoped_decision(&self, id: &ID, generation: i64) -> Result<Option<ScopedEntry>> {
        let inner = self.inner.read().unwrap();
        if generation != inner.scoped_generation {
            return Err(ScopedError::StaleView.into());
        }
        Ok(inner.scoped.get(id).cloned())
    }

    async fn publish_scoped_decisions(
        &self,
        generation: i64,
        entries: &[(ID, ScopedEntry)],
    ) -> Result<()> {
        let mut inner = self.inner.write().unwrap();
        if generation != inner.scoped_generation {
            return Err(ScopedError::StaleView.into());
        }
        // Check the entire batch before touching any decision or authority
        // tip. A malformed storage request must not publish a prefix.
        for (id, _) in entries {
            inner
                .entries
                .get(id)
                .ok_or_else(|| BackendError::EntryNotFound { id: id.clone() })?
                .parents()?;
        }
        for (id, decision) in entries {
            inner.publish_scoped(id, decision.clone())?;
        }
        Ok(())
    }

    async fn put_scoped(&self, generation: i64, entry: Entry, decision: ScopedEntry) -> Result<()> {
        entry.validate()?;
        let id = entry.id();
        let mut inner = self.inner.write().unwrap();
        if generation != inner.scoped_generation {
            return Err(ScopedError::StaleView.into());
        }
        storage::put(&mut inner, entry)?;
        inner.publish_scoped(&id, decision)
    }

    async fn reset_local_verification(&self) -> Result<()> {
        let mut inner = self.inner.write().unwrap();
        // Build before mutating labels: a malformed entry must not leave a
        // partially published reset. All entries rejoin the non-Failed set.
        let non_failed = storage::rebuild_all_non_failed(&inner, true)?;
        for status in inner.verification_status.values_mut() {
            *status = VerificationStatus::Unverified;
        }
        // With every status Unverified the retained verified frontier is empty
        // in every tree. Clearing it under the same write lock publishes the
        // reset atomically, so no reader observes a stale retained frontier.
        inner.verified.clear();
        inner.verified_index_parents.clear();
        inner.invalidate_scoped(None);
        inner.non_failed = non_failed;
        // The ordinary clear unlinks a generation for active readers. A reset
        // instead requires exclusive offline ownership and drops all disposable
        // namespaces, including incomplete builds from a prior run.
        inner.store_state_namespaces.retain(|_, namespace| {
            namespace.request.lifecycle == StoreStateLifecycle::Authoritative
        });
        let live_ids: HashSet<String> = inner.store_state_namespaces.keys().cloned().collect();
        self.cache_recency
            .lock()
            .unwrap()
            .retain_existing(&live_ids);
        Ok(())
    }

    /// Unlink every live derived namespace and reclaim the previously
    /// unlinked generation (clear-unlinked and evicted alike).
    ///
    /// Clearing is two-phase because a reader that already resolved a view
    /// keeps reading through it: unlinking removes the namespace from
    /// resolution, so the next miss rebuilds, while the records stay readable
    /// until the following clear reclaims them. Authoritative namespaces are
    /// never selected. Evicted namespaces are already unresolvable, so the
    /// unlink pass leaves their flag alone; the reclaim pass collects them.
    async fn clear_derived_store_state(&self) -> Result<()> {
        let mut inner = self.inner.write().unwrap();
        inner.store_state_namespaces.retain(|_, namespace| {
            !((namespace.unlinked || namespace.evicted)
                && namespace.request.lifecycle == StoreStateLifecycle::Derived)
        });
        for namespace in inner.store_state_namespaces.values_mut() {
            if namespace.ready
                && !namespace.evicted
                && namespace.request.lifecycle == StoreStateLifecycle::Derived
            {
                namespace.unlinked = true;
            }
        }
        Ok(())
    }

    /// Retrieves an entry by its unique content-addressable ID.
    ///
    /// # Arguments
    /// * `id` - The ID of the entry to retrieve.
    ///
    /// # Returns
    /// A `Result` containing the `Entry` if found, or a `DatabaseError::EntryNotFound` otherwise.
    /// Returns an owned copy to support concurrent access with internal synchronization.
    async fn get(&self, id: &ID) -> Result<Entry> {
        #[cfg(feature = "testing")]
        self.entry_loads.fetch_add(1, Ordering::Relaxed);
        #[cfg(test)]
        self.record_read(ReadEvent::Entry(id.clone()));
        let inner = self.inner.read().unwrap();
        storage::get(&inner, id)
    }

    async fn get_bounded(&self, id: &ID, max_bytes: usize) -> Result<(Entry, usize)> {
        let inner = self.inner.read().unwrap();
        let entry = inner
            .entries
            .get(id)
            .ok_or_else(|| BackendError::EntryNotFound { id: id.clone() })?;
        let size = entry
            .bounded_canonical_len(max_bytes)
            .ok_or(BackendError::EntryTooLarge { max_bytes })?;
        Ok((entry.clone(), size))
    }

    /// Gets the verification status of an entry.
    ///
    /// # Arguments
    /// * `id` - The ID of the entry to check.
    ///
    /// # Returns
    /// A `Result` containing the `VerificationStatus` if the entry exists, or a `DatabaseError::VerificationStatusNotFound` otherwise.
    async fn get_verification_status(&self, id: &ID) -> Result<VerificationStatus> {
        #[cfg(test)]
        self.record_read(ReadEvent::Status(id.clone()));
        let inner = self.inner.read().unwrap();
        inner
            .verification_status
            .get(id)
            .copied()
            .ok_or_else(|| BackendError::VerificationStatusNotFound { id: id.clone() }.into())
    }

    async fn put(&self, entry: Entry) -> Result<()> {
        // Validate before acquiring write lock to fail fast
        entry.validate()?;
        let mut inner = self.inner.write().unwrap();
        storage::put(&mut inner, entry)
    }

    /// Updates the verification status of an existing entry.
    ///
    /// This allows the authentication system to mark entries as verified or failed
    /// after they have been stored. Useful for batch verification operations.
    ///
    /// # Arguments
    /// * `id` - The ID of the entry to update
    /// * `verification_status` - The new verification status
    ///
    /// # Returns
    /// A `Result` indicating success or `DatabaseError::EntryNotFound` if the entry doesn't exist.
    async fn update_verification_status(
        &self,
        id: &ID,
        verification_status: VerificationStatus,
    ) -> Result<()> {
        #[cfg(test)]
        self.record_read(ReadEvent::General("update_verification_status"));
        let mut inner = self.inner.write().unwrap();
        let demoted = inner.verification_status.get(id) == Some(&VerificationStatus::Verified)
            && verification_status != VerificationStatus::Verified;
        storage::update_verification_status(&mut inner, id, verification_status)?;
        if demoted {
            let tree = inner.entries[id].root().unwrap_or_else(|| id.clone());
            inner.invalidate_scoped(Some(&tree));
        }
        Ok(())
    }

    /// Gets all entries with a specific verification status.
    ///
    /// This is useful for finding unverified entries that need authentication
    /// or for security audits.
    ///
    /// # Arguments
    /// * `status` - The verification status to filter by
    ///
    /// # Returns
    /// A `Result` containing a vector of entry IDs with the specified status.
    async fn get_entries_by_verification_status(
        &self,
        status: VerificationStatus,
    ) -> Result<Vec<ID>> {
        let inner = self.inner.read().unwrap();
        let ids = inner
            .verification_status
            .iter()
            .filter(|&(_, entry_status)| *entry_status == status)
            .map(|(id, _)| id.clone())
            .collect();
        Ok(ids)
    }

    async fn snapshot(&self, tree: &ID) -> Result<Snapshot> {
        #[cfg(test)]
        self.record_read(ReadEvent::General("snapshot"));
        // Fast path: check cache with read lock
        {
            let inner = self.inner.read().unwrap();
            if let Some(cache) = inner.tips.get(tree) {
                return Ok(Snapshot::new(cache.tree_tips.iter().cloned().collect()));
            }
        }
        // Slow path: compute and cache with write lock
        let mut inner = self.inner.write().unwrap();
        traversal::snapshot(&mut inner, tree).map(Snapshot::new)
    }

    async fn non_failed_snapshot(&self, tree: &ID) -> Result<Snapshot> {
        #[cfg(test)]
        self.record_read(ReadEvent::General("non_failed_snapshot"));
        let inner = self.inner.read().unwrap();
        let snapshot = inner
            .non_failed
            .get(tree)
            .map(|state| Snapshot::new(state.frontier.iter().cloned().collect()))
            .unwrap_or(Snapshot::EMPTY);
        #[cfg(test)]
        if FAIL_NON_FAILED_SNAPSHOT
            .try_with(|observed| observed.set(snapshot.clone()).is_ok())
            .unwrap_or(false)
        {
            return Err(std::io::Error::other("injected selected-frontier read failure").into());
        }
        Ok(snapshot)
    }

    async fn verified_snapshot(&self, tree: &ID) -> Result<Snapshot> {
        #[cfg(test)]
        self.record_read(ReadEvent::General("verified_snapshot"));
        let inner = self.inner.read().unwrap();
        Ok(storage::verified_snapshot(&inner, tree))
    }

    async fn verified_snapshot_bounded(&self, tree: &ID, max_tips: usize) -> Result<Snapshot> {
        let inner = self.inner.read().unwrap();
        if inner
            .verified
            .get(tree)
            .is_some_and(|state| state.frontier.len() > max_tips)
        {
            return Err(BackendError::VerifiedFrontierTooLarge { max_tips }.into());
        }
        Ok(storage::verified_snapshot(&inner, tree))
    }

    async fn verified_index_parents(&self, tree: &ID, id: &ID) -> Result<Option<Vec<ID>>> {
        let inner = self.inner.read().unwrap();
        Ok(storage::verified_entry_in_tree(&inner, tree, id)
            .and_then(|_| inner.verified_index_parents.get(id).cloned()))
    }

    async fn repair_verification(&self, tree: &ID) -> Result<crate::backend::VerificationRepair> {
        let mut inner = self.inner.write().unwrap();
        let result = storage::repair_verification(&mut inner, tree)?;
        if result.demoted > 0 {
            inner.invalidate_scoped(Some(tree));
        }
        Ok(result)
    }

    async fn store_snapshot(&self, tree: &ID, subtree: &str) -> Result<Snapshot> {
        #[cfg(test)]
        self.record_read(ReadEvent::General("store_snapshot"));
        // Fast path: check cache with read lock
        {
            let inner = self.inner.read().unwrap();
            if let Some(cache) = inner.tips.get(tree)
                && let Some(subtree_tips) = cache.subtree_tips.get(subtree)
            {
                return Ok(Snapshot::new(subtree_tips.iter().cloned().collect()));
            }
        }
        // Slow path: compute and cache with write lock
        let mut inner = self.inner.write().unwrap();
        traversal::store_snapshot(&mut inner, tree, subtree).map(Snapshot::new)
    }

    async fn store_snapshot_at(
        &self,
        tree: &ID,
        subtree: &str,
        main_snapshot: &Snapshot,
    ) -> Result<Snapshot> {
        #[cfg(test)]
        self.record_read(ReadEvent::General("store_snapshot_at"));
        let mut inner = self.inner.write().unwrap();
        traversal::store_snapshot_at(&mut inner, tree, subtree, main_snapshot.tips())
            .map(Snapshot::new)
    }

    async fn try_verified_store_boundary(
        &self,
        tree: &ID,
        store: &str,
    ) -> Result<Option<(Snapshot, Snapshot)>> {
        Ok(self.read_verified_store_boundary(tree, store, false))
    }

    async fn try_verified_store_boundary_bounded(
        &self,
        tree: &ID,
        store: &str,
    ) -> Result<Option<(Snapshot, Snapshot)>> {
        Ok(self.read_verified_store_boundary(tree, store, true))
    }

    /// Retrieves the IDs of all top-level root entries stored in the database.
    ///
    /// Top-level roots are entries that are themselves roots of a tree
    /// (i.e., `entry.is_root()` is true) and are not part of a larger tree structure
    /// tracked by the backend. These represent the starting points
    /// of distinct trees managed by the database.
    ///
    /// # Returns
    /// A `Result` containing a vector of top-level root entry IDs or an error.
    async fn all_roots(&self) -> Result<Vec<ID>> {
        let inner = self.inner.read().unwrap();
        let roots: Vec<ID> = inner
            .entries
            .values()
            .filter(|entry| entry.is_root())
            .map(|entry| entry.id())
            .collect();
        Ok(roots)
    }

    async fn find_merge_base(
        &self,
        tree: &ID,
        subtree: &str,
        entry_ids: &[ID],
    ) -> Result<Option<ID>> {
        let inner = self.inner.read().unwrap();
        traversal::find_merge_base(&inner, tree, subtree, entry_ids)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    async fn get_tree(&self, tree: &ID) -> Result<Vec<Entry>> {
        #[cfg(test)]
        self.record_read(ReadEvent::General("get_tree"));
        let inner = self.inner.read().unwrap();
        storage::get_tree(&inner, tree)
    }

    async fn get_store(&self, tree: &ID, subtree: &str) -> Result<Vec<Entry>> {
        #[cfg(test)]
        self.record_read(ReadEvent::General("get_store"));
        let inner = self.inner.read().unwrap();
        storage::get_store(&inner, tree, subtree)
    }

    async fn get_tree_from_tips(&self, tree: &ID, tips: &[ID]) -> Result<Vec<Entry>> {
        #[cfg(test)]
        self.record_read(ReadEvent::General("get_tree_from_tips"));
        let inner = self.inner.read().unwrap();
        storage::get_tree_from_tips(&inner, tree, tips)
    }

    async fn store_at(&self, tree: &ID, subtree: &str, snapshot: &Snapshot) -> Result<Vec<Entry>> {
        #[cfg(test)]
        self.record_read(ReadEvent::General("store_at"));
        #[cfg(feature = "testing")]
        self.store_history_reads.fetch_add(1, Ordering::Relaxed);
        let inner = self.inner.read().unwrap();
        storage::store_at(&inner, tree, subtree, snapshot.tips())
    }

    async fn local_account_record(&self, name: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.inner.read().unwrap().local_accounts.get(name).cloned())
    }

    async fn compare_exchange_local_account_record(
        &self,
        name: &str,
        expected: Option<&[u8]>,
        replacement: &[u8],
    ) -> Result<bool> {
        let mut inner = self.inner.write().unwrap();
        if inner.local_accounts.get(name).map(Vec::as_slice) != expected {
            return Ok(false);
        }
        inner
            .local_accounts
            .insert(name.to_owned(), replacement.to_vec());
        Ok(true)
    }

    async fn local_account_names(&self) -> Result<Vec<String>> {
        Ok(self
            .inner
            .read()
            .unwrap()
            .local_accounts
            .keys()
            .cloned()
            .collect())
    }

    async fn get_instance_metadata(&self) -> Result<Option<InstanceMetadata>> {
        let inner = self.inner.read().unwrap();
        Ok(inner.instance_metadata.clone())
    }

    async fn set_instance_metadata(&self, metadata: &InstanceMetadata) -> Result<()> {
        let mut inner = self.inner.write().unwrap();
        inner.instance_metadata = Some(metadata.clone());
        Ok(())
    }

    async fn get_instance_secrets(&self) -> Result<Option<InstanceSecrets>> {
        let inner = self.inner.read().unwrap();
        Ok(inner.instance_secrets.clone())
    }

    async fn set_instance_secrets(&self, secrets: &InstanceSecrets) -> Result<()> {
        let mut inner = self.inner.write().unwrap();
        inner.instance_secrets = Some(secrets.clone());
        Ok(())
    }

    async fn get_sorted_store_parents(
        &self,
        tree_id: &ID,
        entry_id: &ID,
        subtree: &str,
    ) -> Result<Vec<ID>> {
        let inner = self.inner.read().unwrap();
        traversal::get_sorted_store_parents(&inner, tree_id, entry_id, subtree)
    }

    async fn get_path_from_to(
        &self,
        tree_id: &ID,
        subtree: &str,
        from_id: Option<&ID>,
        to_ids: &[ID],
    ) -> Result<Vec<ID>> {
        let inner = self.inner.read().unwrap();
        traversal::get_path_from_to(&inner, tree_id, subtree, from_id, to_ids)
    }
}

/// A publish carrying a token whose target does not match the namespace it
/// names must never disturb a ready namespace.
///
/// `StagingToken` is `Clone` with crate-visible fields, so a caller can hold
/// a token for one target while naming another namespace (or vice versa).
/// Publishing such a malformed clone either adopts the already-ready winner
/// for the claimed target or fails with the ready namespace re-inserted —
/// the ready snapshot and its records always survive.
#[cfg(test)]
mod store_state_token_tests {
    use std::collections::BTreeMap;

    use super::InMemory;
    use crate::backend::{
        BackendImpl, CacheScope, ProjectionDescriptor, StagingToken, StoreStateLifecycle,
        StoreStateRequest,
    };
    use crate::entry::ID;

    fn request(store: &str) -> StoreStateRequest {
        StoreStateRequest {
            database: ID::from_bytes("db"),
            store: store.to_string(),
            lifecycle: StoreStateLifecycle::Derived,
            scope: CacheScope::Shared,
            projection: ProjectionDescriptor {
                name: "test/opaque".to_string(),
                version: 0,
            },
            source_key: b"snapshot".to_vec(),
        }
    }

    #[tokio::test]
    async fn authoritative_reads_do_not_enter_derived_recency() {
        let backend = InMemory::new();
        let mut target = request("authoritative");
        target.lifecycle = StoreStateLifecycle::Authoritative;
        let token = backend
            .begin_store_state_staging(target.clone())
            .await
            .unwrap();
        let view = backend.publish_store_state(token).await.unwrap();
        assert_eq!(
            backend.resolve_store_state(&target).await.unwrap(),
            Some(view.clone())
        );
        assert_eq!(
            backend
                .store_state_record_get(&view, b"absent")
                .await
                .unwrap(),
            None
        );
        assert!(
            backend
                .store_state_record_scan(&view, &crate::backend::RecordRange::default(), None, 1)
                .await
                .unwrap()
                .records
                .is_empty()
        );
        assert_eq!(
            backend
                .cache_recency
                .lock()
                .unwrap()
                .live_tick(&view.namespace_id),
            None
        );
    }

    #[tokio::test]
    async fn mismatched_target_publish_preserves_ready_namespace() {
        let backend = InMemory::new();

        // Ready namespace for target A.
        let request_a = request("store-a");
        let token_a = backend
            .begin_store_state_staging(request_a.clone())
            .await
            .unwrap();
        backend
            .stage_store_state_records(
                &token_a,
                BTreeMap::from([(b"key".to_vec(), Some(b"value-a".to_vec()))]),
            )
            .await
            .unwrap();
        let view_a = backend.publish_store_state(token_a).await.unwrap();

        // Staging namespace for target B.
        let request_b = request("store-b");
        let token_b = backend
            .begin_store_state_staging(request_b.clone())
            .await
            .unwrap();
        backend
            .stage_store_state_records(
                &token_b,
                BTreeMap::from([(b"key".to_vec(), Some(b"value-b".to_vec()))]),
            )
            .await
            .unwrap();

        // Malformed clone: B's namespace id, A's target. The ready winner for
        // A is untouched; the mismatched clone is refused.
        let bad = StagingToken {
            namespace_id: token_b.namespace_id.clone(),
            target: request_a.clone(),
        };
        assert!(backend.publish_store_state(bad).await.is_err());
        assert_eq!(
            backend
                .store_state_record_get(&view_a, b"key")
                .await
                .unwrap(),
            Some(b"value-a".to_vec())
        );
        assert_eq!(backend.resolve_store_state(&request_b).await.unwrap(), None);

        // Malformed clone: A's (ready) namespace id with a target that
        // resolves nowhere. The publish fails and the ready namespace is
        // re-inserted with its records intact.
        let nowhere = request("store-nowhere");
        let bad_ready = StagingToken {
            namespace_id: view_a.namespace_id.clone(),
            target: nowhere.clone(),
        };
        assert!(backend.publish_store_state(bad_ready).await.is_err());
        assert_eq!(
            backend.resolve_store_state(&request_a).await.unwrap(),
            Some(view_a.clone())
        );
        assert_eq!(
            backend
                .store_state_record_get(&view_a, b"key")
                .await
                .unwrap(),
            Some(b"value-a".to_vec())
        );
        assert_eq!(backend.resolve_store_state(&nowhere).await.unwrap(), None);
    }
}
