//! Scoped verification of locally held, whole Entries. No peer assertion or
//! legacy aggregate status is evidence on this path.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    future::Future,
    sync::{Arc, Mutex, Weak},
};

use serde::{Deserialize, Serialize};

use super::{Database, IN_VERIFY};
use crate::{
    Entry, Error, ID, Instance, Result, Snapshot,
    auth::{
        AuthSettings,
        errors::AuthError,
        validation::{AuthValidator, floors::causal_settings_frontier},
    },
    backend::BackendImpl,
    constants::{INDEX, ROOT, SETTINGS},
    crdt::{CRDT, Codec, Doc, doc::Value},
};

/// Ordinary Store scope at an explicit database cut. An empty endpoint set
/// says nothing about whether other contributions to that Store exist.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub enum Selection {
    All,
    Named(BTreeMap<String, Snapshot>),
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum Need {
    Whole { database: ID, entry: ID },
    Shared { database: ID, entry: ID },
    SettingsPin { entry: ID },
    Store { entry: ID, store: String },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Rejection {
    Frame,
    MainParent(ID),
    SystemEdge { store: String, parent: ID },
    HistoricalAuthority,
    SharedEntry,
    StoreParent(ID),
    OutsideMain(ID),
    StoreHeight(ID),
    NoSuchStore,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Decision {
    Unchecked,
    Pending(Vec<Need>),
    Invalid(Rejection),
    Accepted,
}

impl Decision {
    fn pending(mut needs: Vec<Need>) -> Self {
        needs.sort_unstable();
        needs.dedup();
        Self::Pending(needs)
    }

    fn settled(&self) -> bool {
        matches!(self, Self::Accepted | Self::Invalid(_))
    }
}

/// Aggregate decision for one held Entry, not completeness of any Store view.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EntryVerification {
    Unverified,
    Failed,
    PartiallyVerified,
    Verified,
}

/// Local proof facts about a whole Entry. No record here can stand in for its
/// bytes, and no evidence-only proof profile is supported by this engine.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ScopedEntry {
    pub shared: Decision,
    pub stores: BTreeMap<String, Decision>,
    /// Other Trees whose historical evidence was consulted by this proof.
    pub(crate) sources: BTreeSet<ID>,
}

impl ScopedEntry {
    pub fn verification(&self) -> EntryVerification {
        match self.shared {
            Decision::Accepted if self.stores.values().all(|d| *d == Decision::Accepted) => {
                EntryVerification::Verified
            }
            Decision::Accepted => EntryVerification::PartiallyVerified,
            Decision::Invalid(_) => EntryVerification::Failed,
            _ => EntryVerification::Unverified,
        }
    }

    /// The underlying content and rules are immutable within a trust generation.
    /// A later probe can enrich an earlier one, not withdraw a settled verdict.
    pub(crate) fn extend(&mut self, other: Self) {
        if !self.shared.settled() {
            self.shared = other.shared;
            self.sources = other.sources;
        }
        for (name, decision) in other.stores {
            let old = self.stores.entry(name).or_insert(Decision::Unchecked);
            if !old.settled() && decision != Decision::Unchecked {
                *old = decision;
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum ScopedOutcome {
    Pending,
    InvalidContext,
    RejectedEndpoints,
    /// The selected closures are accepted. Ordinary discovery is not asserted.
    NamedSatisfied,
    /// A complete inventory at this cut, including any rejected contributions.
    FullCutSettled,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ScopedReport {
    pub database: ID,
    pub original: Snapshot,
    pub selection: Selection,
    pub generation: i64,
    pub context: Decision,
    pub outcome: ScopedOutcome,
    pub entries: BTreeMap<ID, ScopedEntry>,
    pub endpoints: BTreeMap<String, BTreeMap<ID, Decision>>,
    /// Relative to the selected closures (Named) or complete known main cut
    /// (All). Diagnostic only when the request did not succeed.
    pub accepted_tips: BTreeMap<String, Snapshot>,
    system_tips: BTreeMap<String, Snapshot>,
}

impl ScopedReport {
    /// Identify this exact local observation, including its trust generation
    /// and verdicts. Compare for equality within this report format, not for
    /// order or freshness. This is not an Entry ID or protocol proof.
    pub fn revision(&self) -> Result<ID> {
        let bytes = serde_json::to_vec(&("eidetica-scoped-report-v1", self))?;
        Ok(ID::from_bytes(bytes))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum ScopedError {
    #[error("Scoped verification is unsupported by this engine")]
    Unsupported,
    #[error("Scoped verification requires a nonempty database cut and ordinary selection")]
    InvalidSelection,
    #[error("This scoped view belongs to an older trust generation")]
    StaleView,
    #[error("The requested scoped view did not settle successfully")]
    UnavailableView,
    #[error("The scoped Entry did not pass complete authoring validation")]
    InvalidWrite,
    #[error("The Store is not selected in this scoped view")]
    UnselectedStore,
}

/// An opaque, exact view of local verification results. It is bound to
/// its originating engine as well as the cut, selection and generation.
#[derive(Clone)]
pub struct ScopedView {
    report: Arc<ScopedReport>,
    engine: Weak<dyn BackendImpl>,
}

impl ScopedView {
    pub fn report(&self) -> &ScopedReport {
        &self.report
    }

    pub async fn store_snapshot(&self, store: &str) -> Result<Snapshot> {
        let engine = self.engine.upgrade().ok_or(ScopedError::StaleView)?;
        if engine.scoped_generation().await? != self.report.generation {
            return Err(ScopedError::StaleView.into());
        }
        if system(store) {
            return Err(ScopedError::UnselectedStore.into());
        }
        self.tips(store)
    }

    pub(crate) fn tips(&self, store: &str) -> Result<Snapshot> {
        if system(store) {
            return Ok(self
                .report
                .system_tips
                .get(store)
                .cloned()
                .unwrap_or_default());
        }
        match self.report.accepted_tips.get(store) {
            Some(tips) => Ok(tips.clone()),
            None if self.report.selection == Selection::All => Ok(Snapshot::EMPTY),
            None => Err(ScopedError::UnselectedStore.into()),
        }
    }

    pub(crate) async fn check(&self, db: &Database) -> Result<()> {
        let engine = db
            .instance()?
            .require_local_engine()
            .map_err(|_| ScopedError::Unsupported)?;
        if db.root_id() != &self.report.database
            || !self.engine.ptr_eq(&Arc::downgrade(&engine))
            || engine.scoped_generation().await? != self.report.generation
        {
            return Err(ScopedError::StaleView.into());
        }
        Ok(())
    }
}

/// A scoped watch either follows the locally held main tips or pins an exact
/// cut. In both cases the named Store endpoints themselves stay fixed.
#[derive(Clone, Debug)]
pub enum WatchTarget {
    Fixed(Snapshot),
    FollowingLocal,
}

/// Dropping the watch unregisters it, including in-flight application work.
#[must_use = "dropping the scoped watch cancels it"]
pub struct ScopedWatch(tokio::task::AbortHandle);

impl Drop for ScopedWatch {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Verified facts already established by this pass take precedence over
/// persisted results. A proof in a different database can only use facts
/// committed by a separate pass in the same trust generation.
#[derive(Clone, Copy)]
pub(crate) struct ScopedEvidence<'a> {
    generation: i64,
    staged: Option<&'a BTreeMap<ID, ScopedEntry>>,
    sources: Option<(&'a ID, &'a Mutex<BTreeSet<ID>>)>,
}

impl ScopedEvidence<'_> {
    // Only the *live* authority merge may rely on existing legacy trust.
    // An exact scoped historical verification must independently prove the
    // signed Entry/Settings facts, regardless of old aggregate labels.
    pub(crate) fn allows_legacy(self) -> bool {
        self.staged.is_none()
    }

    pub(crate) async fn shared(
        self,
        backend: &dyn BackendImpl,
        tree: &ID,
        id: &ID,
    ) -> Result<Option<Decision>> {
        if let Some((target, sources)) = self.sources
            && target != tree
        {
            sources.lock().unwrap().insert(tree.clone());
        }
        if let Some(decision) = self.staged.and_then(|facts| facts.get(id)) {
            return Ok(Some(decision.shared.clone()));
        }
        Ok(backend
            .scoped_decision(id, self.generation)
            .await?
            .map(|d| d.shared))
    }
}

/// Both accepted frontiers only advance between trust invalidations. Recheck
/// every capture after the last hop to establish a common observation point.
pub(crate) struct LiveRevision {
    tree: ID,
    legacy: Snapshot,
    shared: Snapshot,
    generation: i64,
    uses_legacy_proof: bool,
}

impl LiveRevision {
    fn evidence(&self) -> ScopedEvidence<'static> {
        ScopedEvidence {
            generation: self.generation,
            staged: None,
            sources: None,
        }
    }

    pub(crate) async fn check(&self, engine: &dyn BackendImpl) -> Result<()> {
        // An empty shared frontier can also mean genesis was checked but
        // rejected or is awaiting proof. It is not then a legacy-only Tree.
        if self.shared.is_empty()
            && engine
                .scoped_decision(&self.tree, self.generation)
                .await?
                .is_some()
        {
            return Err(ScopedError::UnavailableView.into());
        }
        // Pending or rejected decisions in the legacy-only suffix need not
        // advance either frontier. Recheck that proof after the last hop.
        if self.uses_legacy_proof {
            crate::auth::validation::floors::DerivedFloors::proof_on_with(
                engine,
                &self.tree,
                &self.legacy,
                Some(self.evidence()),
            )
            .await?;
        }
        if engine.verified_snapshot(&self.tree).await? != self.legacy
            || engine
                .scoped_shared_snapshot(&self.tree, self.generation)
                .await?
                != self.shared
        {
            return Err(ScopedError::StaleView.into());
        }
        Ok(())
    }
}

pub(crate) struct LiveSettings {
    pub(super) auth: AuthSettings,
    pub(super) revision: Option<LiveRevision>,
}

impl std::ops::Deref for LiveSettings {
    type Target = AuthSettings;
    fn deref(&self) -> &AuthSettings {
        &self.auth
    }
}

impl LiveSettings {
    pub(crate) async fn resolve(
        &self,
        key: &crate::auth::crypto::PublicKey,
        identity: &crate::auth::SigKey,
        instance: &Instance,
    ) -> Result<crate::auth::types::Permission> {
        let permission = crate::auth::validation::permissions::resolve_identity_permission(
            key,
            identity,
            &self.auth,
            Some(instance),
        )
        .await?;
        if let Some(revision) = &self.revision {
            revision
                .check(instance.require_local_engine()?.as_ref())
                .await?;
        }
        Ok(permission)
    }
}

/// Current accepted authority may include a mixed Settings Entry that cannot
/// be a legacy data tip. Merge the two accepted cuts, not an arbitrary caller
/// scope and not the raw tip set. Legacy read/sync selection is unchanged.
pub(crate) async fn live_boundary(
    engine: &dyn BackendImpl,
    database: &ID,
    legacy: &Snapshot,
) -> Result<(
    Snapshot,
    Option<ScopedEvidence<'static>>,
    Option<LiveRevision>,
)> {
    let generation = match engine.scoped_generation().await {
        Ok(generation) => generation,
        Err(Error::Scoped(ScopedError::Unsupported)) => return Ok((legacy.clone(), None, None)),
        Err(e) => return Err(e),
    };
    // Publication discharges each exact obligation atomically with its
    // accepted proof. Read debt first: if a concurrent rebuild discharges
    // the last one, the following frontier must include that publication.
    if !engine
        .scoped_required_snapshot(database, generation)
        .await?
        .is_empty()
    {
        return Err(ScopedError::UnavailableView.into());
    }
    let shared = engine.scoped_shared_snapshot(database, generation).await?;
    let mut revision = LiveRevision {
        uses_legacy_proof: false,
        tree: database.clone(),
        legacy: legacy.clone(),
        shared,
        generation,
    };
    if revision.shared.is_empty() {
        return Ok((legacy.clone(), None, Some(revision)));
    }
    // Only main reachability can retire an observed authority tip. A shared
    // tip may be newer than the legacy cut, or older than a newly verified
    // legacy head; remove redundancy in both directions.
    let mut tips = legacy.tips().to_vec();
    for id in &revision.shared {
        match engine
            .check_targets_reachable_from(database, &tips, std::slice::from_ref(id))
            .await?
        {
            crate::backend::Reachability::Reachable => continue,
            crate::backend::Reachability::Unreachable => {}
            crate::backend::Reachability::Indeterminate { .. } => {
                return Err(ScopedError::UnavailableView.into());
            }
        }
        let mut remaining = Vec::new();
        for old in tips {
            match engine
                .check_targets_reachable_from(
                    database,
                    std::slice::from_ref(id),
                    std::slice::from_ref(&old),
                )
                .await?
            {
                crate::backend::Reachability::Reachable => {}
                crate::backend::Reachability::Unreachable => remaining.push(old),
                crate::backend::Reachability::Indeterminate { .. } => {
                    return Err(ScopedError::UnavailableView.into());
                }
            }
        }
        remaining.push(id.clone());
        tips = remaining;
    }
    let cut = Snapshot::from(tips);
    revision.uses_legacy_proof = cut != revision.shared;
    Ok((cut, Some(revision.evidence()), Some(revision)))
}

fn system(store: &str) -> bool {
    matches!(store, ROOT | SETTINGS | INDEX)
}

pub(crate) fn in_database(entry: &Entry, database: &ID) -> bool {
    if entry.id_ref() == database {
        entry.is_root()
    } else {
        entry.root().as_ref() == Some(database)
    }
}

/// Materialize the native Settings codec, but do not turn malformed or
/// tombstoned auth configuration into an unsigned database.
pub(crate) fn strict_settings(entries: &[Entry]) -> Result<AuthSettings> {
    let mut entries: Vec<_> = entries.iter().filter(|e| e.in_subtree(SETTINGS)).collect();
    entries.sort_by_key(|e| (e.height(), e.id_ref()));
    let mut settings = Doc::default();
    for entry in entries {
        if let Ok(data) = entry.data(SETTINGS) {
            settings = settings.merge(&Doc::decode(data)?)?;
        }
    }
    match settings.get("auth") {
        Some(Value::Doc(auth)) => {
            let auth = AuthSettings::from(auth.clone());
            auth.validate_scoped_policy()?;
            Ok(auth)
        }
        None if !settings.is_tombstone("auth") => Ok(AuthSettings::new()),
        _ => Err(AuthError::InvalidAuthConfiguration {
            reason: "invalid auth state at scoped Settings cut".into(),
        }
        .into()),
    }
}

#[derive(Default)]
struct History {
    entries: HashMap<ID, Entry>,
    missing: HashSet<ID>,
    foreign: HashSet<ID>,
    order: Vec<ID>,
}

impl History {
    async fn load(engine: &dyn BackendImpl, database: &ID, original: &Snapshot) -> Result<Self> {
        let mut result = Self::default();
        let mut visited = HashSet::new();
        let mut stack: Vec<_> = original.iter().cloned().map(|id| (id, false)).collect();
        while let Some((id, ready)) = stack.pop() {
            if ready {
                result.order.push(id);
            } else if visited.insert(id.clone()) {
                match engine.get(&id).await {
                    Ok(e) if e.id_ref() == &id && in_database(&e, database) => {
                        let parents = e.parents()?;
                        stack.push((id.clone(), true));
                        stack.extend(parents.into_iter().map(|p| (p, false)));
                        result.entries.insert(id, e);
                    }
                    Ok(_) => {
                        result.foreign.insert(id);
                    }
                    Err(e) if e.is_not_found() => {
                        result.missing.insert(id);
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(result)
    }

    fn past(&self, parents: &[ID]) -> HashSet<ID> {
        let mut seen = HashSet::new();
        let mut stack = parents.to_vec();
        while let Some(id) = stack.pop() {
            if seen.insert(id.clone())
                && let Some(entry) = self.entries.get(&id)
            {
                // The load already checked parent decoding.
                stack.extend(entry.parents().expect("loaded ancestry"));
            }
        }
        seen
    }

    async fn edge(
        &self,
        engine: &dyn BackendImpl,
        database: &ID,
        child: &Entry,
        parent: &ID,
        store: &str,
        past: &HashSet<ID>,
    ) -> Result<Decision> {
        // No Store edge proves its own membership. A complete main walk
        // excludes even a missing referenced CID outside the cut.
        let inside = past.contains(parent);
        if !inside && self.missing.is_disjoint(past) {
            return Ok(Decision::Invalid(Rejection::OutsideMain(parent.clone())));
        }
        let fetched;
        let node = if let Some(node) = self.entries.get(parent) {
            node
        } else {
            let missing = || {
                Decision::pending(vec![Need::Whole {
                    database: database.clone(),
                    entry: parent.clone(),
                }])
            };
            // A parent arriving after the main walk cannot contribute facts
            // until the next walk. Re-fetching it here would drop its Whole
            // need from just the Store edge and emit a spurious watch revision.
            if self.missing.contains(parent) {
                return Ok(missing());
            }
            fetched = match engine.get(parent).await {
                Ok(e) => e,
                Err(e) if e.is_not_found() => return Ok(missing()),
                Err(e) => return Err(e),
            };
            &fetched
        };
        if !in_database(node, database) || !node.in_subtree(store) {
            return Ok(Decision::Invalid(Rejection::StoreParent(parent.clone())));
        }
        if child.subtree_height(store)? <= node.subtree_height(store)? {
            return Ok(Decision::Invalid(Rejection::StoreHeight(parent.clone())));
        }
        if !inside {
            return Ok(Decision::pending(
                self.missing
                    .intersection(past)
                    .map(|id| Need::Whole {
                        database: database.clone(),
                        entry: id.clone(),
                    })
                    .collect(),
            ));
        }
        Ok(Decision::Accepted)
    }

    fn requested(&self, selection: &Selection) -> Result<BTreeMap<String, HashSet<ID>>> {
        let mut stores = BTreeMap::<String, HashSet<ID>>::new();
        match selection {
            Selection::All => {
                for (id, entry) in &self.entries {
                    for name in entry.subtrees().into_iter().filter(|s| !system(s)) {
                        stores.entry(name).or_default().insert(id.clone());
                    }
                }
            }
            Selection::Named(names) => {
                for (name, tips) in names {
                    let members = stores.entry(name.clone()).or_default();
                    let mut stack = tips.tips().to_vec();
                    while let Some(id) = stack.pop() {
                        let Some(entry) = self.entries.get(&id).filter(|e| e.in_subtree(name))
                        else {
                            continue;
                        };
                        if members.insert(id) {
                            // A rejected cross-cut edge must not import an otherwise
                            // valid sibling even into this request's diagnostic tips.
                            let past = self.past(&entry.parents()?);
                            stack.extend(
                                entry
                                    .subtree_parents(name)?
                                    .into_iter()
                                    .filter(|p| past.contains(p)),
                            );
                        }
                    }
                }
            }
        }
        Ok(stores)
    }
}

impl Database {
    /// Open a usable scope; never replace rejected named endpoints with older tips.
    pub async fn snapshot_scoped(
        &self,
        original: &Snapshot,
        selection: Selection,
    ) -> Result<ScopedView> {
        let report = self.verify_scoped(original, selection).await?;
        if !matches!(
            report.outcome,
            ScopedOutcome::NamedSatisfied | ScopedOutcome::FullCutSettled
        ) {
            return Err(ScopedError::UnavailableView.into());
        }
        let engine = self.instance()?.require_local_engine()?;
        Ok(ScopedView {
            report: Arc::new(report),
            engine: Arc::downgrade(&engine),
        })
    }

    /// Initialize a transaction at an existing scoped view. This pins selected
    /// Store parents as well as the shared Settings and registry cut. A scoped
    /// view does not itself grant signing authority.
    pub async fn transaction_scoped(&self, view: &ScopedView) -> Result<crate::Transaction> {
        view.check(self).await?;
        let mut tx = self.new_transaction_at(&view.report.original).await?;
        tx.bind_scope(view.clone());
        Ok(tx)
    }

    pub(crate) async fn commit_scoped_entry(&self, view: &ScopedView, entry: Entry) -> Result<ID> {
        let instance = self.instance()?;
        let engine = instance.require_local_engine()?;
        let guard = instance.tree_lock(self.root_id()).lock_owned().await;
        view.check(self).await?;
        let parents = entry.parents()?;
        if Snapshot::from(&parents) != view.report.original || entry.is_root() {
            return Err(ScopedError::InvalidWrite.into());
        }
        let history = History::load(&*engine, self.root_id(), &view.report.original).await?;
        let past = history.past(&parents);
        let sources = Mutex::default();
        let evidence = ScopedEvidence {
            sources: Some((self.root_id(), &sources)),
            generation: view.report.generation,
            staged: Some(&view.report.entries),
        };
        let decision = IN_VERIFY
            .scope(
                true,
                shared(
                    &instance,
                    &*engine,
                    self.root_id(),
                    &history,
                    &entry,
                    &parents,
                    &past,
                    evidence,
                ),
            )
            .await?;
        if decision != Decision::Accepted {
            return Err(ScopedError::InvalidWrite.into());
        }
        let mut facts = ScopedEntry {
            shared: decision,
            sources: sources.into_inner().unwrap(),
            stores: BTreeMap::new(),
        };
        for name in entry.subtrees() {
            // Scoped authoring is ordinary data only. In particular, neither
            // a settings write nor a caller-staged registry write may bypass
            // the separate system-transaction contract.
            if system(&name) || Snapshot::from(entry.subtree_parents(&name)?) != view.tips(&name)? {
                return Err(ScopedError::InvalidWrite.into());
            }
            let decision = store(
                &*engine,
                self.root_id(),
                &history,
                &entry,
                &name,
                &past,
                &facts.shared,
                &view.report.entries,
            )
            .await?;
            if decision != Decision::Accepted {
                return Err(ScopedError::InvalidWrite.into());
            }
            facts.stores.insert(name, decision);
        }
        let id = entry.id();
        engine
            .put_scoped(view.report.generation, entry, facts)
            .await?;
        instance
            .publish_write(guard, self.root_id(), super::WriteSource::Local, false)
            .await?;
        Ok(id)
    }

    /// Report the initial scoped state and then the latest distinct scoped
    /// state. A fixed cut can become ready after evidence arrives without its
    /// main tips changing. User work runs outside validation and write locks.
    pub async fn on_write_scoped<F, Fut>(
        &self,
        target: WatchTarget,
        selection: Selection,
        callback: F,
    ) -> Result<ScopedWatch>
    where
        F: Fn(&ScopedReport, &Database) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<()>> + Send + 'static,
    {
        let instance = self.instance()?;
        instance
            .require_local_engine()
            .map_err(|_| ScopedError::Unsupported)?;
        let mut changes = instance.scoped_changes();
        let mut db = self.clone();
        db.key = None;
        db.local_account = None;
        let first = db.watch_report(&target, selection.clone()).await?;
        let callback = Arc::new(callback);
        Ok(ScopedWatch(tokio::spawn(async move {
            let mut last = first;
            let mut calls = tokio::task::JoinSet::new();
            loop {
                let cb = callback.clone();
                let readonly = db.clone();
                let report = last.clone();
                calls.spawn(async move { cb(&report, &readonly).await });
                if let result @ (Some(Ok(Err(_))) | Some(Err(_))) = calls.join_next().await {
                    tracing::error!(database = %db.root_id(), ?result, "Scoped callback failed");
                }
                loop {
                    if changes.changed().await.is_err() { return; }
                    match db.watch_report(&target, selection.clone()).await {
                        Ok(next) if next == last => {},
                        Ok(next) => { last = next; break; },
                        Err(error) => tracing::error!(database = %db.root_id(), %error, "Scoped watch observation failed"),
                    }
                }
            }
        }).abort_handle()))
    }

    async fn watch_report(
        &self,
        target: &WatchTarget,
        selection: Selection,
    ) -> Result<ScopedReport> {
        let cut = match target {
            WatchTarget::Fixed(cut) => cut.clone(),
            WatchTarget::FollowingLocal => self.ops().snapshot(self.root_id()).await?,
        };
        self.verify_scoped(&cut, selection).await
    }

    /// Verify an exact cut against local whole Entries. This does not fetch
    /// evidence, fall back to a different cut, or promote the legacy prefix.
    pub async fn verify_scoped(
        &self,
        original: &Snapshot,
        selection: Selection,
    ) -> Result<ScopedReport> {
        if original.is_empty()
            || matches!(&selection, Selection::Named(names) if names.is_empty()
            || names.keys().any(|s| s.is_empty() || system(s)))
        {
            return Err(ScopedError::InvalidSelection.into());
        }
        let instance = self.instance()?;
        let engine = instance
            .require_local_engine()
            .map_err(|_| ScopedError::Unsupported)?;
        let lock = instance.tree_lock(self.root_id());
        let _guard = lock.lock().await;
        IN_VERIFY
            .scope(true, async {
                let generation = engine.scoped_generation().await?;
                let history = History::load(&*engine, self.root_id(), original).await?;
                let requested = history.requested(&selection)?;
                let mut entries = BTreeMap::new();
                let mut updates = Vec::new();
                for id in &history.order {
                    let entry = &history.entries[id];
                    let parents = entry.parents()?;
                    let names = entry.subtrees();
                    let mut facts = engine
                        .scoped_decision(id, generation)
                        .await?
                        .unwrap_or_else(|| ScopedEntry {
                            shared: Decision::Unchecked,
                            sources: BTreeSet::new(),
                            stores: names
                                .iter()
                                .map(|name| (name.clone(), Decision::Unchecked))
                                .collect(),
                        });
                    let before = facts.clone();
                    if facts.shared.settled()
                        && names.iter().all(|name| {
                            facts.stores[name].settled()
                                || (!system(name)
                                    && !requested.get(name).is_some_and(|nodes| nodes.contains(id)))
                        })
                    {
                        entries.insert(id.clone(), facts);
                        continue;
                    }
                    let past = history.past(&parents);
                    if !facts.shared.settled() {
                        let sources = Mutex::default();
                        let evidence = ScopedEvidence {
                            sources: Some((self.root_id(), &sources)),
                            generation,
                            staged: Some(&entries),
                        };
                        facts.shared = shared(
                            &instance,
                            &*engine,
                            self.root_id(),
                            &history,
                            entry,
                            &parents,
                            &past,
                            evidence,
                        )
                        .await?;
                        facts.sources = sources.into_inner().unwrap();
                    }
                    for name in &names {
                        if facts.stores[name].settled() {
                            continue;
                        }
                        let decision = if system(name) {
                            facts.shared.clone()
                        } else if requested.get(name).is_some_and(|nodes| nodes.contains(id)) {
                            store(
                                &*engine,
                                self.root_id(),
                                &history,
                                entry,
                                name,
                                &past,
                                &facts.shared,
                                &entries,
                            )
                            .await?
                        } else {
                            continue;
                        };
                        facts.stores.insert(name.clone(), decision);
                    }
                    if before != facts {
                        updates.push((id.clone(), facts.clone()));
                    }
                    entries.insert(id.clone(), facts);
                }
                let context = context(self.root_id(), original, &history, &entries);
                let endpoints = endpoint_decisions(self.root_id(), &history, &selection, &entries);
                let accepted_tips = frontier(&history, &entries, requested)?;
                let mut system_members = BTreeMap::<String, HashSet<ID>>::new();
                for (id, entry) in &history.entries {
                    for name in entry.subtrees().into_iter().filter(|name| system(name)) {
                        system_members.entry(name).or_default().insert(id.clone());
                    }
                }
                let system_tips = frontier(&history, &entries, system_members)?;
                let outcome = outcome(&selection, &context, &entries, &endpoints);
                if !updates.is_empty() {
                    engine
                        .publish_scoped_decisions(generation, &updates)
                        .await?;
                    instance.publish_scoped_change();
                } else if engine.scoped_generation().await? != generation {
                    return Err(ScopedError::StaleView.into());
                }
                Ok(ScopedReport {
                    database: self.root_id().clone(),
                    original: original.clone(),
                    selection,
                    generation,
                    context,
                    outcome,
                    entries,
                    endpoints,
                    accepted_tips,
                    system_tips,
                })
            })
            .await
    }
}

#[allow(clippy::too_many_arguments)]
async fn shared(
    instance: &Instance,
    engine: &dyn BackendImpl,
    database: &ID,
    history: &History,
    entry: &Entry,
    parents: &[ID],
    past: &HashSet<ID>,
    evidence: ScopedEvidence<'_>,
) -> Result<Decision> {
    let names = entry.subtrees();
    if entry.validate().is_err() || names.iter().collect::<HashSet<_>>().len() != names.len() {
        return Ok(Decision::Invalid(Rejection::Frame));
    }
    let mut needs = Vec::new();
    for parent in parents {
        if history.foreign.contains(parent)
            || history
                .entries
                .get(parent)
                .is_some_and(|e| e.height() >= entry.height())
            || evidence
                .staged
                .and_then(|facts| facts.get(parent))
                .is_some_and(|p| matches!(p.shared, Decision::Invalid(_)))
        {
            return Ok(Decision::Invalid(Rejection::MainParent(parent.clone())));
        }
        match evidence
            .staged
            .and_then(|facts| facts.get(parent))
            .map(|p| &p.shared)
        {
            Some(Decision::Accepted) => {}
            _ => needs.push(if history.missing.contains(parent) {
                Need::Whole {
                    database: database.clone(),
                    entry: parent.clone(),
                }
            } else {
                Need::Shared {
                    database: database.clone(),
                    entry: parent.clone(),
                }
            }),
        }
    }
    for name in names.iter().filter(|s| system(s)) {
        if name == SETTINGS && entry.subtree_height(name)? != entry.height() {
            return Ok(Decision::Invalid(Rejection::HistoricalAuthority));
        }
        for parent in entry.subtree_parents(name)? {
            match history
                .edge(engine, database, entry, &parent, name, past)
                .await?
            {
                Decision::Invalid(_) => {
                    return Ok(Decision::Invalid(Rejection::SystemEdge {
                        store: name.clone(),
                        parent,
                    }));
                }
                Decision::Pending(edge_needs) => needs.extend(edge_needs),
                _ => {}
            }
        }
    }
    if entry.auth().malformed_reason().is_some() {
        return Ok(Decision::Invalid(Rejection::HistoricalAuthority));
    }
    let pin = match entry.metadata() {
        Some(raw) => match serde_json::from_slice::<crate::transaction::EntryMetadata>(raw) {
            Ok(md) => Some(md.settings_snapshot),
            Err(_) => {
                needs.push(Need::SettingsPin { entry: entry.id() });
                None
            }
        },
        None => Some(Snapshot::EMPTY),
    };
    let writes_settings = entry.in_subtree(SETTINGS);
    let settings_parents = writes_settings
        .then(|| entry.subtree_parents(SETTINGS).map(Snapshot::from))
        .transpose()?;
    if !needs.is_empty() {
        // More main ancestry may replace a known Settings tip but cannot make
        // the frontier empty. An unrelated missing branch cannot repair this.
        if (pin.as_ref().is_some_and(Snapshot::is_empty)
            || settings_parents.as_ref().is_some_and(Snapshot::is_empty))
            && past.iter().any(|id| {
                history
                    .entries
                    .get(id)
                    .is_some_and(|e| e.in_subtree(SETTINGS))
                    && evidence
                        .staged
                        .and_then(|entries| entries.get(id))
                        .is_some_and(|fact| fact.shared == Decision::Accepted)
            })
        {
            return Ok(Decision::Invalid(Rejection::HistoricalAuthority));
        }
        return Ok(Decision::pending(needs));
    }
    let ancestry = history
        .order
        .iter()
        .filter(|id| past.contains(*id))
        .map(|id| &history.entries[id]);
    let expected = causal_settings_frontier(ancestry, parents)?;
    if pin.as_ref() != Some(&expected) || settings_parents.as_ref().is_some_and(|p| p != &expected)
    {
        return Ok(Decision::Invalid(Rejection::HistoricalAuthority));
    }
    let mut settings = engine.store_at(database, SETTINGS, &expected).await?;
    if entry.is_root() && writes_settings {
        settings.push(entry.clone());
    }
    let Some(auth) = checked_settings(&settings)? else {
        return Ok(Decision::Invalid(Rejection::HistoricalAuthority));
    };
    if writes_settings && !entry.is_root() {
        settings.push(entry.clone());
        if checked_settings(&settings)?.is_none() {
            return Ok(Decision::Invalid(Rejection::HistoricalAuthority));
        }
    }
    let check = AuthValidator::new()
        .validate_entry_with_evidence(entry, &auth, Some(instance), Some(evidence))
        .await;
    match check {
        Ok(true) => Ok(Decision::Accepted),
        Ok(false) => Ok(Decision::Invalid(Rejection::HistoricalAuthority)),
        Err(Error::Auth(e)) => match *e {
            AuthError::DelegatedTreeUnsynced { tree_id, missing } => Ok(Decision::pending(
                missing
                    .into_iter()
                    .map(|entry| Need::Shared {
                        database: tree_id.clone(),
                        entry,
                    })
                    .collect(),
            )),
            other => Err(other.into()),
        },
        Err(e) => Err(e),
    }
}

fn checked_settings(entries: &[Entry]) -> Result<Option<AuthSettings>> {
    match strict_settings(entries) {
        Ok(auth) => Ok(Some(auth)),
        Err(Error::CRDT(_) | Error::Serialize(_) | Error::Auth(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

#[allow(clippy::too_many_arguments)]
async fn store(
    engine: &dyn BackendImpl,
    database: &ID,
    history: &History,
    entry: &Entry,
    name: &str,
    past: &HashSet<ID>,
    shared: &Decision,
    facts: &BTreeMap<ID, ScopedEntry>,
) -> Result<Decision> {
    if matches!(shared, Decision::Invalid(_)) {
        return Ok(Decision::Invalid(Rejection::SharedEntry));
    }
    let mut needs = Vec::new();
    for parent in entry.subtree_parents(name)? {
        match history
            .edge(engine, database, entry, &parent, name, past)
            .await?
        {
            invalid @ Decision::Invalid(_) => return Ok(invalid),
            Decision::Pending(edge_needs) => needs.extend(edge_needs),
            _ => {}
        }
        match facts.get(&parent).and_then(|f| f.stores.get(name)) {
            Some(Decision::Accepted) => {}
            Some(Decision::Invalid(_)) => {
                return Ok(Decision::Invalid(Rejection::StoreParent(parent)));
            }
            _ => needs.push(Need::Store {
                entry: parent,
                store: name.to_owned(),
            }),
        }
    }
    if shared != &Decision::Accepted {
        needs.push(Need::Shared {
            database: database.clone(),
            entry: entry.id(),
        });
    }
    if needs.is_empty() {
        Ok(Decision::Accepted)
    } else {
        Ok(Decision::pending(needs))
    }
}

fn context(
    database: &ID,
    original: &Snapshot,
    history: &History,
    facts: &BTreeMap<ID, ScopedEntry>,
) -> Decision {
    let mut needs = Vec::new();
    for id in original {
        if history.foreign.contains(id)
            || facts
                .get(id)
                .is_some_and(|f| matches!(f.shared, Decision::Invalid(_)))
        {
            return Decision::Invalid(Rejection::MainParent(id.clone()));
        }
        match facts.get(id).map(|f| &f.shared) {
            Some(Decision::Accepted) => {}
            Some(_) => needs.push(Need::Shared {
                database: database.clone(),
                entry: id.clone(),
            }),
            None => needs.push(Need::Whole {
                database: database.clone(),
                entry: id.clone(),
            }),
        }
    }
    if needs.is_empty() {
        Decision::Accepted
    } else {
        Decision::pending(needs)
    }
}

fn endpoint_decisions(
    database: &ID,
    history: &History,
    selection: &Selection,
    facts: &BTreeMap<ID, ScopedEntry>,
) -> BTreeMap<String, BTreeMap<ID, Decision>> {
    let Selection::Named(names) = selection else {
        return BTreeMap::new();
    };
    names
        .iter()
        .map(|(name, tips)| {
            (
                name.clone(),
                tips.iter()
                    .map(|id| {
                        let decision = if let Some(fact) = facts.get(id) {
                            fact.stores
                                .get(name)
                                .cloned()
                                .unwrap_or(Decision::Invalid(Rejection::NoSuchStore))
                        } else if history.foreign.contains(id) || history.missing.is_empty() {
                            Decision::Invalid(Rejection::OutsideMain(id.clone()))
                        } else {
                            Decision::pending(vec![Need::Whole {
                                database: database.clone(),
                                entry: id.clone(),
                            }])
                        };
                        (id.clone(), decision)
                    })
                    .collect(),
            )
        })
        .collect()
}

fn frontier(
    history: &History,
    facts: &BTreeMap<ID, ScopedEntry>,
    requested: BTreeMap<String, HashSet<ID>>,
) -> Result<BTreeMap<String, Snapshot>> {
    requested
        .into_iter()
        .map(|(name, nodes)| {
            let mut accepted = BTreeSet::new();
            let mut consumed = HashSet::new();
            for id in nodes {
                if facts[&id].stores[&name] == Decision::Accepted {
                    consumed.extend(history.entries[&id].subtree_parents(&name)?);
                    accepted.insert(id);
                }
            }
            accepted.retain(|id| !consumed.contains(id));
            Ok((name, Snapshot::new(accepted.into_iter().collect())))
        })
        .collect()
}

fn outcome(
    selection: &Selection,
    context: &Decision,
    entries: &BTreeMap<ID, ScopedEntry>,
    endpoints: &BTreeMap<String, BTreeMap<ID, Decision>>,
) -> ScopedOutcome {
    match context {
        Decision::Invalid(_) => return ScopedOutcome::InvalidContext,
        Decision::Accepted => {}
        _ => return ScopedOutcome::Pending,
    }
    match selection {
        Selection::All
            if entries
                .values()
                .all(|e| e.stores.values().all(Decision::settled)) =>
        {
            ScopedOutcome::FullCutSettled
        }
        Selection::Named(_)
            if endpoints
                .values()
                .flat_map(|s| s.values())
                .any(|d| matches!(d, Decision::Invalid(_))) =>
        {
            ScopedOutcome::RejectedEndpoints
        }
        Selection::Named(_)
            if endpoints
                .values()
                .flat_map(|s| s.values())
                .all(|d| *d == Decision::Accepted) =>
        {
            ScopedOutcome::NamedSatisfied
        }
        _ => ScopedOutcome::Pending,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::database::InMemory;

    #[tokio::test]
    async fn scoped_edge_keeps_missing_main_parent_until_next_walk() {
        let engine = InMemory::new();
        let parent = Entry::root_builder()
            .set_subtree_data("data", b"a")
            .build()
            .unwrap();
        let id = parent.id();
        let child = Entry::builder(id.clone())
            .add_parent(id.clone())
            .set_height(1)
            .set_subtree_data("data", b"b")
            .set_subtree_parents("data", vec![id.clone()])
            .build()
            .unwrap();
        let cut = Snapshot::from([child.id()]);
        engine.put(child.clone()).await.unwrap();
        let history = History::load(&engine, &id, &cut).await.unwrap();
        let past = history.past(&child.parents().unwrap());
        let missing = Decision::Pending(vec![Need::Whole {
            database: id.clone(),
            entry: id.clone(),
        }]);
        // Ingestion races the Store check after the main walk missed the parent.
        engine.put(parent).await.unwrap();
        assert_eq!(
            history
                .edge(&engine, &id, &child, &id, "data", &past)
                .await
                .unwrap(),
            missing
        );
        let retry = History::load(&engine, &id, &cut).await.unwrap();
        assert_eq!(
            retry
                .edge(&engine, &id, &child, &id, "data", &past)
                .await
                .unwrap(),
            Decision::Accepted
        );
    }
}
