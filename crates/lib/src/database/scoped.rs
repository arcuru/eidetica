//! Scoped verification of locally held, whole Entries. No peer assertion or
//! legacy aggregate status is evidence on this path.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    future::Future,
    sync::{Arc, Mutex, OnceLock, Weak},
    time::Duration,
};

use serde::{Deserialize, Serialize};

use super::{Database, IN_VERIFY};
use crate::{
    Entry, Error, ID, Instance, Result, Snapshot,
    auth::{AuthSettings, errors::AuthError, validation::AuthValidator},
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

impl Need {
    pub(crate) fn delegated(error: AuthError) -> Result<Vec<Self>> {
        let AuthError::DelegatedTreeUnsynced { tree_id, missing } = error else {
            return Err(error.into());
        };
        Ok(missing
            .into_iter()
            .map(|entry| Self::Shared {
                database: tree_id.clone(),
                entry,
            })
            .collect())
    }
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
    pub(crate) fn pending(mut needs: Vec<Need>) -> Self {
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
    #[error("The accepted frontier changed during live authorization")]
    LiveFrontierChanged(i64),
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
    pub(crate) pass: Option<&'a ProofPass>,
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

#[cfg(test)]
tokio::task_local! {
    pub(crate) static LIVE_CHECK: tokio::sync::mpsc::UnboundedSender<tokio::sync::oneshot::Sender<()>>;
}

/// Both accepted frontiers only advance between trust invalidations. Recheck
/// every capture after the last hop to establish a common observation point.
pub(crate) struct LiveRevision {
    tree: ID,
    legacy: Snapshot,
    shared: Snapshot,
    generation: i64,
    // Immutable membership only; never retain a mutable verification verdict.
    legacy_suffix: Vec<ID>,
}

impl LiveRevision {
    fn evidence(&self) -> ScopedEvidence<'static> {
        ScopedEvidence {
            generation: self.generation,
            pass: None,
            staged: None,
            sources: None,
        }
    }

    pub(crate) async fn check(&self, engine: &dyn BackendImpl) -> Result<()> {
        #[cfg(test)]
        if let Ok(paused) = LIVE_CHECK.try_with(|tx| {
            let (resume, paused) = tokio::sync::oneshot::channel();
            tx.send(resume).unwrap();
            paused
        }) {
            paused.await.unwrap();
        }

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
        for id in &self.legacy_suffix {
            if crate::auth::validation::floors::proof_status(
                engine,
                &self.tree,
                id,
                Some(self.evidence()),
            )
            .await?
                != crate::backend::VerificationStatus::Verified
            {
                return Err(ScopedError::UnavailableView.into());
            }
        }
        let legacy = engine.verified_snapshot(&self.tree).await?;
        // Always fence the generation, even when legacy tips changed: a
        // demotion can move those tips too and must not look like progress.
        let shared = engine
            .scoped_shared_snapshot(&self.tree, self.generation)
            .await?;
        if legacy != self.legacy || shared != self.shared {
            return Err(ScopedError::LiveFrontierChanged(self.generation).into());
        }
        Ok(())
    }
}

/// One budget for target capture and all delegated hops. Only ordinary
/// frontier progress can restart the observation, never a trust reset.
#[derive(Default)]
pub(crate) struct LiveRetry {
    generation: Option<i64>,
    retries: u8,
}

impl LiveRetry {
    pub(crate) async fn settings_at(
        &mut self,
        db: &Database,
        verified: &Snapshot,
    ) -> Result<LiveSettings> {
        let settings = db.live_auth_settings_at(verified).await?;
        let generation = settings.revision.as_ref().map(|r| r.generation);
        if self.generation.is_some() && self.generation != generation {
            return Err(ScopedError::StaleView.into());
        }
        self.generation = generation;
        Ok(settings)
    }

    pub(crate) async fn resolve_at(
        &mut self,
        db: &Database,
        verified: &Snapshot,
        key: &crate::auth::crypto::PublicKey,
        identity: &crate::auth::SigKey,
        instance: &Instance,
    ) -> Result<crate::auth::types::Permission> {
        self.settings_at(db, verified)
            .await?
            .resolve(key, identity, instance)
            .await
    }

    pub(crate) fn should_retry<T>(&mut self, result: &Result<T>) -> bool {
        if let Err(Error::Scoped(ScopedError::LiveFrontierChanged(observed))) = result
            && self.retries < 3
            && self.generation.is_none_or(|g| g == *observed)
        {
            self.generation = Some(*observed);
            self.retries += 1;
            return true;
        }
        false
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
        legacy_suffix: Vec::new(),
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
    let cut = if legacy.is_empty() || legacy == &revision.shared {
        revision.shared.clone()
    } else {
        // One union walk replaces pairwise reachability. Main entries arrive
        // parent-first. Shared ancestry is generation-fenced; only the rest
        // can depend on mutable legacy fallback at a later revision check.
        let union = Snapshot::from(
            legacy
                .iter()
                .chain(revision.shared.iter())
                .cloned()
                .collect::<Vec<_>>(),
        );
        let entries = engine.get_tree_from_tips(database, &union).await?;
        let mut shared: HashSet<_> = revision.shared.iter().cloned().collect();
        for entry in entries.iter().rev() {
            if !in_database(entry, database) {
                return Err(ScopedError::UnavailableView.into());
            }
            if shared.contains(entry.id_ref()) {
                shared.extend(entry.parents()?);
            } else {
                revision.legacy_suffix.push(entry.id());
            }
        }
        Snapshot::from(crate::backend::database::sorting::tree_tips_from_entries(
            &entries,
        )?)
    };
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
    strict_auth(&settings_document(entries)?)
}

fn settings_document(entries: &[Entry]) -> Result<Doc> {
    let mut entries: Vec<_> = entries.iter().filter(|e| e.in_subtree(SETTINGS)).collect();
    entries.sort_by_key(|e| (e.height(), e.id_ref()));
    let mut settings = Doc::default();
    for entry in entries {
        if let Ok(data) = entry.data(SETTINGS) {
            settings = settings.merge(&Doc::decode(data)?)?;
        }
    }
    Ok(settings)
}

fn strict_auth(settings: &Doc) -> Result<AuthSettings> {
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

/// Single generation and target Tree. Parent decisions are checked separately
/// before consuming a frontier or floor. Never used by live revision checks.
#[derive(Default)]
pub(crate) struct ProofPass {
    frontiers: HashMap<ID, Snapshot>,
    settings: Mutex<HashMap<Snapshot, Doc>>,
    pub(crate) floors: Mutex<HashMap<ID, crate::auth::validation::floors::State>>,
}

impl ProofPass {
    // Only after every main parent has been accepted. This calculates the
    // candidate output frontier; shared() still checks the input and pin.
    fn stage(&mut self, history: &History, entry: &Entry, parents: &[ID]) -> Result<()> {
        let cut = if entry.in_subtree(SETTINGS) {
            Snapshot::from([entry.id()])
        } else {
            self.join(history, parents)?
        };
        self.frontiers.insert(entry.id(), cut);
        Ok(())
    }

    fn join(&self, history: &History, parents: &[ID]) -> Result<Snapshot> {
        let mut candidates = Vec::new();
        for id in parents {
            let frontier = self.frontiers.get(id).ok_or(ScopedError::UnavailableView)?;
            candidates.extend(frontier.iter().cloned());
        }
        crate::auth::validation::floors::prune_settings(candidates, |id| history.entries.get(id))
    }

    async fn document(&self, engine: &dyn BackendImpl, tree: &ID, cut: &Snapshot) -> Result<Doc> {
        if let Some(doc) = self.settings.lock().unwrap().get(cut).cloned() {
            return Ok(doc);
        }
        // Only already accepted Settings can be in the pre-state; failures
        // loading it are operational, not a verdict against this child.
        let entries = engine.store_at(tree, SETTINGS, cut).await?;
        let doc = settings_document(&entries)?;
        self.settings
            .lock()
            .unwrap()
            .insert(cut.clone(), doc.clone());
        Ok(doc)
    }

    pub(crate) async fn settings_at(
        &self,
        engine: &dyn BackendImpl,
        tree: &ID,
        entry: &Entry,
    ) -> Result<AuthSettings> {
        let cut = self
            .frontiers
            .get(entry.id_ref())
            .ok_or(ScopedError::UnavailableView)?;
        strict_auth(&self.document(engine, tree, cut).await?)
    }
}

struct Past<'a> {
    history: &'a History,
    parents: Vec<ID>,
    all: OnceLock<HashSet<ID>>,
}

impl Past<'_> {
    fn contains(&self, id: &ID) -> bool {
        // The DFS interval only proves inclusion. A different branch may
        // already have visited an ancestor, so a miss still needs a walk.
        if let [parent] = self.parents.as_slice()
            && (parent == id
                || self.history.interval.get(parent).is_some_and(|range| {
                    self.history
                        .interval
                        .get(id)
                        .is_some_and(|target| range.contains(&target.end))
                }))
        {
            return true;
        }
        self.all().contains(id)
    }

    fn all(&self) -> &HashSet<ID> {
        self.all
            .get_or_init(|| self.history.ancestors(&self.parents))
    }
}

#[derive(Default)]
struct History {
    entries: HashMap<ID, Entry>,
    missing: HashSet<ID>,
    foreign: HashSet<ID>,
    order: Vec<ID>,
    interval: HashMap<ID, std::ops::Range<usize>>,
}

/// A bulk delegated walk stopped at a hole. Keep the other branches so
/// membership and known rejections can still be checked before retrying.
pub(crate) async fn partial_delegated_history(
    engine: &dyn BackendImpl,
    database: &ID,
    tips: &Snapshot,
) -> Result<(Vec<Entry>, Vec<ID>)> {
    let history = History::load(engine, database, tips).await?;
    if !history.foreign.is_empty() {
        return Err(AuthError::InvalidDelegationTips {
            tree_id: database.clone(),
            claimed_tips: tips.tips().to_vec(),
        }
        .into());
    }
    Ok((
        history.entries.into_values().collect(),
        history.missing.into_iter().collect(),
    ))
}

impl History {
    async fn load(engine: &dyn BackendImpl, database: &ID, original: &Snapshot) -> Result<Self> {
        let mut result = Self::default();
        let mut visited = HashSet::new();
        let mut stack: Vec<_> = original.iter().cloned().map(|id| (id, false)).collect();
        while let Some((id, ready)) = stack.pop() {
            if ready {
                result.interval.get_mut(&id).expect("discovered node").end = result.order.len();
                result.order.push(id);
            } else if visited.insert(id.clone()) {
                match engine.get(&id).await {
                    Ok(e) if e.id_ref() == &id && in_database(&e, database) => {
                        let parents = e.parents()?;
                        result.interval.insert(id.clone(), result.order.len()..0);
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

    fn past(&self, parents: &[ID]) -> Past<'_> {
        Past {
            history: self,
            parents: parents.to_vec(),
            all: OnceLock::new(),
        }
    }

    fn ancestors(&self, parents: &[ID]) -> HashSet<ID> {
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
        past: &Past<'_>,
    ) -> Result<Decision> {
        // No Store edge proves its own membership. A complete main walk
        // excludes even a missing referenced CID outside the cut.
        let inside = past.contains(parent);
        if !inside && self.missing.is_disjoint(past.all()) {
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
                    .intersection(past.all())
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
    ///
    /// [`Transaction::commit`](crate::Transaction::commit) acknowledges the
    /// persisted Entry and its scoped decisions. A subsequent notification
    /// failure is logged and does not turn a committed write into an error.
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
        let mut pass = ProofPass::default();
        for id in &history.order {
            if !view
                .report
                .entries
                .get(id)
                .is_some_and(|facts| facts.shared == Decision::Accepted)
            {
                return Err(ScopedError::InvalidWrite.into());
            }
            let ancestor = &history.entries[id];
            pass.stage(&history, ancestor, &ancestor.parents()?)?;
        }
        pass.stage(&history, &entry, &parents)?;
        let past = history.past(&parents);
        let sources = Mutex::default();
        let evidence = ScopedEvidence {
            sources: Some((self.root_id(), &sources)),
            generation: view.report.generation,
            pass: Some(&pass),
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
        if let Err(error) = instance
            .publish_write(guard, self.root_id(), super::WriteSource::Local, false)
            .await
        {
            tracing::error!(database = %self.root_id(), entry = %id, %error, "Scoped write notification failed after commit");
        }
        Ok(id)
    }

    /// Report the initial scoped state and then the latest distinct scoped
    /// state. A fixed cut can become ready after evidence arrives without its
    /// main tips changing. User work runs outside validation and write locks.
    /// Initial observation errors fail registration. Later observation errors
    /// retry with capped backoff, coalescing intervening writes. Callback
    /// errors are logged, not retried.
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
        let mut db = self.clone();
        db.key = None;
        db.local_account = None;
        let (first, mut changes) = db.watch_report(&target, selection).await?;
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
                let Some(next) = db.next_watch_report(&target, &last, &mut changes).await else {
                    return;
                };
                last = next;
            }
        }).abort_handle()))
    }

    async fn next_watch_report(
        &self,
        target: &WatchTarget,
        last: &ScopedReport,
        changes: &mut tokio::sync::watch::Receiver<()>,
    ) -> Option<ScopedReport> {
        while changes.changed().await.is_ok() {
            // Stay dirty until a successful read. Publications during the
            // delay coalesce; a busy writer cannot bypass the backoff.
            let mut delay = Duration::from_millis(50);
            loop {
                match self.watch_report(target, last.selection.clone()).await {
                    Ok((next, subscription)) => {
                        *changes = subscription;
                        if next != *last {
                            return Some(next);
                        }
                        break;
                    }
                    Err(_) if changes.has_changed().is_err() => return None,
                    Err(error) => {
                        tracing::error!(database = %self.root_id(), %error, ?delay, "Retrying scoped watch observation");
                        tokio::time::sleep(delay).await;
                        delay = (delay * 2).min(Duration::from_secs(5));
                    }
                }
            }
        }
        None
    }

    async fn watch_report(
        &self,
        target: &WatchTarget,
        selection: Selection,
    ) -> Result<(ScopedReport, tokio::sync::watch::Receiver<()>)> {
        // Subscribe before reading, including when switching from settled to
        // pending: evidence can arrive while a following watch learns its cut.
        let instance = self.instance()?;
        let [local, all] = instance.scoped_changes(self.root_id());
        let cut = match target {
            WatchTarget::Fixed(cut) => cut.clone(),
            WatchTarget::FollowingLocal => self.ops().snapshot(self.root_id()).await?,
        };
        let report = self.verify_scoped(&cut, selection).await?;
        // Accepted shared history is complete and immutable until a reset.
        // Store enrichment still publishes on this tree. Otherwise even an
        // invalid tip can mask missing ancestors, a foreign CID or unresolved
        // delegated proof, so don't infer dependencies from the outcome alone.
        let changes = if report.context == Decision::Accepted {
            local
        } else {
            all
        };
        Ok((report, changes))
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
                let mut entries = BTreeMap::<ID, ScopedEntry>::new();
                let mut pass = ProofPass::default();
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
                    if parents.iter().all(|p| {
                        entries
                            .get(p)
                            .is_some_and(|e| e.shared == Decision::Accepted)
                    }) {
                        pass.stage(&history, entry, &parents)?;
                    }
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
                            pass: Some(&pass),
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
                    instance.publish_scoped_change(Some(self.root_id()));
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
    past: &Past<'_>,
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
    // Both signed sets must equal the same causal frontier, even when
    // unrelated missing ancestry prevents computing that frontier yet.
    if let (Some(pin), Some(parents)) = (&pin, &settings_parents)
        && pin != parents
    {
        return Ok(Decision::Invalid(Rejection::HistoricalAuthority));
    }
    if !needs.is_empty() {
        // More main ancestry may replace a known Settings tip but cannot make
        // the frontier empty. An unrelated missing branch cannot repair this.
        if (pin.as_ref().is_some_and(Snapshot::is_empty)
            || settings_parents.as_ref().is_some_and(Snapshot::is_empty))
            && past.all().iter().any(|id| {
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
    let pass = evidence.pass.ok_or(ScopedError::UnavailableView)?;
    let expected = if writes_settings {
        pass.join(history, parents)?
    } else {
        pass.frontiers
            .get(entry.id_ref())
            .ok_or(ScopedError::UnavailableView)?
            .clone()
    };
    if pin.as_ref() != Some(&expected) {
        return Ok(Decision::Invalid(Rejection::HistoricalAuthority));
    }
    let settings = pass.document(engine, database, &expected).await?;
    let auth = match check_transition(pass, entry, settings) {
        Ok(auth) => auth,
        Err(Error::CRDT(_) | Error::Serialize(_) | Error::Auth(_)) => {
            return Ok(Decision::Invalid(Rejection::HistoricalAuthority));
        }
        Err(e) => return Err(e),
    };
    let check = AuthValidator::new()
        .validate_entry_with_evidence(entry, &auth, Some(instance), Some(evidence))
        .await;
    match check {
        Ok(decision) => Ok(decision),
        Err(Error::Auth(e)) => Ok(Decision::pending(Need::delegated(*e)?)),
        Err(e) => Err(e),
    }
}

fn check_transition(pass: &ProofPass, entry: &Entry, settings: Doc) -> Result<AuthSettings> {
    if !entry.in_subtree(SETTINGS) {
        return strict_auth(&settings);
    }
    // Height strictly exceeds every ancestor. Append only here; concurrent
    // frontiers must be folded in canonical order, not by joining two Docs.
    let post = if let Ok(data) = entry.data(SETTINGS) {
        settings.merge(&Doc::decode(data)?)?
    } else {
        settings.clone()
    };
    let auth = strict_auth(&post)?;
    pass.settings
        .lock()
        .unwrap()
        .insert(Snapshot::from([entry.id()]), post);
    if entry.is_root() {
        Ok(auth)
    } else {
        strict_auth(&settings)
    }
}

#[allow(clippy::too_many_arguments)]
async fn store(
    engine: &dyn BackendImpl,
    database: &ID,
    history: &History,
    entry: &Entry,
    name: &str,
    past: &Past<'_>,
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

    async fn pending_watch() -> (
        Instance,
        Entry,
        ScopedWatch,
        tokio::sync::mpsc::UnboundedReceiver<ScopedReport>,
    ) {
        let create = || {
            Instance::create_backend(
                Box::new(InMemory::new()),
                crate::NewAccount::passwordless("admin"),
            )
        };
        let (source, _) = create().await.unwrap();
        let db = Database::create(
            &source,
            crate::auth::crypto::PrivateKey::generate(),
            Doc::new(),
        )
        .await
        .unwrap();
        let root = source
            .require_local_engine()
            .unwrap()
            .get(db.root_id())
            .await
            .unwrap();
        let (target, _) = create().await.unwrap();
        let local = Database::from_parts(root.id(), target.downgrade(), target.backend().clone());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let watch = local
            .on_write_scoped(
                WatchTarget::Fixed(Snapshot::from([root.id()])),
                Selection::All,
                move |report, _| {
                    tx.send(report.clone()).unwrap();
                    async { Ok(()) }
                },
            )
            .await
            .unwrap();
        assert_eq!(rx.recv().await.unwrap().outcome, ScopedOutcome::Pending);
        (target, root, watch, rx)
    }

    async fn fail_observation(instance: &Instance, root: Entry) {
        let engine = instance.require_local_engine().unwrap();
        let memory = engine.as_any().downcast_ref::<InMemory>().unwrap();
        let (tx, failed) = tokio::sync::oneshot::channel();
        *memory.fail_generation_read.lock().unwrap() = Some(tx);
        instance
            .put_entry(
                &root.id(),
                crate::backend::VerificationStatus::Unverified,
                root,
                crate::instance::WriteSource::Remote,
            )
            .await
            .unwrap();
        failed.await.unwrap();
    }

    #[tokio::test]
    async fn scoped_watch_retries_a_failed_observation_without_another_write() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (instance, root, _watch, mut reports) = pending_watch().await;
            fail_observation(&instance, root.clone()).await;
            let ready = reports.recv().await.unwrap();
            assert_eq!(ready.original, Snapshot::from([root.id()]));
            assert_eq!(ready.outcome, ScopedOutcome::FullCutSettled);
            // Demotion changes the engine generation even on another tree.
            let other = Database::create(
                &instance,
                crate::auth::crypto::PrivateKey::generate(),
                Doc::new(),
            )
            .await
            .unwrap();
            instance
                .demote_to_unverified(other.root_id(), other.root_id())
                .await
                .unwrap();
            let reset = reports.recv().await.unwrap();
            assert_eq!(reset.generation, ready.generation + 1);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn scoped_watch_drop_cancels_dirty_retry() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (instance, root, watch, mut reports) = pending_watch().await;
            fail_observation(&instance, root).await;
            drop(watch);
            assert!(reports.recv().await.is_none());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn scoped_watch_filters_unrelated_changes_and_coalesces_during_callbacks() {
        tokio::time::timeout(Duration::from_secs(5), async {
            let (instance, _) = Instance::create_backend(
                Box::new(InMemory::new()),
                crate::NewAccount::passwordless("admin"),
            )
            .await
            .unwrap();
            let create = || {
                Database::create(
                    &instance,
                    crate::auth::crypto::PrivateKey::generate(),
                    Doc::new(),
                )
            };
            let db = create().await.unwrap();
            let target = WatchTarget::FollowingLocal;
            let (initial, mut changes) = db.watch_report(&target, Selection::All).await.unwrap();
            assert_eq!(initial.context, Decision::Accepted);
            changes.borrow_and_update(); // consume the initial proof publication
            let a = create().await.unwrap();
            let b = create().await.unwrap();
            let c = create().await.unwrap();
            assert!(!changes.has_changed().unwrap());
            instance.publish_scoped_change(Some(db.root_id()));
            assert!(changes.has_changed().unwrap());

            let (send, mut receive) = tokio::sync::mpsc::unbounded_channel();
            let watch = db
                .on_write_scoped(target, Selection::All, move |report, _| {
                    let (release, wait) = tokio::sync::oneshot::channel();
                    send.send((report.generation, release)).unwrap();
                    async move {
                        let _ = wait.await;
                        Ok(())
                    }
                })
                .await
                .unwrap();
            let (first, release) = receive.recv().await.unwrap();
            for other in [&a, &b] {
                instance
                    .demote_to_unverified(other.root_id(), other.root_id())
                    .await
                    .unwrap();
            }
            release.send(()).unwrap();
            let (next, mut blocked) = receive.recv().await.unwrap();
            assert_eq!(next, first + 2);
            instance
                .demote_to_unverified(c.root_id(), c.root_id())
                .await
                .unwrap();
            drop(watch);
            blocked.closed().await;
            assert!(
                receive.recv().await.is_none(),
                "queued report delivered after cancellation"
            );
        })
        .await
        .unwrap();
    }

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
