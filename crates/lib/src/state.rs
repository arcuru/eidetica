//! Snapshot-bound State computation for embedded and serving engines.
//!
//! The caller holds the signing key or the adapter proves its possession before
//! entering this module. Credentials, database Read, and admission to
//! computation are independent. The returned boundary is not a lease or a grant.

#[cfg(all(unix, feature = "service"))]
use crate::auth::validation::permissions::resolve_identity_permission;
use crate::{
    Database, Error, ID, Instance, Registered, Result, Snapshot,
    auth::{
        SigKey, crypto::PublicKey, validation::permissions::resolve_snapshot_identity_permission,
    },
    backend::{BackendError, BackendImpl, Reachability},
    constants::{INDEX, SETTINGS},
    crdt::{CRDT, Codec, Doc, doc::Value},
    database::DatabaseKey,
    store::{DocStore, Table},
};
#[cfg(all(unix, feature = "service-read-v1"))]
pub(crate) mod bounded;
#[cfg(all(unix, feature = "service-read-v1"))]
pub use bounded::{ReadLimits, StoreDifference};

use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// Verification view of a database-root boundary, separate from the tip-set value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ReadScope {
    /// The retained, ancestor-closed Verified view of the serving engine.
    #[default]
    Verified,
    /// Diagnostic raw frontier with Failed tips removed, not a claim about ancestors.
    AllowUnverified,
}

/// A database-root Snapshot and its read posture. Neither is an authorization grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadContext {
    database: ID,
    snapshot: Snapshot,
    scope: ReadScope,
}

impl ReadContext {
    /// Describe a requested historical root boundary. The serving operation
    /// checks it; a Store's own frontier is not a root-boundary input.
    pub fn at(database: ID, snapshot: Snapshot, scope: ReadScope) -> Self {
        Self {
            database,
            snapshot,
            scope,
        }
    }

    pub fn database(&self) -> &ID {
        &self.database
    }

    pub fn snapshot(&self) -> &Snapshot {
        &self.snapshot
    }

    pub fn scope(&self) -> ReadScope {
        self.scope
    }
}

/// A complete Doc projection computed by the serving engine, at the exact
/// context carried with the value. This is not evidence of independent history
/// validation by the consumer. A remote adapter must also bind its producer
/// identity before a consumer can make any trust decision.
#[derive(Debug)]
pub struct ComputedDoc {
    pub context: ReadContext,
    pub store: String,
    pub value: Doc,
}

impl ComputedDoc {
    /// The built-in whole-Doc projection. This is not a typed row projection.
    pub const PROJECTION: &str = "eidetica/doc:v0";
}

/// Failure to acquire a serving boundary or complete a State computation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum StateError {
    /// This engine declined the work. No authorization or existence is implied.
    #[error("State computation refused")]
    Refused,
    /// The bounded computation exhausted its work budget.
    #[cfg(all(unix, feature = "service-read-v1"))]
    #[error("State computation limit exceeded")]
    Limit,
    #[error("State read permission denied")]
    Denied,
    #[error("Invalid State read boundary")]
    InvalidBoundary,
    #[error("State history unavailable at the requested boundary")]
    UnavailableHistory,
    /// The Store is not registered in the authorized snapshot.
    #[error("Store is not registered at the requested boundary")]
    StoreNotFound,
    #[error("State projection is not supported for this store or read scope")]
    UnsupportedProjection,
}

impl From<StateError> for crate::Error {
    fn from(value: StateError) -> Self {
        Self::State(value)
    }
}

/// Work being considered by the engine, before any protected result is produced.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum StateOperation<'a> {
    Capture,
    ReadDoc {
        store: &'a str,
    },
    /// Canonical Entries, potentially including other Stores in the same Entry.
    #[cfg(all(unix, feature = "service-read-v1"))]
    StoreDifference {
        store: &'a str,
    },
}

/// A serving engine's optional, nonblocking admission decision. A rejection can
/// be for any reason and does not create an enrollment or change database Auth.
pub type StateAdmission = dyn Fn(&ID, StateOperation<'_>) -> bool + Send + Sync;

/// State reads under one caller identity. Discovering the latest boundary needs
/// Read at the target's current Verified cut, including the delegation pointers
/// it adopts. A requested Verified cut can also be read with Read at that cut.
/// Neither operation grants Write authority.
pub struct StateReader<'a> {
    instance: &'a Instance,
    pubkey: PublicKey,
    identity: &'a SigKey,
    admission: Option<&'a StateAdmission>,
}

impl<'a> StateReader<'a> {
    /// Read from an embedded engine using a caller-held key. No credential
    /// bundle is consulted. Remote clients use their service adapter instead.
    pub fn new(instance: &'a Instance, key: &'a DatabaseKey) -> Self {
        Self::from_proven_signer(instance, key.public_key(), key.identity())
    }

    /// Only call this after an adapter has authenticated this exact key.
    pub(crate) fn from_proven_signer(
        instance: &'a Instance,
        pubkey: PublicKey,
        identity: &'a SigKey,
    ) -> Self {
        Self {
            instance,
            pubkey,
            identity,
            admission: None,
        }
    }

    /// Use the serving engine's independent State admission decision.
    pub fn with_admission(mut self, admission: Option<&'a StateAdmission>) -> Self {
        self.admission = admission;
        self
    }

    /// Authorize Read and capture one root cut without running verification or
    /// preparing a write. Only the authority check needs Settings. No registry,
    /// application Store, or parent-height bundle is read by this operation.
    /// To stage writes locally, pass the captured snapshot to
    /// [`Database::new_transaction_at`]; staging cannot alter the cut or the
    /// pre-write authorization enforced when signing/committing.
    pub async fn capture(&self, database: &ID, scope: ReadScope) -> Result<ReadContext> {
        self.admit(database, StateOperation::Capture)?;
        let (db, verified) = self.verified_database(database).await?;
        self.authorize_current_cut(&db, &verified).await?;
        let snapshot = match scope {
            ReadScope::Verified => verified,
            ReadScope::AllowUnverified => {
                let raw = db.ops().snapshot(database).await?;
                db.drop_failed(raw.tips()).await?
            }
        };
        if snapshot.is_empty() {
            return Err(StateError::UnavailableHistory.into());
        }
        Ok(ReadContext::at(database.clone(), snapshot, scope))
    }

    /// Materialize one supported plaintext Store at the explicit Verified cut.
    /// Require Read at that cut or the serving engine's latest Verified frontier.
    /// A missing registration is [`StateError::StoreNotFound`], not an empty Doc.
    /// Diagnostic boundaries, encrypted Stores and custom projections are not
    /// supported; authorized raw history can be consumed separately.
    pub async fn read_doc(&self, context: &ReadContext, store: &str) -> Result<ComputedDoc> {
        self.admit(context.database(), StateOperation::ReadDoc { store })?;
        let backend = self.instance.require_local_engine()?;
        let (db, verified) = self.verified_database(context.database()).await?;
        let current_read = self.authorize_current_cut(&db, &verified).await;
        if context.scope() != ReadScope::Verified {
            current_read?;
            return Err(StateError::UnsupportedProjection.into());
        }

        // This is an optimization, not an alternative source of Read authority.
        let indexed = IndexedCut::try_at(&*backend, context, &verified)
            .await
            .ok()
            .flatten();
        let boundary = if context.snapshot().is_empty() {
            Err(StateError::InvalidBoundary.into())
        } else if indexed.is_none() && context.snapshot() != &verified {
            require_reachable(
                &*backend,
                context.database(),
                &verified,
                context.snapshot().tips(),
            )
            .await
        } else {
            Ok(())
        };
        if current_read.is_ok() {
            boundary?;
        } else {
            if context.snapshot() == &verified {
                return Err(StateError::Denied.into());
            }
            // Without current Read, don't report boundary details until the
            // requested cut has itself been validated and authorized.
            boundary.map_err(|_| StateError::Denied)?;
            let settings = fold_doc(&*backend, context, SETTINGS, indexed.as_ref())
                .await
                .map_err(|_| StateError::Denied)?;
            let auth = settings
                .get("auth")
                .and_then(Value::as_doc)
                .cloned()
                .unwrap_or_default()
                .into();
            resolve_snapshot_identity_permission(&self.pubkey, self.identity, &auth, self.instance)
                .await
                .map_err(|_| StateError::Denied)?;
            if store == SETTINGS {
                return Ok(ComputedDoc {
                    context: context.clone(),
                    store: store.to_owned(),
                    value: settings,
                });
            }
        }
        compute_doc(&*backend, context, store, indexed.as_ref()).await
    }

    // The legacy implicit-latest JSON operation uses live delegated access.
    // Keep that policy separate from snapshot-explicit State authorization.
    #[cfg(all(unix, feature = "service"))]
    pub(crate) async fn read_current_doc(&self, database: &ID, store: &str) -> Result<ComputedDoc> {
        self.admit(database, StateOperation::ReadDoc { store })?;
        let (db, verified) = self.verified_database(database).await?;
        let settings = db
            .auth_settings_at(&verified)
            .await
            .map_err(|_| StateError::Denied)?;
        resolve_identity_permission(&self.pubkey, self.identity, &settings, Some(self.instance))
            .await
            .map_err(|_| StateError::Denied)?;
        let context = ReadContext::at(database.clone(), verified, ReadScope::Verified);
        let backend = self.instance.require_local_engine()?;
        match compute_doc(&*backend, &context, store, None).await {
            Err(crate::Error::State(StateError::StoreNotFound)) => {
                Err(StateError::UnsupportedProjection.into())
            }
            other => other,
        }
    }

    fn admit(&self, database: &ID, op: StateOperation<'_>) -> Result<()> {
        if self.admission.is_some_and(|admit| !admit(database, op)) {
            return Err(StateError::Refused.into());
        }
        Ok(())
    }

    async fn verified_database(&self, database: &ID) -> Result<(Database, Snapshot)> {
        let backend = self.instance.require_local_engine()?;
        let verified = backend.verified_snapshot(database).await?;
        if verified.is_empty() {
            return Err(StateError::Denied.into());
        }
        let db = Database::open(self.instance, database)
            .await
            .map_err(|_| StateError::Denied)?;
        Ok((db, verified))
    }

    async fn authorize_current_cut(&self, db: &Database, verified: &Snapshot) -> Result<()> {
        let settings = db
            .auth_settings_at(verified)
            .await
            .map_err(|_| StateError::Denied)?;
        // Every resolved permission grants at least Read. The current target cut
        // determines the adopted Identity frontier, just like an older cut.
        resolve_snapshot_identity_permission(&self.pubkey, self.identity, &settings, self.instance)
            .await
            .map_err(|_| StateError::Denied)?;
        Ok(())
    }
}

async fn require_reachable(
    backend: &dyn BackendImpl,
    database: &ID,
    from: &Snapshot,
    targets: &[ID],
) -> Result<()> {
    match backend
        .check_targets_reachable_from(database, from.tips(), targets)
        .await
    {
        Ok(Reachability::Reachable) => Ok(()),
        Ok(Reachability::Unreachable) => Err(StateError::InvalidBoundary.into()),
        Ok(Reachability::Indeterminate { .. }) => Err(StateError::UnavailableHistory.into()),
        Err(crate::Error::Backend(error))
            if matches!(
                error.as_ref(),
                crate::backend::BackendError::EntryNotInTree { .. }
            ) =>
        {
            Err(StateError::InvalidBoundary.into())
        }
        Err(err) => Err(err),
    }
}

/// A bounded proof that replacing the pinned current frontier with the requested
/// cut removes only the visited suffix. Every path must stop at the cut, and
/// every requested tip must be reached. Older or diverging cuts may miss.
struct IndexedCut<'a> {
    anchor: &'a Snapshot,
    changed_stores: HashSet<String>,
}

impl<'a> IndexedCut<'a> {
    async fn try_at(
        backend: &dyn BackendImpl,
        context: &ReadContext,
        anchor: &'a Snapshot,
    ) -> Result<Option<Self>> {
        const MAX_EDGES: usize = 64;
        let cut = context.snapshot();
        let database = context.database();
        if cut.is_empty()
            || cut.len() > MAX_EDGES
            || anchor.len() > MAX_EDGES
            || backend.snapshot(database).await? != *anchor
        {
            return Ok(None);
        }

        let mut pending = anchor.tips().to_vec();
        let mut remaining = MAX_EDGES - pending.len();
        let mut visited = HashSet::new();
        let mut reached = 0;
        let mut changed_stores = HashSet::new();
        while let Some(id) = pending.pop() {
            if !visited.insert(id.clone()) {
                continue;
            }
            if cut.tips().binary_search(&id).is_ok() {
                reached += 1;
                continue;
            }
            let entry = backend.get(&id).await?;
            let parents = entry.parents()?;
            if !entry.in_tree(database) || parents.is_empty() || parents.len() > remaining {
                return Ok(None);
            }
            remaining -= parents.len();
            pending.extend(parents);
            changed_stores.extend(entry.subtrees());
        }
        Ok((reached == cut.len()).then_some(Self {
            anchor,
            changed_stores,
        }))
    }

    async fn unchanged_store_history(
        &self,
        backend: &dyn BackendImpl,
        database: &ID,
        store: &str,
    ) -> Result<Option<Vec<crate::Entry>>> {
        if self.changed_stores.contains(store) {
            return Ok(None);
        }
        let Some(tips) = backend.try_verified_store_snapshot(database, store).await? else {
            return Ok(None);
        };
        let entries = checked_history(backend, database, store, &tips, None).await?;
        // The raw frontier is append-only history expressed as tips. Fencing
        // the indexed read and Store walk to the same raw frontier prevents
        // borrowing a later index or following a Store link to a new entry.
        // Raw equals Verified here, so every same-database entry was in the
        // anchor, and none outside the cut contributed to this Store.
        Ok((backend.snapshot(database).await? == *self.anchor).then_some(entries))
    }
}

async fn compute_doc(
    backend: &dyn BackendImpl,
    context: &ReadContext,
    store: &str,
    indexed: Option<&IndexedCut<'_>>,
) -> Result<ComputedDoc> {
    if !matches!(store, INDEX | SETTINGS) {
        if store.is_empty() {
            return Err(StateError::UnsupportedProjection.into());
        }
        let index = fold_doc(backend, context, INDEX, indexed).await?;
        check_projection(&index, store)?;
    }
    let value = fold_doc(backend, context, store, indexed).await?;
    Ok(ComputedDoc {
        context: context.clone(),
        store: store.to_owned(),
        value,
    })
}

fn check_projection(index: &Doc, store: &str) -> Result<()> {
    // Empty segments and paths into registration config do not name Stores.
    let mut path = store.split('.');
    let first = path.next().unwrap_or_default();
    if first.is_empty() || path.clone().any(|segment| matches!(segment, "" | "config")) {
        return Err(StateError::UnsupportedProjection.into());
    }
    // Structured Stores use literal keys. A dotted literal row is unsupported
    // even if a legacy path row would otherwise allow projecting the same bytes.
    if store.contains('.') && index.get_literal(store).is_some() {
        return Err(StateError::UnsupportedProjection.into());
    }
    let declared_type = legacy_store_row(index, first, path)?
        .as_doc()
        .and_then(|metadata| metadata.get_literal("type"))
        .and_then(Value::as_text);
    if !matches!(declared_type, Some(t) if t == DocStore::type_id() || t == Table::<()>::type_id())
    {
        return Err(StateError::UnsupportedProjection.into());
    }
    Ok(())
}

// Legacy names descend through Doc children only. A numeric Doc key is
// valid, but a List element is data, even if it resembles a registration.
fn legacy_store_row<'a>(
    index: &'a Doc,
    first: &str,
    path: std::str::Split<'_, char>,
) -> std::result::Result<&'a Value, StateError> {
    let mut row = index.get_literal(first).ok_or(StateError::StoreNotFound)?;
    for segment in path {
        row = match row {
            Value::Doc(parent) => parent
                .get_literal(segment)
                .ok_or(StateError::StoreNotFound)?,
            Value::List(_) => return Err(StateError::UnsupportedProjection),
            _ => return Err(StateError::StoreNotFound),
        };
    }
    Ok(row)
}

fn history_error(error: Error) -> Error {
    match error {
        Error::Backend(e) => match *e {
            BackendError::EntryNotFound { .. } => StateError::UnavailableHistory.into(),
            BackendError::EntryNotInTree { .. } | BackendError::EntryNotInSubtree { .. } => {
                StateError::InvalidBoundary.into()
            }
            _ => Error::Backend(e),
        },
        other => other,
    }
}

/// Fold signed deltas from just this Store. Do not consult owner-scoped
/// uploaded projections or decode ciphertext under a caller-provided codec.
async fn fold_doc(
    backend: &dyn BackendImpl,
    context: &ReadContext,
    store: &str,
    indexed: Option<&IndexedCut<'_>>,
) -> Result<Doc> {
    let database = context.database();
    let indexed_history = match indexed {
        Some(cut) => match cut
            .unchanged_store_history(backend, database, store)
            .await
            .map_err(history_error)
        {
            // The index is optional. Only the pinned walk can establish a gap.
            Err(Error::State(StateError::UnavailableHistory | StateError::InvalidBoundary)) => None,
            result => result?,
        },
        None => None,
    };
    let entries = match indexed_history {
        Some(history) => history,
        None => {
            let tips = backend
                .store_snapshot_at(database, store, context.snapshot())
                .await
                .map_err(history_error)?;
            checked_history(backend, database, store, &tips, Some(context.snapshot()))
                .await
                .map_err(history_error)?
        }
    };
    let mut value = Doc::new();
    for entry in entries {
        if let Ok(data) = entry.data(store) {
            value = value.merge(&Doc::decode(data)?)?;
        }
    }
    Ok(value)
}

/// Check closure before decoding any deltas. Indexed reads prove main
/// reachability with the frontier fence; pinned walks check it explicitly.
async fn checked_history(
    backend: &dyn BackendImpl,
    database: &ID,
    store: &str,
    tips: &Snapshot,
    main_cut: Option<&Snapshot>,
) -> Result<Vec<crate::Entry>> {
    let entries = backend.store_at(database, store, tips).await?;
    let mut ids: Vec<_> = entries.iter().map(crate::Entry::id).collect();
    ids.sort_unstable();
    // Store links are not the main DAG: do not fold a missing link as empty or
    // follow a link outside the captured root history, even on a Verified cut.
    if !tips.tips().iter().all(|id| ids.binary_search(id).is_ok()) {
        return Err(StateError::UnavailableHistory.into());
    }
    if let Some(cut) = main_cut {
        require_reachable(backend, database, cut, &ids).await?;
    }
    for entry in &entries {
        if !entry.in_tree(database) || !entry.in_subtree(store) {
            return Err(StateError::InvalidBoundary.into());
        }
        if !entry
            .subtree_parents(store)?
            .iter()
            .all(|id| ids.binary_search(id).is_ok())
        {
            return Err(StateError::UnavailableHistory.into());
        }
    }
    Ok(entries)
}
