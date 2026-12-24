//! Instance-local Account state database: genesis and its install-private locator.
//!
//! Each exact (Instance, Account) pair on managed storage has one signed database
//! whose Auth delegates to the Account. Its root is found through a native record
//! keyed by the authenticated Account ID, never through a row in the database it
//! locates, and never by display name or login. The genesis carries the reserved
//! marker that excludes the tree from network sync from its first Entry.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tokio::sync::OwnedMutexGuard;

use super::{AccountError, AccountSigner};
use crate::{
    Database, Entry, Error, ID, Instance, Result, Snapshot,
    auth::{
        AuthError, AuthSettings,
        crypto::PublicKey,
        types::{
            DelegatedTreeRef, DelegationStep, KeyHint, Permission, PermissionBounds, SigKey,
            TreeReference,
        },
        validation::{
            delegation::DelegationResolver,
            permissions::{resolve_identity_permission, select_effective_permission},
        },
    },
    backend::{BackendError, BackendImpl, LocalAccountStateFormat},
    constants::{INDEX, LOCAL_ACCOUNT_STATE, ROOT, SETTINGS},
    crdt::Doc,
    database::DatabaseKey,
    store::Table,
};

const LOCATOR_PREFIX: &str = "account-db:";
const LOCATOR_VERSION: u8 = 1;
const MARKER_VERSION: u8 = 1;

/// Install-private binding `(I, A) -> L`. Not an Entry and never synced.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Locator {
    version: u8,
    account_id: ID,
    root_id: ID,
}

/// Public genesis payload binding the database to its exact scope.
#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Marker {
    version: u8,
    account_id: ID,
    instance_id: crate::auth::crypto::PublicKey,
}

fn invalid(reason: &str) -> crate::Error {
    AccountError::InvalidLocalAccountDatabase {
        reason: reason.to_owned(),
    }
    .into()
}

/// The signer's identity in the local database: the Account delegation step
/// followed by the signer's own path within the Account.
fn local_identity(signer: &AccountSigner, account_tips: Vec<ID>) -> SigKey {
    let step = DelegationStep {
        tree: signer.account_id().clone(),
        tips: account_tips,
    };
    match signer.identity() {
        SigKey::Direct { hint } => SigKey::Delegation {
            path: vec![step],
            hint: hint.clone(),
        },
        SigKey::Delegation { path, hint } => SigKey::Delegation {
            path: std::iter::once(step).chain(path.iter().cloned()).collect(),
            hint: hint.clone(),
        },
    }
}

/// Open the local Account state database for the signer's exact Account on
/// this Instance, provisioning it on first use. The signer must already be
/// authorized on its Account; provisioning additionally needs Account Admin.
///
/// A present locator naming a missing, foreign or malformed database is an
/// error, never first use. Racing first provisions publish exactly one root;
/// the loser opens the winner and leaves its unpublished empty candidate,
/// which is excluded from network sync like any marked genesis.
pub(crate) async fn open_or_provision(
    instance: &Instance,
    signer: &AccountSigner,
) -> Result<Database> {
    if let Some(root) = bound_root(instance, signer.account_id()).await? {
        return open_bound(instance, signer, &root).await;
    }
    let candidate = provision_candidate(instance, signer).await?;
    let root = publish(instance, signer.account_id(), candidate.root_id()).await?;
    open_bound(instance, signer, &root).await
}

/// Open the bound database without provisioning. `None` means no binding.
/// A reader (such as the Instance's device key under its Account grant)
/// uses its own actual permissions.
pub(crate) async fn open_existing(
    instance: &Instance,
    signer: &AccountSigner,
) -> Result<Option<Database>> {
    match bound_root(instance, signer.account_id()).await? {
        Some(root) => Ok(Some(open_bound(instance, signer, &root).await?)),
        None => Ok(None),
    }
}

/// Author an empty, marked genesis owned by the signer's Account. It is
/// excluded from network sync from its first Entry and serves no session
/// until published.
async fn provision_candidate(instance: &Instance, signer: &AccountSigner) -> Result<Database> {
    let account = signer.open_account(instance).await?;
    let account_tips = account.database().snapshot().await?.into_tips();
    if account_tips.is_empty() {
        return Err(invalid("Account has no verified state"));
    }
    let mut auth = AuthSettings::new();
    auth.add_delegated_tree(DelegatedTreeRef {
        tree: TreeReference {
            root: signer.account_id().clone(),
            tips: account_tips.clone(),
        },
        permission_bounds: PermissionBounds {
            max: Permission::Admin(0),
            min: None,
        },
    })?;
    let mut settings = Doc::new();
    settings.set("auth", auth.as_doc().clone());
    let marker = serde_json::to_vec(&Marker {
        version: MARKER_VERSION,
        account_id: signer.account_id().clone(),
        instance_id: instance.id(),
    })
    .map_err(|_| invalid("marker encoding"))?;
    let key = DatabaseKey::with_identity(
        signer.signing_key().clone(),
        local_identity(signer, account_tips),
    );
    Database::create_with_init(instance, key, settings, async |tx| {
        tx.update_subtree(LOCAL_ACCOUNT_STATE, marker).await
    })
    .await
}

fn locator_name(account_id: &ID) -> String {
    format!("{LOCATOR_PREFIX}{account_id}")
}

fn parse_locator(bytes: &[u8], account_id: &ID) -> Result<ID> {
    let locator: Locator =
        serde_json::from_slice(bytes).map_err(|_| invalid("malformed locator"))?;
    if locator.version != LOCATOR_VERSION {
        return Err(invalid("unsupported locator version"));
    }
    if &locator.account_id != account_id {
        return Err(invalid("locator is bound to another Account"));
    }
    Ok(locator.root_id)
}

/// The bound root for an Account, read from this Instance's directory. A
/// connected client asks the daemon, which answers only for its proved login.
async fn bound_root(instance: &Instance, account_id: &ID) -> Result<Option<ID>> {
    #[cfg(all(unix, feature = "service"))]
    if let Some(connection) = instance.remote_connection() {
        return connection.local_account_database(None).await;
    }
    local_bound_root(instance, account_id).await
}

/// Publish a candidate only if no binding exists; a loser gets the winner.
async fn publish(instance: &Instance, account_id: &ID, candidate: &ID) -> Result<ID> {
    #[cfg(all(unix, feature = "service"))]
    if let Some(connection) = instance.remote_connection() {
        return connection
            .local_account_database(Some(candidate.clone()))
            .await?
            .ok_or_else(|| invalid("the daemon published no binding"));
    }
    local_publish(instance, account_id, candidate, None).await
}

/// Embedded/daemon-side read of the directory slot for `account_id`.
pub(crate) async fn local_bound_root(instance: &Instance, account_id: &ID) -> Result<Option<ID>> {
    let engine = instance.require_local_engine()?;
    if engine.local_account_state_format().await? != LocalAccountStateFormat::Managed {
        return Err(invalid("storage does not use managed local Account state"));
    }
    match engine
        .local_account_record(&locator_name(account_id))
        .await?
    {
        Some(bytes) => parse_locator(&bytes, account_id).map(Some),
        None => Ok(None),
    }
}

/// Embedded/daemon-side absent->ready publication. The candidate must be a
/// stored, marked genesis for exactly this Account and Instance, owned by the
/// Account alone; anything else is refused before the slot is touched.
/// Service requests must additionally prove a current Account Admin, which
/// need not be the genesis signer.
pub(crate) async fn local_publish(
    instance: &Instance,
    account_id: &ID,
    candidate: &ID,
    proved_login_key: Option<&PublicKey>,
) -> Result<ID> {
    if let Some(root) = local_bound_root(instance, account_id).await? {
        if let Some(key) = proved_login_key {
            let lock = instance.tree_lock(account_id);
            let _guard = lock.lock().await;
            require_publisher_admin(instance, account_id, key).await?;
        }
        return Ok(root);
    }
    #[cfg(test)]
    tests::wait_for_publication_race(candidate).await;
    let engine = instance.require_local_engine()?;
    let guard = instance.tree_lock(candidate).lock_owned().await;
    let genesis = engine
        .get(candidate)
        .await
        .map_err(|_| invalid("candidate root is unavailable"))?;
    let auth = validate_genesis(&genesis, account_id, &instance.id())?;
    let _guards = current_authority(instance, candidate, guard, true, &genesis, &auth).await?;
    if let Some(key) = proved_login_key {
        // Genesis validation requires its path to include the Account. Its
        // proof lock also fences changes to the caller's direct grant until CAS.
        require_publisher_admin(instance, account_id, key).await?;
    }
    if let Some(winner) = local_bound_root(instance, account_id).await? {
        return Ok(winner);
    }
    let genesis_cut = Snapshot::from(vec![candidate.clone()]);
    if engine.verified_snapshot(candidate).await? != genesis_cut
        || engine.snapshot(candidate).await? != genesis_cut
    {
        return Err(invalid("candidate is not an empty verified genesis"));
    }
    let name = locator_name(account_id);
    let locator = serde_json::to_vec(&Locator {
        version: LOCATOR_VERSION,
        account_id: account_id.clone(),
        root_id: candidate.clone(),
    })
    .map_err(|_| invalid("locator encoding"))?;
    if engine
        .compare_exchange_local_account_record(&name, None, &locator)
        .await?
    {
        return Ok(candidate.clone());
    }
    let winner = engine
        .local_account_record(&name)
        .await?
        .ok_or_else(|| invalid("locator vanished after a lost publication"))?;
    parse_locator(&winner, account_id)
}

/// Called with the Account tree lock held; use accepted settings without
/// triggering opportunistic verification under that lock.
async fn require_publisher_admin(
    instance: &Instance,
    account_id: &ID,
    key: &PublicKey,
) -> Result<()> {
    let snapshot = instance
        .require_local_engine()?
        .verified_snapshot(account_id)
        .await?;
    let settings = Database::open(instance, account_id)
        .await?
        .auth_settings_at(&snapshot)
        .await?;
    if !resolve_identity_permission(key, &SigKey::from_pubkey(key), &settings, None)
        .await
        .is_ok_and(|permission| permission.can_admin())
    {
        return Err(AccountError::InsufficientPermissions.into());
    }
    Ok(())
}

/// A local Account state genesis for exactly `(instance_id, account_id)`,
/// whose Auth is a single delegation to that Account and nothing else.
fn marker_account(genesis: &Entry) -> Result<ID> {
    let marker: Marker = serde_json::from_slice(genesis.data(LOCAL_ACCOUNT_STATE)?)
        .map_err(|_| invalid("unsupported marker"))?;
    Ok(marker.account_id)
}

fn validate_genesis(
    genesis: &Entry,
    account_id: &ID,
    instance_id: &crate::auth::crypto::PublicKey,
) -> Result<AuthSettings> {
    if !genesis.is_root() || !genesis.is_instance_local_root() {
        return Err(invalid("bound root is not a local Account state genesis"));
    }
    if genesis
        .subtrees()
        .iter()
        .any(|name| !matches!(name.as_str(), ROOT | SETTINGS | LOCAL_ACCOUNT_STATE))
    {
        return Err(invalid("local Account state genesis is not empty"));
    }
    let marker: Marker = serde_json::from_slice(
        genesis
            .data(LOCAL_ACCOUNT_STATE)
            .map_err(|_| invalid("missing marker"))?,
    )
    .map_err(|_| invalid("unsupported marker"))?;
    let expected = Marker {
        version: MARKER_VERSION,
        account_id: account_id.clone(),
        instance_id: instance_id.clone(),
    };
    if marker != expected {
        return Err(invalid("marker is bound to another scope"));
    }
    let settings: Doc = genesis
        .data(SETTINGS)
        .ok()
        .and_then(|bytes| <Doc as crate::crdt::Codec>::decode(bytes).ok())
        .ok_or_else(|| invalid("genesis settings"))?;
    let auth: AuthSettings = match settings.get("auth") {
        Some(crate::crdt::doc::Value::Doc(auth)) => auth.clone().into(),
        _ => return Err(invalid("genesis Auth")),
    };
    let delegated = auth.get_all_delegated_trees()?;
    if delegated.len() != 1
        || !delegated.get(account_id).is_some_and(|owner| {
            owner.permission_bounds.max == Permission::Admin(0)
                && owner.permission_bounds.min.is_none()
        })
        || !auth.get_all_keys()?.is_empty()
        || auth.has_global_permission()
    {
        return Err(invalid("genesis Auth is not owned by the Account alone"));
    }
    Ok(auth)
}

/// The bootstrap and write boundaries share the same root lock. An unbound
/// candidate can never acquire children; an edit must consume the current
/// verified frontier, not a causal sibling based on an obsolete preference.
async fn admit_append(instance: &Instance, genesis: &Entry, entry: &Entry) -> Result<()> {
    let root = genesis.id();
    let account = marker_account(genesis)?;
    if local_bound_root(instance, &account).await?.as_ref() != Some(&root) {
        return Err(invalid("local Account state database is not bound"));
    }
    if entry.subtrees().iter().any(|name| {
        !matches!(
            name.as_str(),
            INDEX | KEYS | MAPPINGS | TRACKED | IDENTITIES
        )
    }) {
        return Err(invalid("unsupported local Account state subtree"));
    }
    let engine = instance.require_local_engine()?;
    let expected = Snapshot::from(entry.parents()?);
    if expected.is_empty()
        || expected != engine.verified_snapshot(&root).await?
        || expected != engine.non_failed_snapshot(&root).await?
    {
        return Err(crate::transaction::TransactionError::LocalAccountStateConflict.into());
    }
    Ok(())
}

/// Hold the accepted proof trees through the Entry write (or locator CAS).
/// Never wait for a second mutex while holding the first: unrelated operations
/// can already own locks in another order. After yielding the root, the caller
/// must compare its frontier again before writing. A caller-supplied lock is
/// never yielded; that conditional operation returns a retryable conflict.
async fn current_authority(
    instance: &Instance,
    root: &ID,
    mut guard: OwnedMutexGuard<()>,
    may_yield: bool,
    entry: &Entry,
    auth: &AuthSettings,
) -> Result<(OwnedMutexGuard<()>, Vec<OwnedMutexGuard<()>>)> {
    use crate::{
        auth::{
            crypto::verify_entry_signature,
            validation::delegation::{DelegationResolver, MAX_DELEGATION_STEPS},
        },
        transaction::TransactionError,
    };
    let SigKey::Delegation { path, hint } = &entry.auth().key else {
        return Err(TransactionError::EntryValidationFailed.into());
    };
    if path.is_empty() || path.len() > MAX_DELEGATION_STEPS {
        return Err(TransactionError::EntryValidationFailed.into());
    }
    // Only historically verified signatures reach this point. Deduplicate
    // path roots; the caller already owns the local root.
    let trees: std::collections::BTreeSet<_> = path
        .iter()
        .map(|step| &step.tree)
        .filter(|tree| *tree != root)
        .collect();
    let mut held = Vec::with_capacity(trees.len());
    'acquire: loop {
        for tree in &trees {
            let lock = instance.tree_lock(tree);
            if let Ok(proof) = lock.clone().try_lock_owned() {
                held.push(proof);
            } else {
                if !may_yield {
                    return Err(TransactionError::LocalAccountStateConflict.into());
                }
                held.clear();
                drop(guard);
                drop(lock.lock().await);
                guard = instance.tree_lock(root).lock_owned().await;
                continue 'acquire;
            }
        }
        break;
    }
    let candidates = DelegationResolver::new()
        .resolve_live_delegation_path(path, hint, auth, instance)
        .await?;
    let permitted = candidates.iter().any(|key| {
        key.grants_access()
            && (if entry.is_root() {
                key.effective_permission.can_admin()
            } else {
                key.effective_permission.can_write()
            })
            && verify_entry_signature(entry, &key.public_key).is_ok()
    });
    if !permitted {
        return Err(TransactionError::EntryValidationFailed.into());
    }
    Ok((guard, held))
}

pub(crate) enum ManagedWrite {
    Genesis,
    Append(ID),
}

/// Verify a managed write at the owner while the caller holds its root lock.
/// Ordinary entries keep the generic commit and verification paths.
pub(crate) async fn validate_managed_write(
    instance: &Instance,
    engine: &dyn BackendImpl,
    tree_id: &ID,
    entry: &Entry,
    guard: OwnedMutexGuard<()>,
    may_yield: bool,
) -> Result<(
    OwnedMutexGuard<()>,
    Vec<OwnedMutexGuard<()>>,
    Option<ManagedWrite>,
)> {
    use crate::transaction::TransactionError;

    if entry.is_instance_local_root() {
        let account = marker_account(entry)?;
        let auth = validate_genesis(entry, &account, &instance.id())?;
        entry.validate()?;
        if !crate::auth::AuthValidator::new()
            .validate_entry(entry, &auth, Some(instance))
            .await?
        {
            return Err(TransactionError::EntryValidationFailed.into());
        }
        let (guard, proof) =
            current_authority(instance, tree_id, guard, may_yield, entry, &auth).await?;
        return Ok((guard, proof, Some(ManagedWrite::Genesis)));
    }
    let Some(root) = entry.root() else {
        return Ok((guard, Vec::new(), None));
    };
    // The write lock must belong to the signed tree, not another envelope.
    if &root != tree_id {
        return Err(BackendError::EntryNotInTree {
            entry_id: entry.id(),
            tree_id: tree_id.clone(),
        }
        .into());
    }
    let genesis = match engine.get(&root).await {
        Ok(genesis) if genesis.is_instance_local_root() => genesis,
        Ok(_) => return Ok((guard, Vec::new(), None)),
        Err(error) if error.is_not_found() => return Ok((guard, Vec::new(), None)),
        Err(error) => return Err(error),
    };
    if !Database::open(instance, &root)
        .await?
        .validate_managed_append(entry)
        .await?
    {
        return Err(TransactionError::EntryValidationFailed.into());
    }
    let account = marker_account(&genesis)?;
    let auth = validate_genesis(&genesis, &account, &instance.id())?;
    let (guard, proof) =
        current_authority(instance, tree_id, guard, may_yield, entry, &auth).await?;
    // Contention on a proof tree may have required yielding the local lock.
    admit_append(instance, &genesis, entry).await?;
    Ok((guard, proof, Some(ManagedWrite::Append(account))))
}

/// Validate a published binding's genesis and open it with the signer's
/// actual delegated path, requiring verified state. Embedded opens validate
/// the stored genesis first; a connected client can fetch it only once open.
pub(super) async fn open_bound(
    instance: &Instance,
    signer: &AccountSigner,
    root: &ID,
) -> Result<Database> {
    #[cfg(all(unix, feature = "service"))]
    let embedded = instance.remote_connection().is_none();
    #[cfg(not(all(unix, feature = "service")))]
    let embedded = true;
    if embedded {
        let genesis = instance
            .require_local_engine()?
            .get(root)
            .await
            .map_err(|_| invalid("bound root is unavailable"))?;
        validate_genesis(&genesis, signer.account_id(), &instance.id())?;
    }
    let account_tips = signer
        .open_account(instance)
        .await?
        .database()
        .snapshot()
        .await?
        .into_tips();
    let local = signer.with_identity(local_identity(signer, account_tips));
    let database = local.open_database(instance, root).await?;
    if !embedded {
        let genesis = database
            .get_entry(root.clone())
            .await
            .map_err(|_| invalid("bound root is unavailable"))?;
        validate_genesis(&genesis, signer.account_id(), &instance.id())?;
    }
    if database.snapshot().await?.is_empty() {
        return Err(invalid("bound root has no verified state"));
    }
    Ok(database)
}

/// Public, non-secret working state for one Account on one Instance. It holds
/// no credential, bundle, unlock data or login field.
#[derive(Clone, Default, Debug, PartialEq)]
pub(crate) struct WorkingSet {
    pub keys: BTreeMap<String, KeyRow>,
    pub mappings: BTreeMap<String, MappingRow>,
    pub databases: BTreeMap<String, super::TrackedDatabase>,
    pub identities: BTreeMap<String, super::TrackedIdentity>,
}

/// Public key description; selection still intersects with held keys.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KeyRow {
    pub key_id: crate::auth::crypto::PublicKey,
    pub display_name: Option<String>,
    pub created_at: i64,
    pub last_used: Option<i64>,
    pub is_default: bool,
}

/// One `(target, public key)` signer choice. `None` is the key's direct identity.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MappingRow {
    pub database_id: ID,
    pub key_id: crate::auth::crypto::PublicKey,
    pub sigkey: Option<SigKey>,
}

const KEYS: &str = "keys";
const MAPPINGS: &str = "signer_mappings";
const TRACKED: &str = "tracked_databases";
const IDENTITIES: &str = "tracked_identities";

/// Stable composite primary key; independent pairs are independent rows.
pub(crate) fn mapping_row_key(database_id: &ID, key_id: &crate::auth::crypto::PublicKey) -> String {
    format!("{database_id} {key_id}")
}

async fn rows<T>(tx: &crate::Transaction, store: &str) -> Result<BTreeMap<String, T>>
where
    T: Serialize + for<'de> Deserialize<'de> + Clone + Send + Sync,
{
    Ok(tx
        .get_store::<Table<T>>(store)
        .await?
        .search(|_| true)
        .await?
        .into_iter()
        .collect())
}

/// A background read never provisions a root, opens a login bundle or drives
/// verification from inside a sync hook. Capture current device Read on the
/// locator's validated root before consulting any preference row.
async fn device_tracking_tx(
    instance: &Instance,
    account: &ID,
) -> Result<Option<crate::Transaction>> {
    let engine = instance.require_local_engine()?;
    let Some(root) = local_bound_root(instance, account).await? else {
        return Ok(None);
    };
    validate_genesis(&engine.get(&root).await?, account, &instance.id())?;
    let database = Database::open(instance, &root).await?;
    let cut = engine.verified_snapshot(&root).await?;
    if cut.is_empty() {
        return Err(invalid("bound root has no verified state"));
    }
    let settings = database.auth_settings_at(&cut).await?;
    let device = instance.signing_key()?.public_key();
    // Resolve the same one-hop device grant without the general live-key
    // adapter, which flattens delegation errors into InvalidAuthConfiguration.
    let step = DelegationStep {
        tree: account.clone(),
        tips: Vec::new(), // Live resolution selects the accepted Account frontier.
    };
    match DelegationResolver::new()
        .resolve_live_delegation_path(&[step], &KeyHint::from_pubkey(&device), &settings, instance)
        .await
    {
        Ok(grants) if select_effective_permission(&grants, &device).is_some() => {
            Ok(Some(database.new_transaction_at(&cut).await?))
        }
        Ok(_) => Ok(None), // The device grant exists but is not active.
        Err(Error::Auth(error)) if matches!(*error, AuthError::KeyNotFound { .. }) => Ok(None),
        Err(error) => Err(error),
    }
}

/// `None` means no binding or no device Read; an unverified or failed read is
/// not evidence of denial.
pub(crate) async fn read_tracking(
    instance: &Instance,
    account: &ID,
) -> Result<Option<BTreeMap<String, super::TrackedDatabase>>> {
    let Some(tx) = device_tracking_tx(instance, account).await? else {
        return Ok(None);
    };
    Ok(Some(rows(&tx, TRACKED).await?))
}

/// Daemon-only policy presence for fail-closed sync projection. The verified
/// working set supplies only target IDs here, never preference values or Read
/// authority. Calling this does not authorize opening the bound database.
pub(crate) async fn direct_policy_targets(instance: &Instance, account: &ID) -> Result<Vec<ID>> {
    let engine = instance.require_local_engine()?;
    let Some(root) = local_bound_root(instance, account).await? else {
        return Ok(Vec::new());
    };
    validate_genesis(&engine.get(&root).await?, account, &instance.id())?;
    let cut = engine.verified_snapshot(&root).await?;
    if cut.is_empty() {
        return Err(invalid("bound root has no verified state"));
    }
    let tx = Database::open(instance, &root)
        .await?
        .new_transaction_at(&cut)
        .await?;
    let tracked: Doc = tx.get_full_state(TRACKED).await?;
    tracked.keys().map(|id| ID::parse(id)).collect()
}

/// Read one linked target at use time: the durable combined settings were
/// computed at reconciliation, not at the current Account authority frontier.
pub(crate) async fn device_preference(
    instance: &Instance,
    account: &ID,
    target: &ID,
) -> Result<super::SyncSettings> {
    let tx = device_tracking_tx(instance, account)
        .await?
        .ok_or(crate::state::StateError::Denied)?;
    let row = tx
        .get_store::<Table<super::TrackedDatabase>>(TRACKED)
        .await?
        .get(target.to_string())
        .await?;
    if row.database_id != *target {
        return Err(invalid("tracking row is bound to another target"));
    }
    Ok(row.sync_settings)
}

async fn apply<T>(
    tx: &crate::Transaction,
    store: &str,
    before: &BTreeMap<String, T>,
    after: &BTreeMap<String, T>,
) -> Result<bool>
where
    T: Serialize + for<'de> Deserialize<'de> + Clone + Send + Sync + PartialEq,
{
    let mut changed = false;
    let table = tx.get_store::<Table<T>>(store).await?;
    for (key, row) in after {
        if before.get(key) != Some(row) {
            table.set(key, row.clone()).await?;
            changed = true;
        }
    }
    for key in before.keys().filter(|key| !after.contains_key(*key)) {
        // The verified before-state already established that this row exists.
        table.stage_delete(key)?;
        changed = true;
    }
    Ok(changed)
}

impl WorkingSet {
    /// Read every row at one verified cut of the local database.
    pub(crate) async fn read(database: &Database) -> Result<Self> {
        Self::read_at(database, &database.local_account_snapshot().await?).await
    }

    /// Resolve a new handle's identity from just the held keys and requested
    /// target, at one verified cut. An unheld or undescribed key is inert.
    pub(crate) async fn resolve_mapping(
        database: &Database,
        target: &ID,
        held: impl IntoIterator<Item = crate::auth::crypto::PublicKey>,
    ) -> Result<Option<(crate::auth::crypto::PublicKey, SigKey)>> {
        let snapshot = database.local_account_snapshot().await?;
        if snapshot.is_empty() {
            return Err(invalid(
                "local Account state database has no verified state",
            ));
        }
        let tx = database.new_transaction_at(&snapshot).await?;
        let keys = tx.get_store::<Table<KeyRow>>(KEYS).await?;
        let mappings = tx.get_store::<Table<MappingRow>>(MAPPINGS).await?;
        for key in held {
            let row = match mappings.get(mapping_row_key(target, &key)).await {
                Ok(row) => row,
                Err(crate::Error::Store(error)) if error.is_not_found() => continue,
                Err(error) => return Err(error),
            };
            if &row.database_id != target || row.key_id != key {
                return Err(invalid("signer mapping is bound to a different pair"));
            }
            let description = match keys.get(key.to_string()).await {
                Ok(description) => description,
                Err(crate::Error::Store(error)) if error.is_not_found() => continue,
                Err(error) => return Err(error),
            };
            if description.key_id != key {
                return Err(invalid("key row is bound to a different key"));
            }
            let identity = row.sigkey.unwrap_or_else(|| SigKey::from_pubkey(&key));
            return Ok(Some((key, identity)));
        }
        Ok(None)
    }

    pub(crate) async fn read_at(database: &Database, snapshot: &Snapshot) -> Result<Self> {
        if snapshot.is_empty() {
            return Err(invalid(
                "local Account state database has no verified state",
            ));
        }
        let tx = database.new_transaction_at(snapshot).await?;
        Ok(Self {
            keys: rows(&tx, KEYS).await?,
            mappings: rows(&tx, MAPPINGS).await?,
            databases: rows(&tx, TRACKED).await?,
            identities: rows(&tx, IDENTITIES).await?,
        })
    }

    /// Write only the rows that differ from `before` in one signed commit.
    /// The signed parents carry the exact observation against which the edit
    /// ran to the writer, which refuses stale submissions before storage.
    pub(crate) async fn write_changes(
        &self,
        database: &Database,
        snapshot: &Snapshot,
        before: &Self,
    ) -> Result<()> {
        let tx = database.new_transaction_at(snapshot).await?;
        let mut changed = apply(&tx, KEYS, &before.keys, &self.keys).await?;
        changed |= apply(&tx, MAPPINGS, &before.mappings, &self.mappings).await?;
        changed |= apply(&tx, TRACKED, &before.databases, &self.databases).await?;
        changed |= apply(&tx, IDENTITIES, &before.identities, &self.identities).await?;
        if changed {
            tx.commit_working_set().await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        NewAccount,
        auth::{AuthKey, crypto::PrivateKey},
        backend::database::InMemory,
    };
    use std::sync::{Arc, OnceLock};
    use tokio::sync::Barrier;

    tokio::task_local! {
        static PUBLICATION_RACE: (Arc<Barrier>, Arc<OnceLock<ID>>);
    }

    pub(super) async fn wait_for_publication_race(candidate: &ID) {
        if let Ok(gate) = PUBLICATION_RACE.try_with(|(gate, observed)| {
            observed.set(candidate.clone()).unwrap();
            gate.clone()
        }) {
            gate.wait().await;
        }
    }

    /// A fresh managed Instance and an Account without a local locator yet.
    async fn managed_instance() -> (Instance, AccountSigner, Database) {
        use crate::backend::BackendImpl;

        let engine = InMemory::new();
        engine.activate_managed_local_account_state().await.unwrap();
        let (instance, _) = Instance::create_backend(
            Box::new(engine),
            NewAccount::passwordless("bootstrap-admin"),
        )
        .await
        .unwrap();
        let key = PrivateKey::generate();
        let account = Database::create(&instance, key.clone(), Doc::new())
            .await
            .unwrap();
        let signer = AccountSigner::new(account.root_id().clone(), key);
        (instance, signer, account)
    }

    fn flag_managed(instance: &Instance) {
        instance
            .require_local_engine()
            .unwrap()
            .as_any()
            .downcast_ref::<InMemory>()
            .unwrap()
            .inner
            .write()
            .unwrap()
            .managed_account_state = true;
    }

    async fn grant(account: &Database, key: &PrivateKey, permission: Permission) {
        let public = key.public_key();
        account
            .with_transaction(|tx| {
                let public = public.clone();
                async move {
                    tx.get_settings()?
                        .set_auth_key(&public, AuthKey::active(None, permission))
                        .await
                }
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn logins_sharing_an_account_resolve_one_root_and_it_never_syncs() {
        let (instance, first, account) = managed_instance().await;
        let other_key = PrivateKey::generate();
        grant(&account, &other_key, Permission::Admin(5)).await;
        let second = AccountSigner::new(account.root_id().clone(), other_key);

        // Force both distinct candidates past the unlocked absent read before
        // either enters the proof-locked check and CAS. Waiting inside that
        // critical section would deadlock on the shared Account proof lock.
        let gate = Arc::new(Barrier::new(2));
        let first_candidate = Arc::new(OnceLock::new());
        let second_candidate = Arc::new(OnceLock::new());
        let (a, b) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(
                PUBLICATION_RACE.scope(
                    (gate.clone(), first_candidate.clone()),
                    open_or_provision(&instance, &first)
                ),
                PUBLICATION_RACE.scope(
                    (gate, second_candidate.clone()),
                    open_or_provision(&instance, &second)
                ),
            )
        })
        .await
        .expect("both contenders must observe an absent binding");
        let (a, b) = (a.unwrap(), b.unwrap());
        let first_candidate = first_candidate.get().unwrap();
        let second_candidate = second_candidate.get().unwrap();
        assert_ne!(first_candidate, second_candidate);
        assert_eq!(a.root_id(), b.root_id());
        let orphan = if a.root_id() == first_candidate {
            second_candidate
        } else {
            assert_eq!(a.root_id(), second_candidate);
            first_candidate
        };
        let engine = instance.require_local_engine().unwrap();
        assert_eq!(
            local_bound_root(&instance, account.root_id())
                .await
                .unwrap()
                .as_ref(),
            Some(a.root_id())
        );
        assert_eq!(
            engine.snapshot(orphan).await.unwrap(),
            Snapshot::from(vec![orphan.clone()])
        );
        assert!(
            crate::sync::utils::require_network_root(engine.as_ref(), orphan)
                .await
                .is_err(),
            "an unpublished orphan is still excluded from network sync"
        );

        // Each signer writes through its own delegated path.
        for (database, signer) in [(&a, &first), (&b, &second)] {
            let tx = database.new_transaction().await.unwrap();
            let row = key_row(signer.signing_key(), "login key");
            tx.get_store::<Table<KeyRow>>(KEYS)
                .await
                .unwrap()
                .set(row.key_id.to_string(), row)
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }

        let engine = instance.require_local_engine().unwrap();
        let genesis = engine.get(a.root_id()).await.unwrap();
        assert!(genesis.is_instance_local_root());
        assert!(
            crate::sync::utils::require_network_root(engine.as_ref(), a.root_id())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn locator_publication_checks_current_admin_without_invalidating_history() {
        let (instance, _, account) = managed_instance().await;
        let key = PrivateKey::generate();
        grant(&account, &key, Permission::Admin(5)).await;
        let signer = AccountSigner::new(account.root_id().clone(), key.clone());
        let candidate = provision_candidate(&instance, &signer).await.unwrap();
        grant(&account, &key, Permission::Read).await;
        assert!(
            candidate
                .verify_entry_signature(candidate.root_id().clone())
                .await
                .unwrap()
        );
        assert!(
            publish(&instance, account.root_id(), candidate.root_id())
                .await
                .is_err()
        );
        assert!(
            local_bound_root(&instance, account.root_id())
                .await
                .unwrap()
                .is_none()
        );
        grant(&account, &key, Permission::Admin(5)).await;
        assert_eq!(
            publish(&instance, account.root_id(), candidate.root_id())
                .await
                .unwrap(),
            *candidate.root_id()
        );
    }

    #[tokio::test]
    async fn interrupted_provision_reopens_without_adopting_the_unbound_genesis() {
        let (instance, signer, _) = managed_instance().await;
        let candidate = provision_candidate(&instance, &signer).await.unwrap();
        let root = candidate.root_id().clone();
        let empty = candidate.snapshot().await.unwrap();
        let mut edit = WorkingSet::default();
        let descriptor = key_row(signer.signing_key(), "unpublished");
        edit.keys.insert(descriptor.key_id.to_string(), descriptor);
        assert!(
            edit.write_changes(&candidate, &empty, &WorkingSet::default())
                .await
                .is_err()
        );
        assert_eq!(candidate.snapshot().await.unwrap(), empty);
        assert!(
            local_bound_root(&instance, signer.account_id())
                .await
                .unwrap()
                .is_none()
        );

        // Checkpoint an interruption after genesis, before locator CAS.
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("state.json");
        instance.snapshot_to_path(&path).unwrap();
        drop(instance);
        let reopened =
            Instance::open_backend(Box::new(InMemory::load_from_file(&path).await.unwrap()))
                .await
                .unwrap();
        let engine = reopened.require_local_engine().unwrap();
        assert!(engine.get(&root).await.unwrap().is_instance_local_root());
        assert!(
            local_bound_root(&reopened, signer.account_id())
                .await
                .unwrap()
                .is_none()
        );
        let winner = open_or_provision(&reopened, &signer).await.unwrap();
        assert_ne!(&root, winner.root_id());
        assert_eq!(
            publish(&reopened, signer.account_id(), &root)
                .await
                .unwrap(),
            *winner.root_id()
        );
        assert_eq!(engine.snapshot(&root).await.unwrap(), empty);
    }

    #[tokio::test]
    async fn distinct_accounts_and_instances_get_distinct_roots() {
        let (instance, owner, account) = managed_instance().await;
        let local = open_or_provision(&instance, &owner).await.unwrap();

        // A sibling Account held by the same key gets its own root, and the
        // owner's path cannot open it.
        let key = owner.signing_key().clone();
        let sibling = Database::create(&instance, key.clone(), Doc::new())
            .await
            .unwrap();
        let sibling_signer = AccountSigner::new(sibling.root_id().clone(), key.clone());
        let sibling_local = open_or_provision(&instance, &sibling_signer).await.unwrap();
        assert_ne!(local.root_id(), sibling_local.root_id());
        let account_tips = account.snapshot().await.unwrap().into_tips();
        let cross = owner.with_identity(local_identity(&owner, account_tips));
        assert!(
            cross
                .open_database(&instance, sibling_local.root_id())
                .await
                .is_err(),
            "an Account path must not open a sibling's local root"
        );

        // The same Account on a second Instance provisions its own root.
        let (second, _) = Instance::create_backend(
            Box::new(InMemory::new()),
            NewAccount::passwordless("second-admin"),
        )
        .await
        .unwrap();
        let entries = instance
            .require_local_engine()
            .unwrap()
            .get_tree(account.root_id())
            .await
            .unwrap();
        second
            .put_remote_entries(account.root_id(), entries)
            .await
            .unwrap();
        flag_managed(&second);
        let remote_local = open_or_provision(&second, &owner).await.unwrap();
        assert_ne!(remote_local.root_id(), local.root_id());
        assert!(
            second
                .require_local_engine()
                .unwrap()
                .get(local.root_id())
                .await
                .unwrap_err()
                .is_not_found()
        );
    }

    #[tokio::test]
    async fn native_storage_present_broken_slots_and_non_admins_fail_closed() {
        let (native, session) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("n"))
                .await
                .unwrap();
        let signer = AccountSigner::new(
            session.account().id().clone(),
            session
                .get_signing_key(&session.get_default_key().unwrap())
                .unwrap(),
        );
        assert!(open_or_provision(&native, &signer).await.is_err());
        let engine = native.require_local_engine().unwrap();
        assert!(
            engine
                .local_account_record(&locator_name(signer.account_id()))
                .await
                .unwrap()
                .is_none()
        );

        // A writer cannot author the owner genesis or publish a binding.
        let (instance, owner, account) = managed_instance().await;
        let writer_key = PrivateKey::generate();
        grant(&account, &writer_key, Permission::Write(10)).await;
        let writer = AccountSigner::new(account.root_id().clone(), writer_key);
        assert!(open_or_provision(&instance, &writer).await.is_err());
        let engine = instance.require_local_engine().unwrap();
        let name = locator_name(account.root_id());
        assert!(engine.local_account_record(&name).await.unwrap().is_none());

        // A present slot naming an ordinary database is an error, not first use.
        let control = Database::create(&instance, owner.signing_key().clone(), Doc::new())
            .await
            .unwrap();
        let broken = serde_json::to_vec(&Locator {
            version: LOCATOR_VERSION,
            account_id: account.root_id().clone(),
            root_id: control.root_id().clone(),
        })
        .unwrap();
        assert!(
            engine
                .compare_exchange_local_account_record(&name, None, &broken)
                .await
                .unwrap()
        );
        let error = open_or_provision(&instance, &owner).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("not a local Account state genesis")
        );
        assert_eq!(
            engine.local_account_record(&name).await.unwrap(),
            Some(broken)
        );
    }

    fn key_row(key: &PrivateKey, label: &str) -> KeyRow {
        KeyRow {
            key_id: key.public_key(),
            display_name: Some(label.to_owned()),
            created_at: 1,
            last_used: None,
            is_default: false,
        }
    }

    #[tokio::test]
    async fn working_set_rows_round_trip_and_independent_edits_merge() {
        let (instance, owner, account) = managed_instance().await;
        let other_key = PrivateKey::generate();
        grant(&account, &other_key, Permission::Admin(5)).await;
        let other = AccountSigner::new(account.root_id().clone(), other_key.clone());
        let first = open_or_provision(&instance, &owner).await.unwrap();
        let second = open_or_provision(&instance, &other).await.unwrap();
        let initial_cut = first.snapshot().await.unwrap();
        let empty = WorkingSet::read(&first).await.unwrap();
        assert_eq!(empty, WorkingSet::default());

        let target_a = ID::from_bytes("target-a");
        let target_b = ID::from_bytes("target-b");
        let owner_key = owner.signing_key().clone();
        // Two sessions edit different pairs from the same observation.
        let mut left = empty.clone();
        left.keys.insert(
            owner_key.public_key().to_string(),
            key_row(&owner_key, "laptop"),
        );
        left.mappings.insert(
            mapping_row_key(&target_a, &owner_key.public_key()),
            MappingRow {
                database_id: target_a.clone(),
                key_id: owner_key.public_key(),
                sigkey: None,
            },
        );
        let mut right = empty.clone();
        right.mappings.insert(
            mapping_row_key(&target_b, &other_key.public_key()),
            MappingRow {
                database_id: target_b.clone(),
                key_id: other_key.public_key(),
                sigkey: Some(SigKey::from_pubkey(&other_key.public_key())),
            },
        );
        left.write_changes(&first, &initial_cut, &empty)
            .await
            .unwrap();
        let current_cut = second.snapshot().await.unwrap();
        let engine = instance.require_local_engine().unwrap();
        assert!(matches!(
            right.write_changes(&second, &initial_cut, &empty).await,
            Err(crate::Error::Transaction(error))
                if matches!(*error, crate::transaction::TransactionError::LocalAccountStateConflict)
        ));
        assert_eq!(engine.snapshot(first.root_id()).await.unwrap(), current_cut);
        // The caller can re-read and apply the independent edit to the winner.
        let before = WorkingSet::read_at(&second, &current_cut).await.unwrap();
        let mut next = before.clone();
        next.mappings.extend(right.mappings);
        next.write_changes(&second, &current_cut, &before)
            .await
            .unwrap();

        let merged = WorkingSet::read(&second).await.unwrap();
        assert_eq!(merged.keys, left.keys);
        assert_eq!(merged.mappings.len(), 2, "independent pairs both survive");
        assert_eq!(WorkingSet::read(&first).await.unwrap(), merged);

        // Removing one pair leaves the other and writes nothing else.
        let mut removed = merged.clone();
        removed
            .mappings
            .remove(&mapping_row_key(&target_a, &owner_key.public_key()));
        removed
            .write_changes(&first, &first.snapshot().await.unwrap(), &merged)
            .await
            .unwrap();
        let after = WorkingSet::read(&second).await.unwrap();
        assert_eq!(after, removed);
        let tips = first.snapshot().await.unwrap();
        after.write_changes(&first, &tips, &after).await.unwrap();
        assert_eq!(
            first.snapshot().await.unwrap(),
            tips,
            "no-op writes nothing"
        );

        // No credential material reaches the history. Positive control: the
        // scanner detects the fixture key in an in-memory Entry carrying it.
        let secret = owner_key.to_prefixed_string();
        let leaks = |entry: &crate::Entry| {
            let needle = secret.as_bytes();
            entry
                .subtrees()
                .iter()
                .filter_map(|name| entry.data(name).ok())
                .chain(entry.metadata())
                .any(|bytes| bytes.windows(needle.len()).any(|w| w == needle))
        };
        let contaminated = crate::Entry::root_builder()
            .set_subtree_data(KEYS, secret.as_bytes().to_vec())
            .build()
            .unwrap();
        assert!(leaks(&contaminated), "scanner must detect a planted key");
        let engine = instance.require_local_engine().unwrap();
        let history = engine.get_tree(first.root_id()).await.unwrap();
        assert!(history.len() > 3);
        for entry in history {
            assert!(!leaks(&entry), "private key bytes in a local Entry");
        }
    }
}
