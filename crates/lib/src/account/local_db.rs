//! Admission and policy reads for the Instance-local working database. A portable Account owns
//! the Auth, but neither its history nor the login directory owns the binding.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tokio::sync::OwnedMutexGuard;

use super::AccountError::InvalidLocalState;
use crate::{
    Database, Entry, Error, ID, Instance, Result, Snapshot,
    account::SyncSettings,
    auth::{
        AuthError, AuthSettings, DelegatedTreeRef, DelegationStep, KeyHint, Permission,
        PermissionBounds, PublicKey, SigKey, TreeReference,
        validation::{
            delegation::{DelegationResolver, MAX_DELEGATION_STEPS},
            permissions::{resolve_identity_permission, select_effective_permission},
        },
        verify_entry_signature,
    },
    backend::{BackendError, VerificationStatus},
    constants::{LOCAL_ACCOUNT_STATE, ROOT, SETTINGS},
    crdt::{Codec, Doc},
    instance::EntryWrite,
    transaction::TransactionError::{EntryValidationFailed, LocalAccountStateConflict},
};

pub(crate) mod fixture;
pub(crate) mod rows;
#[cfg(test)]
use fixture::transaction;
#[cfg(test)]
mod tests;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    instance: PublicKey,
    account: ID,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Locator {
    account: ID,
    root: ID,
}

fn slot(account: &ID) -> String {
    format!("account-db:{account}")
}

pub(crate) async fn binding(instance: &Instance, account: &ID) -> Result<Option<ID>> {
    instance.require_working_storage()?;
    let Some(bytes) = instance
        .require_local_engine()?
        .local_account_record(&slot(account))
        .await?
    else {
        return Ok(None);
    };
    let locator: Locator = serde_json::from_slice(&bytes).map_err(|_| InvalidLocalState)?;
    if locator.account != *account {
        return Err(InvalidLocalState.into());
    }
    Ok(Some(locator.root))
}

/// Validate the bound root and select its cut while holding its tree lock.
async fn bound_cut(
    instance: &Instance,
    account: &ID,
    root: &ID,
) -> Result<(AuthSettings, Snapshot)> {
    let engine = instance.require_local_engine()?;
    let entry = engine.get(root).await?;
    let (owner, auth) = owner(instance, &entry)?;
    let cut = engine.verified_snapshot(root).await?;
    if owner != *account
        || entry.id_ref() != root
        || cut.is_empty()
        || engine.get_verification_status(root).await? != VerificationStatus::Verified
        || engine.non_failed_snapshot(root).await? != cut
    {
        return Err(InvalidLocalState.into());
    }
    Ok((auth, cut))
}

/// Failure to establish Read does not erase a known set of direct policies.
#[derive(Default, Debug)]
pub(crate) struct Policy {
    pub rows: BTreeMap<ID, SyncSettings>,
    pub retry: Option<Error>,
}

/// Read policy for one exact Account. A missing binding has no opinion. A
/// denied device still supplies explicit disables for its bound tracking keys.
pub(crate) async fn policy(instance: &Instance, account: &ID) -> Result<Policy> {
    let Some(root) = binding(instance, account).await? else {
        return Ok(Policy::default());
    };
    let _guard = instance.tree_lock(&root).lock_owned().await;
    let (auth, cut) = bound_cut(instance, account, &root).await?;
    let tx = Database::open(instance, &root)
        .await?
        .new_transaction_at(&cut)
        .await?;
    // Fold the ordinary verified Doc for presence (including tombstones).
    // Table JSON values remain opaque until device authorization.
    let tracked: Doc = tx.get_full_state(rows::TRACKED_DATABASES).await?;
    let read = device_read(instance, account, &auth).await;
    Ok(Policy {
        rows: rows::policy(&tracked, matches!(read, Ok(true)))?,
        retry: read.err(),
    })
}

async fn device_read(instance: &Instance, account: &ID, auth: &AuthSettings) -> Result<bool> {
    // Never wait on a second lock while holding the working root lock.
    let _account_guard = instance
        .tree_lock(account)
        .try_lock_owned()
        .map_err(|_| LocalAccountStateConflict)?;
    // Enforce the working root's delegation floor as well as current Read.
    let step = DelegationStep {
        tree: account.clone(),
        tips: Vec::new(),
    };
    let device = instance.id();
    match DelegationResolver::new()
        .resolve_live_delegation_path(&[step], &KeyHint::from_pubkey(&device), auth, instance)
        .await
    {
        Ok(grants) => Ok(select_effective_permission(&grants, &device).is_some()),
        Err(Error::Auth(error)) if matches!(*error, AuthError::KeyNotFound { .. }) => Ok(false),
        Err(error) => Err(error),
    }
}

pub(crate) fn marked(entry: &Entry) -> bool {
    entry.root().is_none() && entry.in_subtree(LOCAL_ACCOUNT_STATE)
}

/// Missing genesis is possible during ordinary out-of-order ingestion. Don't
/// confuse any other read failure with an ordinary tree.
pub(crate) async fn genesis(instance: &Instance, root: &ID) -> Result<Option<Entry>> {
    match instance.get(root).await {
        Ok(entry) => Ok(marked(&entry).then_some(entry)),
        Err(crate::Error::Backend(e)) if matches!(&*e, BackendError::EntryNotFound { id } if id == root) => {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn owner_auth(step: &DelegationStep) -> Result<AuthSettings> {
    let mut auth = AuthSettings::new();
    auth.add_delegated_tree(DelegatedTreeRef {
        tree: TreeReference {
            root: step.tree.clone(),
            tips: step.tips.clone(),
        },
        permission_bounds: PermissionBounds {
            max: Permission::Admin(0),
            min: None,
        },
    })?;
    Ok(auth)
}

fn settings(auth: &AuthSettings) -> Doc {
    let mut doc = Doc::new();
    doc.set("auth", auth.as_doc().clone());
    doc
}

fn path(identity: &SigKey) -> Result<&[DelegationStep]> {
    match identity {
        SigKey::Delegation { path, .. } if (1..=MAX_DELEGATION_STEPS).contains(&path.len()) => {
            Ok(path)
        }
        _ => Err(InvalidLocalState.into()),
    }
}

/// Compare the entire settings document, not just the grants we can parse.
/// The initial signed Account proof is also the immutable delegation floor.
fn owner(instance: &Instance, root: &Entry) -> Result<(ID, AuthSettings)> {
    let step = &path(&root.auth().key)?[0];
    let marker: Marker =
        serde_json::from_slice(root.data(LOCAL_ACCOUNT_STATE)?).map_err(|_| InvalidLocalState)?;
    let auth = owner_auth(step)?;
    if !root.is_root()
        || root.subtrees().len() != 3
        || root.data(ROOT)? != b"\"\""
        || marker.instance != instance.id()
        || marker.account != step.tree
        || Doc::decode(root.data(SETTINGS)?)? != settings(&auth)
    {
        return Err(InvalidLocalState.into());
    }
    Ok((marker.account, auth))
}

/// Called with the working root locked. Never wait on a second tree under
/// that lock: a contended proof means retry the whole conditional operation.
fn lock_path(instance: &Instance, steps: &[DelegationStep]) -> Result<Vec<OwnedMutexGuard<()>>> {
    steps
        .iter()
        .map(|step| {
            instance
                .tree_lock(&step.tree)
                .try_lock_owned()
                .map_err(|_| LocalAccountStateConflict.into())
        })
        .collect()
}

async fn live_permission(
    instance: &Instance,
    entry: &Entry,
    auth: &AuthSettings,
) -> Result<Permission> {
    let identity = &entry.auth().key;
    let key = identity
        .hint()
        .pubkey
        .as_ref()
        .ok_or(EntryValidationFailed)?;
    verify_entry_signature(entry, key)?;
    resolve_identity_permission(key, identity, auth, Some(instance)).await
}

/// Only admission can authorize the single-transaction storage path.
pub(crate) struct WorkingProof {
    _locks: Vec<OwnedMutexGuard<()>>,
}

/// Instance::put_entry is also a raw import boundary. Neither a caller's
/// Verified label nor a valid historical pin suffices for a working write.
/// Keep the returned proof locks through storage and status publication.
pub(crate) async fn admit(
    instance: &Instance,
    tree: &ID,
    entry: &Entry,
    write: &EntryWrite,
) -> Result<Option<WorkingProof>> {
    if instance.backend().local_engine().is_none() {
        return Ok(None); // The daemon owns admission.
    }
    let stored;
    let root = if let Some(id) = entry.root() {
        if id != *tree {
            return Err(BackendError::EntryNotInTree {
                entry_id: entry.id(),
                tree_id: tree.clone(),
            }
            .into());
        }
        let Some(found) = genesis(instance, tree).await? else {
            return Ok(None);
        };
        stored = found;
        &stored
    } else if marked(entry) {
        entry
    } else {
        return Ok(None);
    };

    instance.require_working_storage()?;
    if matches!(write, EntryWrite::Import(..)) || root.id_ref() != tree {
        return Err(InvalidLocalState.into());
    }
    #[cfg(all(unix, feature = "service"))]
    if matches!(write, EntryWrite::WorkingSubmit) {
        // Unlike an embedded Transaction, a wire Submit has not yet passed
        // local structure and ancestry checks. Only genesis carries Settings.
        entry.validate()?;
        let db = Database::from_parts(
            tree.clone(),
            instance.downgrade(),
            instance.backend().clone(),
        );
        let pin: crate::transaction::EntryMetadata =
            serde_json::from_slice(entry.metadata().ok_or(EntryValidationFailed)?)?;
        let expected = if entry.is_root() {
            Snapshot::EMPTY
        } else {
            Snapshot::from([tree.clone()])
        };
        if pin.settings_snapshot != expected || !db.validate_entry_parents(entry).await? {
            return Err(EntryValidationFailed.into());
        }
    }
    let (account, auth) = owner(instance, root)?;
    let engine = instance.require_local_engine()?;
    let steps = path(&entry.auth().key)?;
    let proof = lock_path(instance, steps)?;
    let permission = live_permission(instance, entry, &auth).await?;
    for step in steps {
        if engine.verified_snapshot(&step.tree).await? != Snapshot::from(&step.tips) {
            return Err(LocalAccountStateConflict.into());
        }
    }
    if entry.is_root() {
        if !permission.can_admin() || !engine.snapshot(tree).await?.is_empty() {
            return Err(EntryValidationFailed.into());
        }
    } else {
        if !permission.can_write() || binding(instance, &account).await?.as_ref() != Some(tree) {
            return Err(EntryValidationFailed.into());
        }
        let parents = Snapshot::from(entry.parents()?);
        if parents.is_empty()
            || parents != engine.verified_snapshot(tree).await?
            || parents != engine.non_failed_snapshot(tree).await?
        {
            return Err(LocalAccountStateConflict.into());
        }
        rows::validate(entry)?;
    }
    Ok(Some(WorkingProof { _locks: proof }))
}
