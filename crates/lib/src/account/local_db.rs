//! Admission for the Instance-local working database. A portable Account owns
//! the Auth, but neither its history nor the login directory owns the binding.

use serde::{Deserialize, Serialize};
use tokio::sync::OwnedMutexGuard;

use super::AccountError::InvalidLocalState;
use crate::{
    Entry, ID, Instance, Result, Snapshot,
    auth::{
        AuthSettings, DelegatedTreeRef, DelegationStep, Permission, PermissionBounds, PublicKey,
        SigKey, TreeReference,
        validation::{delegation::MAX_DELEGATION_STEPS, permissions::resolve_identity_permission},
        verify_entry_signature,
    },
    backend::BackendError,
    constants::{LOCAL_ACCOUNT_STATE, ROOT, SETTINGS},
    crdt::{Codec, Doc},
    instance::EntryWrite,
    transaction::TransactionError::{EntryValidationFailed, LocalAccountStateConflict},
};

#[cfg(test)]
mod fixture;
mod rows;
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

async fn binding(instance: &Instance, account: &ID) -> Result<Option<ID>> {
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
    if !matches!(write, EntryWrite::Commit) || root.id_ref() != tree {
        return Err(InvalidLocalState.into());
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
