//! Immutable history bounds shared by proof discovery and serving.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::{
    Entry, Error, Instance, Result, Snapshot,
    auth::{
        AuthError, AuthSettings, DelegationStep, Permission, SigKey, crypto::PublicKey,
        permission::clamp_permission, validation::floors::DerivedFloors,
    },
    backend::VerificationStatus,
    constants::SETTINGS,
    crdt::{Codec, Doc, doc::Value, traits::CRDT},
    database::fold_settings_entries,
    entry::ID,
};

/// Serving authority requires the complete locally Verified snapshot, not just
/// a verified tip or the requester's claim about its ancestry.
pub(super) async fn verified_entries(
    instance: &Instance,
    tree: &ID,
    snapshot: &Snapshot,
) -> Result<Vec<Entry>> {
    let backend = instance.require_local_engine()?;
    DerivedFloors::verified_history(backend.as_ref(), tree, snapshot).await
}

#[derive(Default)]
pub(super) struct HistoryDependencies {
    pub required: BTreeMap<ID, Vec<(Snapshot, Snapshot)>>,
    pub direct: BTreeSet<ID>,
    pub paths: Vec<(Snapshot, Vec<DelegationStep>)>,
}

/// Snapshot references required by the selected history: configured pointers
/// and every step of its signed delegation claims. On the client these are
/// acquisition hints only. The server calls this only on Verified history;
/// verification has already proved all declared/claimed paths and floors.
pub(super) async fn required_snapshots(
    instance: &Instance,
    tree: &ID,
    snapshot: &Snapshot,
) -> Result<HistoryDependencies> {
    let backend = instance.require_local_engine()?;
    let entries = backend.get_tree_from_tips(tree, snapshot).await?;
    let mut states: HashMap<ID, Doc> = HashMap::new();
    let mut dependencies = HistoryDependencies::default();
    for entry in entries {
        if backend.get_verification_status(&entry.id()).await? == VerificationStatus::Failed {
            continue;
        }
        let witness = Snapshot::from(vec![entry.id()]);
        let mut state = Doc::new();
        for parent in entry.parents()? {
            if let Some(doc) = states.get(&parent) {
                state = state.merge(doc)?;
            }
        }
        if let Ok(data) = entry.data(SETTINGS) {
            state = state.merge(&Doc::decode(data)?)?;
        }
        let auth = match state.get("auth") {
            Some(Value::Doc(doc)) => AuthSettings::from(doc.clone()),
            _ => AuthSettings::new(),
        };
        for (root, reference) in auth.get_all_delegated_trees()? {
            dependencies.direct.insert(root.clone());
            dependencies
                .required
                .entry(root)
                .or_default()
                .push((reference.tree.tips.into(), witness.clone()));
        }
        if let SigKey::Delegation { path, .. } = &entry.auth().key {
            if let Some(step) = path.first() {
                dependencies.direct.insert(step.tree.clone());
                dependencies
                    .required
                    .entry(step.tree.clone())
                    .or_default()
                    .push((step.tips.clone().into(), witness.clone()));
            }
            dependencies.paths.push((witness, path.clone()));
        }
        states.insert(entry.id(), state);
    }
    for snapshots in dependencies.required.values_mut() {
        snapshots.sort_by(|a, b| a.0.tips().cmp(b.0.tips()));
        snapshots.dedup_by(|a, b| a.0 == b.0);
    }
    Ok(dependencies)
}

pub(super) fn public_read(auth: &AuthSettings) -> bool {
    auth.as_doc().is_empty() || auth.get_global_permission().is_some()
}

/// Pubkey-only discovery remains one hop. Use the evaluating database's
/// Verified cut and its own effective frontier, including signed advances
/// that leave the configured grant unchanged. A child head or requester tip
/// does not confer authority.
pub(super) async fn grants_at(
    instance: &Instance,
    tree: &ID,
    snapshot: &Snapshot,
    auth: &AuthSettings,
    key: &PublicKey,
    required: Permission,
) -> Result<bool> {
    if auth
        .find_all_sigkeys_for_pubkey(key)
        .first()
        .is_some_and(|(_, p)| *p >= required)
    {
        return Ok(true);
    }
    let declarations = auth.get_all_delegated_trees()?;
    if declarations
        .values()
        .all(|r| r.permission_bounds.max < required)
    {
        return Ok(false);
    }
    let floors =
        DerivedFloors::at_verified_cut(instance.require_local_engine()?, tree, snapshot).await?;
    for (root, reference) in declarations {
        if root != reference.tree.root || reference.permission_bounds.max < required {
            continue;
        }
        let entries = match verified_entries(instance, &root, &floors.floor_for(&root)).await {
            Ok(entries) => entries,
            // Neither pending nor proven-invalid evidence can grant Read via
            // this path. An independent, locally proven grant can still apply.
            Err(Error::Auth(e))
                if matches!(
                    *e,
                    AuthError::DelegatedTreeUnsynced { .. }
                        | AuthError::InvalidDelegationTips { .. }
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e),
        };
        let delegated = fold_settings_entries(&entries)?;
        // The Identity's wildcard is not membership in the delegating database.
        match delegated.get_key_by_pubkey(key) {
            Ok(member)
                if member.is_active()
                    && clamp_permission(*member.permissions(), &reference.permission_bounds)
                        >= required =>
            {
                return Ok(true);
            }
            Ok(_) => {}
            Err(Error::Auth(e)) if matches!(*e, AuthError::KeyNotFound { .. }) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(false)
}

pub(super) async fn can_read_at(
    instance: &Instance,
    tree: &ID,
    cut: &Snapshot,
    key: &PublicKey,
) -> Result<bool> {
    Ok(read_access_at(instance, tree, cut, Some(key)).await? != ReadAccess::Denied)
}

#[derive(PartialEq, Eq)]
pub(super) enum ReadAccess {
    Public,
    Recipient,
    Denied,
}

pub(super) async fn read_access_at(
    instance: &Instance,
    tree: &ID,
    cut: &Snapshot,
    key: Option<&PublicKey>,
) -> Result<ReadAccess> {
    let auth = fold_settings_entries(&verified_entries(instance, tree, cut).await?)?;
    if public_read(&auth) {
        return Ok(ReadAccess::Public);
    }
    if let Some(key) = key
        && grants_at(instance, tree, cut, &auth, key, Permission::Read).await?
    {
        return Ok(ReadAccess::Recipient);
    }
    Ok(ReadAccess::Denied)
}
