//! Immutable history bounds shared by proof discovery and serving.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    sync::{Arc, Mutex},
};

mod producer;
pub(super) use producer::{WalkLimits, direct_policy_settings, serve_main};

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

/// Per-engine, disposable settings folds, never cached permission decisions.
/// Bound both the number of trees and the size of each retained projection.
#[derive(Default)]
pub(super) struct SettingsCache {
    folds: Mutex<VecDeque<(ID, Snapshot, Arc<AuthSettings>)>>,
    #[cfg(test)]
    pub(super) scans: std::sync::atomic::AtomicUsize,
}

impl SettingsCache {
    async fn load(
        &self,
        instance: &Instance,
        tree: &ID,
        cut: &Snapshot,
    ) -> Result<Arc<AuthSettings>> {
        let backend = instance.require_local_engine()?;
        let previous = self
            .folds
            .lock()
            .unwrap()
            .iter()
            .find(|(root, _, _)| root == tree)
            .cloned();
        if let Some((_, prior, auth)) = previous {
            // A delegated floor is not necessarily a live head. Demotion cascades
            // to descendants, so every tip must still be Verified on every hit.
            let mut verified = !cut.is_empty() && cut.len() <= 64;
            for tip in cut {
                if !verified {
                    break;
                }
                verified =
                    backend.get_verification_status(tip).await? == VerificationStatus::Verified;
            }
            if verified {
                let mut frontier = cut.clone();
                for _ in 0..=64 {
                    if frontier == prior {
                        if cut != &prior {
                            self.remember(tree, cut, auth.clone());
                        }
                        return Ok(auth);
                    }
                    // Only extend a complete fold through a linear suffix with
                    // no settings data. Merges and settings writes take the oracle.
                    let [tip] = frontier.tips() else { break };
                    let entry = backend.get(tip).await?;
                    if !entry.in_tree(tree) || entry.data(SETTINGS).is_ok() {
                        break;
                    }
                    frontier = Snapshot::from(entry.parents()?);
                }
            }
        }
        #[cfg(test)]
        self.scans
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let auth = Arc::new(fold_settings_entries(
            &verified_entries(instance, tree, cut).await?,
        )?);
        if cut.len() <= 64
            && auth
                .as_doc()
                .encode()
                .is_ok_and(|bytes| bytes.len() <= 128 * 1024)
        {
            self.remember(tree, cut, auth.clone());
        }
        Ok(auth)
    }

    fn remember(&self, tree: &ID, cut: &Snapshot, auth: Arc<AuthSettings>) {
        let mut folds = self.folds.lock().unwrap();
        folds.retain(|(root, _, _)| root != tree);
        if folds.len() == 64 {
            folds.pop_front();
        }
        folds.push_back((tree.clone(), cut.clone(), auth));
    }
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
    grants_with_cache(
        instance,
        tree,
        snapshot,
        auth,
        key,
        required,
        &SettingsCache::default(),
    )
    .await
}

async fn grants_with_cache(
    instance: &Instance,
    tree: &ID,
    snapshot: &Snapshot,
    auth: &AuthSettings,
    key: &PublicKey,
    required: Permission,
    cache: &SettingsCache,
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
        let delegated = match cache.load(instance, &root, &floors.floor_for(&root)).await {
            Ok(auth) => auth,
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
    cached_read_access(instance, tree, cut, key, &SettingsCache::default()).await
}

pub(super) async fn cached_read_access(
    instance: &Instance,
    tree: &ID,
    cut: &Snapshot,
    key: Option<&PublicKey>,
    cache: &SettingsCache,
) -> Result<ReadAccess> {
    let auth = cache.load(instance, tree, cut).await?;
    if public_read(&auth) {
        return Ok(ReadAccess::Public);
    }
    if let Some(key) = key
        && grants_with_cache(instance, tree, cut, &auth, key, Permission::Read, cache).await?
    {
        return Ok(ReadAccess::Recipient);
    }
    Ok(ReadAccess::Denied)
}
