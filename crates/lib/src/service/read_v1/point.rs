//! Native Entry lookup and historical signatures under live Read, not Capture.
//! Divergent raw and Verified cuts make the point read unavailable even when
//! legacy historical validation could return a verdict.

use crate::{
    Entry, Error, ID, Instance, Result, Snapshot,
    auth::{
        SigKey,
        crypto::PublicKey,
        validation::{
            AuthValidator,
            delegation::{DelegationResolver, MAX_DELEGATION_STEPS, MAX_DELEGATION_TIPS},
            floors::{DerivedFloors, causal_settings_frontier_with_work},
            indexed::{IndexedAuthority, ProofLinks},
            permissions::resolve_indexed_identity_permission,
        },
    },
    backend::database::sorting,
    constants::SETTINGS,
    database::fold_settings_entries_with_work,
    instance::InstanceError,
    state::StateError,
    transaction::EntryMetadata,
};

pub(super) struct PointLimits {
    pub deadline: tokio::time::Instant,
    pub evidence_bytes: usize,
    pub entry_bytes: usize,
}

/// The caller must prove possession of `pubkey` before lookup. The requested
/// database and any distinct owner share one authority budget and guard set.
pub(super) async fn lookup(
    instance: &Instance,
    pubkey: &PublicKey,
    identity: &SigKey,
    tree: &ID,
    id: &ID,
    limits: PointLimits,
) -> Result<Entry> {
    with_member(
        IndexedAuthority::for_point(instance, limits.evidence_bytes, limits.deadline)?,
        pubkey,
        identity,
        tree,
        id,
        limits.entry_bytes,
        async |_, entry| Ok(entry),
    )
    .await
}

/// Historical authentication is independent of the member's local status.
pub(super) async fn verify(
    instance: &Instance,
    pubkey: &PublicKey,
    identity: &SigKey,
    tree: &ID,
    id: &ID,
    limits: PointLimits,
) -> Result<bool> {
    with_member(
        IndexedAuthority::for_verdict(instance, limits.evidence_bytes, limits.deadline)?,
        pubkey,
        identity,
        tree,
        id,
        limits.entry_bytes,
        async |authority, entry| historical(authority, pubkey, identity, entry).await,
    )
    .await
}

async fn historical(
    authority: &mut IndexedAuthority<'_>,
    pubkey: &PublicKey,
    identity: &SigKey,
    entry: Entry,
) -> Result<bool> {
    let work = authority.work;
    work.checkpoint()?;
    if let SigKey::Delegation { path, .. } = &entry.auth().key {
        // Match connected verification: bound the entire path before any
        // per-hop queries and gate even a later, unreachable hop.
        if path.len() > MAX_DELEGATION_STEPS
            || path.iter().any(|s| s.tips.len() > MAX_DELEGATION_TIPS)
        {
            return Ok(false);
        }
        for step in path {
            require_read(authority, pubkey, identity, &step.tree).await?;
        }
    }
    let tree = entry.root().unwrap_or_else(|| entry.id());
    let parents = entry.parents()?;
    let mut links = ProofLinks::new();
    links.charge(parents.len())?;
    let stores = entry.subtrees();
    // Cap target Store work separately: even a Store with no links costs work.
    let mut remaining = 1024usize
        .checked_sub(stores.len())
        .ok_or(StateError::Limit)?;
    let mut store_parents = Vec::with_capacity(stores.len());
    for store in stores {
        work.checkpoint()?;
        let parents = entry.subtree_parents(&store)?;
        remaining = remaining
            .checked_sub(parents.len())
            .ok_or(StateError::Limit)?;
        links.charge(parents.len())?;
        store_parents.push((store, parents));
    }
    let ancestry = if parents.is_empty() {
        Vec::new()
    } else {
        match authority
            .history_with_links(&tree, &Snapshot::from(parents.clone()), &mut links)
            .await
        {
            Err(Error::Auth(e)) if !e.is_delegated_tree_unsynced() => return Ok(false),
            other => other?,
        }
    };
    // With a complete Verified closure we can check every Store edge
    // without fetching any ID nominated solely by that edge.
    if ancestry
        .iter()
        .any(|e| parents.contains(e.id_ref()) && entry.height() <= e.height())
    {
        return Ok(false);
    }
    for (store, parents) in store_parents {
        for id in parents {
            work.checkpoint()?;
            let Some(parent) = ancestry.iter().find(|e| e.id_ref() == &id) else {
                return Ok(false);
            };
            if !parent.in_subtree(&store)
                || entry.subtree_height(&store)? <= parent.subtree_height(&store)?
            {
                return Ok(false);
            }
        }
    }
    let expected = match causal_settings_frontier_with_work(&ancestry, &parents, work) {
        Err(Error::Auth(_)) => return Ok(false),
        other => other?,
    };
    let pin = match entry.metadata() {
        Some(raw) => match serde_json::from_slice::<EntryMetadata>(raw) {
            Ok(md) => md.settings_snapshot,
            Err(_) => return Ok(false),
        },
        None => Snapshot::EMPTY,
    };
    if pin != expected
        || (entry.in_subtree(SETTINGS)
            && Snapshot::from(entry.subtree_parents(SETTINGS)?) != expected)
    {
        return Ok(false);
    }
    // Exact Settings frontiers ensure all Settings ancestors contribute.
    // Only genesis authorizes itself; later writes use the pre-write fold.
    let mut settings = ancestry
        .iter()
        .filter(|e| e.in_subtree(SETTINGS))
        .cloned()
        .collect::<Vec<_>>();
    if entry.is_root() && entry.in_subtree(SETTINGS) {
        settings.push(entry.clone());
    }
    sorting::sort_entries_by_store_height(SETTINGS, &mut settings);
    let auth = fold_settings_entries_with_work(&settings, work)?;
    work.checkpoint()?;
    if let Some(verdict) = AuthValidator::precheck(&entry, &auth, work)? {
        return Ok(verdict);
    }
    let mut floors = DerivedFloors::for_entry(authority.instance().require_local_engine()?, &entry);
    // Settings writes prove all resulting active pointers, even for a
    // direct signature. No historical pointer grants live Read.
    let pointers = match floors.prepare_bounded(&ancestry, &entry, work) {
        Err(Error::Auth(e)) if !e.is_delegated_tree_unsynced() => return Ok(false),
        other => other?,
    };
    for (root, pointer) in pointers {
        require_read(authority, pubkey, identity, &root).await?;
        if pointer.is_empty() {
            return Ok(false);
        }
        match authority.history(&root, &pointer).await {
            Err(Error::Auth(e)) if !e.is_delegated_tree_unsynced() => return Ok(false),
            other => other?,
        };
    }
    let mut validator = AuthValidator::new();
    let resolution = match &entry.auth().key {
        SigKey::Direct { hint } => validator
            .resolver
            .resolve_direct_key_with_work(hint, &auth, work),
        SigKey::Delegation { path, hint } => {
            DelegationResolver::new()
                .resolve_historical(path, hint, &auth, authority, &floors)
                .await
        }
    };
    validator.validate_resolved(&entry, &auth, resolution, work)
}

/// Evaluate only after live Read and bounded membership, using the same
/// authority budget and guards through evaluation and the final recheck.
async fn with_member<T>(
    mut authority: IndexedAuthority<'_>,
    pubkey: &PublicKey,
    identity: &SigKey,
    tree: &ID,
    id: &ID,
    max_entry_bytes: usize,
    evaluate: impl AsyncFnOnce(&mut IndexedAuthority<'_>, Entry) -> Result<T>,
) -> Result<T> {
    require_read(&mut authority, pubkey, identity, tree).await?;
    let backend = authority.instance().require_local_engine()?;
    let result = async {
        // Metadata only routes authorization. Even a size error must not
        // precede the actual owner's Read gate.
        authority.work.checkpoint()?;
        let owner = backend.entry_owner(id).await?;
        if &owner != tree {
            require_read(&mut authority, pubkey, identity, &owner).await?;
        }
        authority.work.checkpoint()?;
        let (entry, _) = backend.get_bounded(id, max_entry_bytes).await?;
        authority.work.checkpoint()?;
        if entry.id_ref() != id || entry.root().as_ref().unwrap_or(id) != &owner {
            return Err(StateError::UnavailableHistory.into());
        }
        if &owner != tree {
            return Err(InstanceError::EntryNotInDatabase {
                entry_id: id.clone(),
                database_id: tree.clone(),
            }
            .into());
        }
        evaluate(&mut authority, entry).await
    }
    .await;
    // Recheck all dependencies before disclosing any result, including errors.
    authority.work.checkpoint()?;
    authority.recheck().await?;
    authority.work.checkpoint()?;
    result
}

async fn require_read(
    authority: &mut IndexedAuthority<'_>,
    pubkey: &PublicKey,
    identity: &SigKey,
    tree: &ID,
) -> Result<()> {
    // Match the endpoint's exclusion of native credential records, even
    // when an Entry in that database is addressed through another tree.
    if tree == authority.instance().users_db_id() {
        return Err(StateError::Denied.into());
    }
    let settings = authority.current_auth(tree, None).await?;
    resolve_indexed_identity_permission(pubkey, identity, &settings, authority)
        .await
        .map_err(|error| match error {
            Error::Auth(_) => Error::from(StateError::Denied),
            other => other,
        })?;
    authority.work.checkpoint()?;
    authority.record_read(tree);
    Ok(())
}

#[cfg(test)]
mod tests;
