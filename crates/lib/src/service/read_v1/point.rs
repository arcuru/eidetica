//! Native Entry lookup under live Read, not a Capture or a verification verdict.
//! Divergent raw and Verified cuts make the point read unavailable even when
//! legacy historical validation could return a verdict.

use crate::{
    Entry, Error, ID, Instance, Result,
    auth::{
        SigKey,
        crypto::PublicKey,
        validation::{indexed::IndexedAuthority, permissions::resolve_indexed_identity_permission},
    },
    instance::InstanceError,
    state::StateError,
};

/// The caller must prove possession of `pubkey` before lookup. The requested
/// database and any distinct owner share one authority budget and guard set.
pub(super) async fn lookup(
    instance: &Instance,
    pubkey: &PublicKey,
    identity: &SigKey,
    tree: &ID,
    id: &ID,
    max_evidence_bytes: usize,
    max_entry_bytes: usize,
) -> Result<Entry> {
    with_member(
        IndexedAuthority::for_point(instance, max_evidence_bytes)?,
        pubkey,
        identity,
        tree,
        id,
        max_entry_bytes,
        async |_, entry| Ok(entry),
    )
    .await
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
        let owner = backend.entry_owner(id).await?;
        if &owner != tree {
            require_read(&mut authority, pubkey, identity, &owner).await?;
        }
        let (entry, _) = backend.get_bounded(id, max_entry_bytes).await?;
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
    authority.recheck().await?;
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
    Ok(())
}

#[cfg(test)]
mod tests;
