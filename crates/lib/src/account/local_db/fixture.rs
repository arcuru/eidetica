//! Private construction and access. Only fresh fixtures can opt in; neither
//! a marker, backend byte nor public option enables working storage.

use super::*;
#[cfg(test)]
use crate::Transaction;
use crate::{account::AccountSigner, database::DatabaseKey};

fn identity(signer: &AccountSigner) -> SigKey {
    let mut steps = vec![DelegationStep {
        tree: signer.account_id().clone(),
        tips: Vec::new(),
    }];
    if let SigKey::Delegation { path, .. } = signer.identity() {
        steps.extend_from_slice(path);
    }
    SigKey::Delegation {
        path: steps,
        hint: signer.identity().hint().clone(),
    }
}

async fn fresh_key(
    instance: &Instance,
    signer: &AccountSigner,
    mut identity: SigKey,
) -> Result<DatabaseKey> {
    if let SigKey::Delegation { path, .. } = &mut identity {
        for step in path {
            #[cfg(all(unix, feature = "service"))]
            if instance.remote_connection().is_some() {
                // Hosted logins have one direct Account signer. Don't substitute
                // the socket's current login identity for this proof hop.
                step.tips = signer
                    .open_database(instance, &step.tree)
                    .await?
                    .snapshot()
                    .await?
                    .into_tips();
                continue;
            }
            step.tips = instance
                .require_local_engine()?
                .verified_snapshot(&step.tree)
                .await?
                .into_tips();
        }
    }
    Ok(DatabaseKey::with_identity(
        signer.signing_key().clone(),
        identity,
    ))
}

pub(crate) async fn candidate(instance: &Instance, signer: &AccountSigner) -> Result<Database> {
    if instance.backend().local_engine().is_some() {
        instance.require_working_storage()?;
    }
    let key = fresh_key(instance, signer, identity(signer)).await?;
    let auth = owner_auth(&path(key.identity())?[0])?;
    let marker = serde_json::to_vec(&Marker {
        instance: instance.id(),
        account: signer.account_id().clone(),
    })?;
    Database::create_with_init(instance, key, settings(&auth), async |tx| {
        tx.update_subtree(LOCAL_ACCOUNT_STATE, marker).await
    })
    .await
}

/// Only an empty Verified candidate can win. Interruption before CAS leaves
/// no half-bound record; the losing root can never acquire children.
pub(super) async fn publish(instance: &Instance, account: &ID, root: &ID) -> Result<ID> {
    publish_as(instance, account, root, None).await
}

pub(crate) async fn publish_as(
    instance: &Instance,
    account: &ID,
    root: &ID,
    publisher: Option<&PublicKey>,
) -> Result<ID> {
    instance.require_working_storage()?;
    let engine = instance.require_local_engine()?;
    let _guard = instance.tree_lock(root).lock_owned().await;
    let entry = engine.get(root).await?;
    let (owner, auth) = owner(instance, &entry)?;
    let _proof = lock_path(instance, path(&entry.auth().key)?)?;
    let empty = Snapshot::from([root.clone()]);
    if owner != *account
        || entry.id_ref() != root
        || engine.snapshot(root).await? != empty
        || engine.verified_snapshot(root).await? != empty
        || !Database::open(instance, root)
            .await?
            .verify_entry_signature(root)
            .await?
        || !live_permission(instance, &entry, &auth).await?.can_admin()
    {
        return Err(InvalidLocalState.into());
    }
    // The login that publishes may not be the genesis signer. Check both
    // independently under the Account lock, even if another root already won.
    if let Some(key) = publisher {
        let cut = engine.verified_snapshot(account).await?;
        let auth = Database::open(instance, account)
            .await?
            .auth_settings_at(&cut)
            .await?;
        if !resolve_identity_permission(key, &SigKey::from_pubkey(key), &auth, None)
            .await?
            .can_admin()
        {
            return Err(EntryValidationFailed.into());
        }
    }
    let bytes = serde_json::to_vec(&Locator {
        account: account.clone(),
        root: root.clone(),
    })?;
    if engine
        .compare_exchange_local_account_record(&slot(account), None, &bytes)
        .await?
    {
        return Ok(root.clone());
    }
    binding(instance, account)
        .await?
        .ok_or_else(|| InvalidLocalState.into())
}

pub(crate) async fn provision(instance: &Instance, signer: &AccountSigner) -> Result<Database> {
    if binding(instance, signer.account_id()).await?.is_none() {
        let database = candidate(instance, signer).await?;
        publish(instance, signer.account_id(), database.root_id()).await?;
    }
    Ok(open(instance, signer).await?.0)
}

/// Take the working cut first. Refresh *every* proof hop against accepted
/// history after that cut, even for a handle retained across Account edits.
pub(crate) async fn open(
    instance: &Instance,
    signer: &AccountSigner,
) -> Result<(Database, Snapshot, Permission)> {
    let root = binding(instance, signer.account_id())
        .await?
        .ok_or(InvalidLocalState)?;
    let _guard = instance.tree_lock(&root).lock_owned().await;
    let (auth, cut) = bound_cut(instance, signer.account_id(), &root).await?;
    let identity = identity(signer);
    let _proof = lock_path(instance, path(&identity)?)?;
    let key = fresh_key(instance, signer, identity).await?;
    let permission =
        resolve_identity_permission(&signer.key_id(), key.identity(), &auth, Some(instance))
            .await?;
    Ok((
        Database::open(instance, &root).await?.with_key(key),
        cut,
        permission,
    ))
}

#[cfg(all(unix, feature = "service"))]
pub(crate) async fn connected(
    instance: &Instance,
    signer: &AccountSigner,
    root: &ID,
) -> Result<(Database, Snapshot, Permission)> {
    // The server gates every working read via the live delegation. Refresh
    // the signed proof *after* selecting parents; admission compares both.
    let db = signer
        .with_identity(identity(signer))
        .open_database(instance, root)
        .await?;
    let (account, _) = owner(instance, &db.get_entry(root).await?)?;
    if account != *signer.account_id() {
        return Err(InvalidLocalState.into());
    }
    let cut = db.snapshot().await?;
    // A pending branch is not an empty or older working view. A concurrent
    // commit between these two ordinary reads also requires a fresh sample.
    if cut.is_empty() || db.clone().allow_unverified().snapshot().await? != cut {
        return Err(LocalAccountStateConflict.into());
    }
    let key = fresh_key(instance, signer, identity(signer)).await?;
    let permission = signer
        .open_account(instance)
        .await?
        .database()
        .current_permission()
        .await?;
    Ok((db.with_key(key), cut, permission))
}

#[cfg(test)]
pub(crate) async fn transaction(
    instance: &Instance,
    signer: &AccountSigner,
) -> Result<Transaction> {
    let (database, cut, _) = open(instance, signer).await?;
    database.new_transaction_at(&cut).await
}
