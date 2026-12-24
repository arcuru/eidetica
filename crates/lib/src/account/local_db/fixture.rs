//! Private construction and access until there is a storage format and a
//! session consumer. No marker, backend byte or public option enables this.

use super::*;
use crate::{
    Database, Transaction, account::AccountSigner, backend::VerificationStatus,
    database::DatabaseKey,
};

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
    let engine = instance.require_local_engine()?;
    if let SigKey::Delegation { path, .. } = &mut identity {
        for step in path {
            step.tips = engine.verified_snapshot(&step.tree).await?.into_tips();
        }
    }
    Ok(DatabaseKey::with_identity(
        signer.signing_key().clone(),
        identity,
    ))
}

pub(super) async fn candidate(instance: &Instance, signer: &AccountSigner) -> Result<Database> {
    instance.require_working_storage()?;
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

pub(super) async fn provision(instance: &Instance, signer: &AccountSigner) -> Result<Database> {
    if binding(instance, signer.account_id()).await?.is_none() {
        let database = candidate(instance, signer).await?;
        publish(instance, signer.account_id(), database.root_id()).await?;
    }
    Ok(open(instance, signer).await?.0)
}

/// Take the working cut first. Refresh *every* proof hop against accepted
/// history after that cut, even for a handle retained across Account edits.
async fn open(instance: &Instance, signer: &AccountSigner) -> Result<(Database, Snapshot)> {
    let root = binding(instance, signer.account_id())
        .await?
        .ok_or(InvalidLocalState)?;
    let engine = instance.require_local_engine()?;
    let _guard = instance.tree_lock(&root).lock_owned().await;
    let entry = engine.get(&root).await?;
    let (account, auth) = owner(instance, &entry)?;
    let cut = engine.verified_snapshot(&root).await?;
    if account != *signer.account_id()
        || entry.id_ref() != &root
        || cut.is_empty()
        || engine.get_verification_status(&root).await? != VerificationStatus::Verified
        || engine.non_failed_snapshot(&root).await? != cut
    {
        return Err(InvalidLocalState.into());
    }
    let identity = identity(signer);
    let _proof = lock_path(instance, path(&identity)?)?;
    let key = fresh_key(instance, signer, identity).await?;
    resolve_identity_permission(&signer.key_id(), key.identity(), &auth, Some(instance)).await?;
    Ok((Database::open(instance, &root).await?.with_key(key), cut))
}

pub(super) async fn transaction(
    instance: &Instance,
    signer: &AccountSigner,
) -> Result<Transaction> {
    let (database, cut) = open(instance, signer).await?;
    database.new_transaction_at(&cut).await
}
