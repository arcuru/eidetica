use super::{
    fixture::{candidate, provision, publish},
    *,
};
use crate::{
    Database, NewAccount, Transaction,
    account::AccountSigner,
    auth::{AuthKey, PrivateKey},
    backend::{VerificationStatus, database::InMemory},
    store::Table,
};

async fn native() -> Result<(Instance, AccountSigner, Database)> {
    let (instance, login) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
            .await?;
    let account = login.account().database().clone();
    let signer = AccountSigner::new(
        account.root_id().clone(),
        login.get_signing_key(&login.get_default_key()?)?,
    );
    Ok((instance, signer, account))
}

pub(super) async fn fixture() -> Result<(Instance, AccountSigner, Database)> {
    let (instance, signer, _) = native().await?;
    instance.enable_working_fixture();
    let local = provision(&instance, &signer).await?;
    Ok((instance, signer, local))
}

async fn grant(account: &Database, permission: Permission) -> Result<AccountSigner> {
    let key = PrivateKey::generate();
    let tx = account.new_transaction().await?;
    tx.get_settings()?
        .set_auth_key(&key.public_key(), AuthKey::active(None, permission))
        .await?;
    tx.commit().await?;
    Ok(AccountSigner::new(account.root_id().clone(), key))
}

async fn revoke(account: &Database, signer: &AccountSigner) -> Result<()> {
    let tx = account.new_transaction().await?;
    tx.get_settings()?.revoke_auth_key(&signer.key_id()).await?;
    tx.commit().await?;
    Ok(())
}

async fn edit(tx: Transaction, signer: &AccountSigner) -> Result<ID> {
    let key = signer.key_id();
    tx.get_store::<Table<serde_json::Value>>("keys")
        .await?
        .set(
            key.to_string(),
            serde_json::json!({
                "key_id": key, "display_name": "alias", "created_at": 1, "last_used": null
            }),
        )
        .await?;
    tx.commit().await
}

#[tokio::test]
async fn racing_admins_share_a_binding_and_only_the_winner_can_grow() -> Result<()> {
    let (instance, owner, account) = native().await?;
    instance.enable_working_fixture();
    let other = grant(&account, Permission::Admin(5)).await?;
    let id = owner.account_id();
    // Force both provisioners past the absent read before either CAS.
    let a = candidate(&instance, &owner).await?;
    let b = candidate(&instance, &other).await?;
    assert_ne!(a.root_id(), b.root_id());
    let (first, second) = tokio::try_join!(
        publish(&instance, id, a.root_id()),
        publish(&instance, id, b.root_id())
    )?;
    assert_eq!(first, second);
    assert_eq!(binding(&instance, id).await?, Some(first.clone()));
    let loser = if &first == a.root_id() { b } else { a };
    assert!(edit(loser.new_transaction().await?, &owner).await.is_err());
    assert_eq!(
        loser.snapshot().await?,
        Snapshot::from([loser.root_id().clone()])
    );
    let local = provision(&instance, &other).await?;
    assert_eq!(local.root_id(), &first);
    let stale = transaction(&instance, &other).await?;
    let child = edit(transaction(&instance, &owner).await?, &owner).await?;
    assert!(edit(stale, &other).await.unwrap_err().is_conflict());
    assert_eq!(local.snapshot().await?, Snapshot::from([child]));
    let held = transaction(&instance, &other).await?;
    revoke(&account, &other).await?;
    assert!(transaction(&instance, &other).await.is_err());
    assert!(edit(held, &other).await.is_err());
    edit(transaction(&instance, &owner).await?, &owner).await?;
    assert!(local.verify_entry_signature(first).await?);
    Ok(())
}

#[tokio::test]
async fn publication_rechecks_admin_but_not_historical_pins() -> Result<()> {
    let (instance, owner, account) = native().await?;
    instance.enable_working_fixture();
    let writer = grant(&account, Permission::Write(1)).await?;
    assert!(provision(&instance, &writer).await.is_err());
    let admin = grant(&account, Permission::Admin(5)).await?;
    let orphan = candidate(&instance, &admin).await?;
    revoke(&account, &admin).await?;
    assert!(orphan.verify_entry_signature(orphan.root_id()).await?);
    assert!(
        publish(&instance, owner.account_id(), orphan.root_id())
            .await
            .is_err()
    );
    assert_eq!(binding(&instance, owner.account_id()).await?, None);
    let local = provision(&instance, &owner).await?;
    let stale_proof = transaction(&instance, &writer).await?;
    let reader = grant(&account, Permission::Read).await?;
    assert!(edit(stale_proof, &writer).await.unwrap_err().is_conflict());
    let tx = transaction(&instance, &reader).await?;
    assert!(edit(tx, &reader).await.is_err());
    let id = edit(transaction(&instance, &writer).await?, &writer).await?;
    let entry = instance.get(&id).await?;
    assert_eq!(
        path(&entry.auth().key)?[0].tips,
        account.snapshot().await?.into_tips()
    );
    assert!(local.verify_entry_signature(id).await?);
    Ok(())
}

#[tokio::test]
async fn delegated_signer_needs_the_entire_live_path() -> Result<()> {
    let (instance, owner, account) = native().await?;
    instance.enable_working_fixture();
    let authority = Database::create(&instance, owner.signing_key().clone(), Doc::new()).await?;
    let delegate = grant(&authority, Permission::Admin(5)).await?;
    let step = DelegationStep {
        tree: authority.root_id().clone(),
        tips: authority.snapshot().await?.into_tips(),
    };
    let tx = account.new_transaction().await?;
    tx.get_settings()?
        .add_delegated_tree(DelegatedTreeRef {
            tree: TreeReference {
                root: step.tree.clone(),
                tips: step.tips.clone(),
            },
            permission_bounds: PermissionBounds {
                max: Permission::Admin(5),
                min: None,
            },
        })
        .await?;
    tx.commit().await?;
    let signer = AccountSigner::new(owner.account_id().clone(), delegate.signing_key().clone())
        .with_identity(SigKey::Delegation {
            path: vec![step],
            hint: delegate.identity().hint().clone(),
        });
    let local = provision(&instance, &signer).await?;
    let held = transaction(&instance, &signer).await?;
    let lock = instance.tree_lock(authority.root_id()).lock_owned().await;
    assert!(
        transaction(&instance, &signer)
            .await
            .is_err_and(|error| error.is_conflict())
    );
    drop(lock);
    revoke(&authority, &delegate).await?;
    assert!(edit(held, &signer).await.is_err());
    assert!(transaction(&instance, &signer).await.is_err());
    assert!(local.verify_entry_signature(local.root_id()).await?);
    Ok(())
}

#[tokio::test]
async fn interrupted_candidate_is_not_adopted_on_restart() -> Result<()> {
    let (instance, signer, account) = native().await?;
    instance.enable_working_fixture();
    let orphan = candidate(&instance, &signer).await?;
    assert!(
        edit(orphan.new_transaction().await?, &signer)
            .await
            .is_err()
    );
    let temp = tempfile::tempdir()?;
    let file = temp.path().join("state.json");
    instance.snapshot_to_path(&file)?;
    drop(account);
    drop(instance);
    let reopened = Instance::open_backend(Box::new(InMemory::load_from_file(&file).await?)).await?;
    assert!(provision(&reopened, &signer).await.is_err());
    reopened.enable_working_fixture();
    assert!(binding(&reopened, signer.account_id()).await?.is_none());
    let winner = provision(&reopened, &signer).await?;
    assert_ne!(orphan.root_id(), winner.root_id());
    assert_eq!(
        publish(&reopened, signer.account_id(), orphan.root_id()).await?,
        *winner.root_id()
    );
    Ok(())
}

#[tokio::test]
async fn native_and_broken_bindings_never_provision_over_a_present_record() -> Result<()> {
    let (instance, signer, account) = native().await?;
    assert!(provision(&instance, &signer).await.is_err());
    let engine = instance.require_local_engine()?;
    let name = slot(signer.account_id());
    assert!(engine.local_account_record(&name).await?.is_none());
    instance.enable_working_fixture();
    let sibling = Database::create(&instance, signer.signing_key().clone(), Doc::new()).await?;
    let other = AccountSigner::new(sibling.root_id().clone(), signer.signing_key().clone());
    let foreign = provision(&instance, &other).await?;
    let local = provision(&instance, &signer).await?;
    assert_ne!(local.root_id(), foreign.root_id());
    let stale = local.new_transaction().await?;
    for root in [
        foreign.root_id(),
        account.root_id(),
        &ID::from_bytes(b"missing"),
    ] {
        let bad = serde_json::to_vec(&Locator {
            account: signer.account_id().clone(),
            root: root.clone(),
        })?;
        let observed = engine.local_account_record(&name).await?;
        assert!(
            engine
                .compare_exchange_local_account_record(&name, observed.as_deref(), &bad)
                .await?
        );
        assert!(provision(&instance, &signer).await.is_err());
        assert_eq!(engine.local_account_record(&name).await?, Some(bad));
    }
    assert!(edit(stale, &signer).await.is_err());
    Ok(())
}

#[tokio::test]
async fn same_account_on_another_instance_has_an_independent_binding() -> Result<()> {
    let (instance, signer, local) = fixture().await?;
    let (second, _, _) = native().await?;
    second.enable_working_fixture();
    let id = signer.account_id();
    second
        .put_remote_entries(id, instance.require_local_engine()?.get_tree(id).await?)
        .await?;
    let other = provision(&second, &signer).await?;
    assert_ne!(local.root_id(), other.root_id());
    let root = instance.get(local.root_id()).await?;
    assert!(owner(&second, &root).is_err());
    assert!(
        second
            .put_remote_entries(local.root_id(), vec![root])
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn pending_working_writes_are_not_promoted_by_generic_verification() -> Result<()> {
    let (instance, signer, local) = fixture().await?;
    let root = local.root_id();
    let id = edit(transaction(&instance, &signer).await?, &signer).await?;
    instance.demote_to_unverified(root, &id).await?;
    assert!(local.verify_entry_signature(&id).await?);
    assert!(
        instance
            .put_entry(
                root,
                VerificationStatus::Verified,
                instance.get(&id).await?,
                crate::WriteSource::Local
            )
            .await
            .is_err()
    );
    assert!(local.verify().await.is_err());
    assert_eq!(local.snapshot().await?, Snapshot::from([root.clone()]));
    assert!(transaction(&instance, &signer).await.is_err());
    assert!(edit(local.new_transaction().await?, &signer).await.is_err());
    assert_eq!(
        instance
            .require_local_engine()?
            .get_verification_status(&id)
            .await?,
        VerificationStatus::Unverified
    );
    Ok(())
}
