use super::{
    fixture::{candidate, provision, publish},
    *,
};
use crate::{
    Database, NewAccount, Transaction,
    account::{Account, AccountSigner},
    auth::{AuthKey, PrivateKey},
    backend::{
        BackendImpl, VerificationStatus,
        database::{FAIL_AFTER_INSERT, InMemory},
    },
    store::Table,
};

async fn native() -> Result<(Instance, AccountSigner, Database)> {
    instance_with_backend(Box::new(InMemory::new())).await
}

async fn instance_with_backend(
    backend: Box<dyn BackendImpl>,
) -> Result<(Instance, AccountSigner, Database)> {
    let (instance, login) =
        Instance::create_backend(backend, NewAccount::passwordless("owner")).await?;
    let account = login.account().database().clone();
    let signer = AccountSigner::new(
        account.root_id().clone(),
        login.get_signing_key(&login.get_default_key()?)?,
    );
    Ok((instance, signer, account))
}

async fn working_unbound() -> Result<(Instance, AccountSigner, Database)> {
    let primary = Box::new(InMemory::new())
        .activate_managed_local_account_state()
        .await?;
    let (instance, _) =
        Instance::create_backend(primary, NewAccount::passwordless("owner")).await?;
    // Bootstrap already binds the initial admin. Use a separate Account that
    // has never logged in so these tests control its first publication.
    let key = PrivateKey::generate();
    let mut auth = AuthSettings::new();
    auth.add_key(
        &key.public_key(),
        AuthKey::active(None, Permission::Admin(0)),
    )?;
    auth.add_key(
        &instance.id(),
        AuthKey::active(Some("device"), Permission::Read),
    )?;
    let account = Account::create(&instance, key.clone(), "unbound", auth).await?;
    let signer = AccountSigner::new(account.id().clone(), key);
    Ok((instance, signer, account.database().clone()))
}

pub(super) async fn fixture() -> Result<(Instance, AccountSigner, Database)> {
    let (instance, signer, _) = working_unbound().await?;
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

fn key_row(key: &PublicKey, display_name: &str) -> serde_json::Value {
    serde_json::json!({
        "key_id": key, "display_name": display_name, "created_at": 1, "last_used": null
    })
}

async fn edit_key(tx: Transaction, signer: &AccountSigner, display_name: &str) -> Result<ID> {
    let key = signer.key_id();
    tx.get_store::<Table<serde_json::Value>>("keys")
        .await?
        .set(key.to_string(), key_row(&key, display_name))
        .await?;
    tx.commit().await
}

async fn edit(tx: Transaction, signer: &AccountSigner) -> Result<ID> {
    edit_key(tx, signer, "alias").await
}

#[tokio::test]
async fn policy_uses_current_device_read_and_tracks_only_live_keys() -> Result<()> {
    let (native_instance, native_signer, _) = native().await?;
    assert!(
        matches!(policy(&native_instance, native_signer.account_id()).await, Err(Error::Backend(error))
            if matches!(*error, BackendError::LocalAccountStorageUnsupported))
    );
    let (instance, signer, account) = working_unbound().await?;
    let account_id = signer.account_id();
    assert!(policy(&instance, account_id).await?.rows.is_empty());

    let device = instance.id();
    let tx = account.new_transaction().await?;
    tx.get_settings()?.revoke_auth_key(&device).await?;
    tx.commit().await?;
    provision(&instance, &signer).await?;
    assert!(policy(&instance, account_id).await?.rows.is_empty());

    let kept = ID::from_dagcbor_bytes(b"kept");
    let removed = ID::from_dagcbor_bytes(b"removed");
    let tx = transaction(&instance, &signer).await?;
    let table = tx
        .get_store::<Table<serde_json::Value>>(rows::TRACKED_DATABASES)
        .await?;
    for (target, interval) in [(&kept, 60), (&removed, 120)] {
        table
            .set(
                target.to_string(),
                serde_json::json!({
                    "database_id": target,
                    "key_id": signer.key_id(),
                    "sync_settings": {
                        "sync_enabled": true,
                        "sync_on_commit": true,
                        "interval_seconds": interval,
                    },
                }),
            )
            .await?;
    }
    tx.commit().await?;
    let tx = transaction(&instance, &signer).await?;
    let table = tx
        .get_store::<Table<serde_json::Value>>(rows::TRACKED_DATABASES)
        .await?;
    assert!(table.delete(removed.to_string()).await?);
    tx.commit().await?;

    let disabled = BTreeMap::from([(kept.clone(), SyncSettings::disabled())]);
    assert_eq!(policy(&instance, account_id).await?.rows, disabled);
    let tx = account.new_transaction().await?;
    tx.get_settings()?
        .set_auth_key(&device, AuthKey::active(None, Permission::Read))
        .await?;
    let grant = tx.commit().await?;
    instance.demote_to_unverified(account_id, &grant).await?;
    assert_eq!(policy(&instance, account_id).await?.rows, disabled);
    account.verify().await?;
    assert_eq!(
        policy(&instance, account_id).await?.rows,
        BTreeMap::from([(kept, SyncSettings::on_commit().with_interval(60))])
    );

    let lock = instance.tree_lock(account_id).lock_owned().await;
    let failed = policy(&instance, account_id).await?;
    assert!(failed.retry.unwrap().is_conflict());
    assert_eq!(failed.rows, disabled);
    drop(lock);
    let tx = account.new_transaction().await?;
    tx.get_settings()?.revoke_auth_key(&device).await?;
    tx.commit().await?;
    let denied = policy(&instance, account_id).await?;
    assert!(denied.retry.is_none());
    assert_eq!(denied.rows, disabled);
    Ok(())
}

#[tokio::test]
async fn racing_admins_share_a_binding_and_only_the_winner_can_grow() -> Result<()> {
    let (instance, owner, account) = working_unbound().await?;
    let other = grant(&account, Permission::Admin(5)).await?;
    let id = owner.account_id();
    // Force both provisioners past the absent read before either CAS.
    assert_eq!(binding(&instance, id).await?, None);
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
    let (instance, owner, account) = working_unbound().await?;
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
    let (instance, owner, account) = working_unbound().await?;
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
    let (instance, signer, account) = working_unbound().await?;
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
    let (native_instance, native_signer, _) = native().await?;
    assert!(provision(&native_instance, &native_signer).await.is_err());
    let native_slot = slot(native_signer.account_id());
    assert!(
        native_instance
            .require_local_engine()?
            .local_account_record(&native_slot)
            .await?
            .is_none()
    );

    let temp = tempfile::tempdir()?;
    let file = temp.path().join("native.json");
    native_instance.snapshot_to_path(&file)?;
    drop(native_instance);
    let reopened = Instance::open_backend(Box::new(InMemory::load_from_file(&file).await?)).await?;
    assert!(
        matches!(provision(&reopened, &native_signer).await, Err(Error::Backend(error))
            if matches!(*error, BackendError::LocalAccountStorageUnsupported))
    );

    let (instance, signer, account) = working_unbound().await?;
    let engine = instance.require_local_engine()?;
    let name = slot(signer.account_id());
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
        assert!(policy(&instance, signer.account_id()).await.is_err());
        assert_eq!(engine.local_account_record(&name).await?, Some(bad));
    }
    assert!(edit(stale, &signer).await.is_err());
    Ok(())
}

#[tokio::test]
async fn same_account_on_another_instance_has_an_independent_binding() -> Result<()> {
    let (instance, signer, local) = fixture().await?;
    let backend = Box::new(InMemory::new())
        .activate_managed_local_account_state()
        .await?;
    let (second, _, _) = instance_with_backend(backend).await?;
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

async fn assert_key_row(instance: &Instance, signer: &AccountSigner, name: &str) -> Result<()> {
    let tx = transaction(instance, signer).await?;
    let key = signer.key_id();
    let table = tx.get_store::<Table<serde_json::Value>>("keys").await?;
    assert_eq!(table.get(key.to_string()).await?, key_row(&key, name));
    Ok(())
}

async fn assert_working_edit_rolled_back(
    instance: &Instance,
    signer: &AccountSigner,
    root: &ID,
    committed: &ID,
    attempted: &ID,
) -> Result<()> {
    assert_eq!(
        binding(instance, signer.account_id()).await?.as_ref(),
        Some(root)
    );
    let engine = instance.require_local_engine()?;
    assert!(
        matches!(engine.get(attempted).await, Err(crate::Error::Backend(err))
        if matches!(&*err, BackendError::EntryNotFound { id } if id == attempted))
    );
    let expected = Snapshot::from([committed.clone()]);
    assert_eq!(engine.snapshot(root).await?, expected);
    assert_eq!(engine.non_failed_snapshot(root).await?, expected);
    assert_eq!(engine.verified_snapshot(root).await?, expected);
    for entry in engine.get_tree(root).await? {
        assert_eq!(
            engine.get_verification_status(entry.id_ref()).await?,
            VerificationStatus::Verified
        );
    }
    assert_key_row(instance, signer, "committed").await
}

async fn working_edit_rollback(
    backend: Box<dyn BackendImpl>,
    reopen: impl AsyncFnOnce(Instance) -> Result<Instance>,
) -> Result<()> {
    let backend = backend.activate_managed_local_account_state().await?;
    let (instance, signer, _) = instance_with_backend(backend).await?;
    let root = provision(&instance, &signer).await?.root_id().clone();
    let committed = edit_key(transaction(&instance, &signer).await?, &signer, "committed").await?;
    let tx = transaction(&instance, &signer).await?;
    let attempted = FAIL_AFTER_INSERT
        .scope(Default::default(), async {
            assert!(edit_key(tx, &signer, "rolled back").await.is_err());
            FAIL_AFTER_INSERT.with(|cell| cell.get().cloned().unwrap())
        })
        .await;
    assert_ne!(attempted, committed);
    assert_working_edit_rolled_back(&instance, &signer, &root, &committed, &attempted).await?;

    let reopened = reopen(instance).await?;
    assert!(reopened.uses_working_storage());
    assert_working_edit_rolled_back(&reopened, &signer, &root, &committed, &attempted).await?;

    let next = edit_key(transaction(&reopened, &signer).await?, &signer, "fresh").await?;
    let engine = reopened.require_local_engine()?;
    assert_eq!(engine.get(&next).await?.parents()?, vec![committed]);
    assert_eq!(
        engine.verified_snapshot(&root).await?,
        Snapshot::from([next])
    );
    assert_key_row(&reopened, &signer, "fresh").await
}

#[tokio::test]
async fn working_edit_rolls_back_in_memory() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let file = temp.path().join("state.json");
    working_edit_rollback(Box::new(InMemory::new()), async |instance: Instance| {
        instance.snapshot_to_path(&file)?;
        drop(instance);
        Instance::open_backend(Box::new(InMemory::load_from_file(&file).await?)).await
    })
    .await
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn working_edit_rolls_back_sqlite() -> Result<()> {
    use crate::backend::database::Sqlite;

    let temp = tempfile::tempdir()?;
    let file = temp.path().join("state.db");
    working_edit_rollback(Box::new(Sqlite::open(&file).await?), async |instance| {
        drop(instance);
        Instance::open_backend(Box::new(Sqlite::open(&file).await?)).await
    })
    .await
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
    assert!(policy(&instance, signer.account_id()).await.is_err());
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
