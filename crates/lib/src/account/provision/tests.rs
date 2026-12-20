use super::*;
use crate::{
    Error,
    account::local_state,
    backend::{BackendImpl, database::InMemory},
};

async fn assert_invalid_install(engine: &dyn BackendImpl, install: &ValidatedInstall) {
    let result = engine.install_local_login(install).await;
    assert!(
        matches!(
            &result,
            Err(Error::Account(error)) if matches!(**error, AccountError::InvalidLocalState)
        ),
        "expected invalid install, got {result:?}"
    );
}

async fn assert_unpublished(
    engine: &dyn BackendImpl,
    prepared: &PreparedLogin,
    held: Option<(&Entry, VerificationStatus)>,
) -> Result<()> {
    let root = &prepared.intent().root;
    let history = engine.get_tree(root).await?;
    if let Some((entry, status)) = held {
        assert_eq!(history.as_slice(), std::slice::from_ref(entry));
        assert_eq!(
            engine.get_verification_status(entry.id_ref()).await?,
            status
        );
    } else {
        assert!(history.is_empty());
    }
    assert!(engine.verified_snapshot(root).await?.is_empty());
    let (name, _) = prepared.record()?;
    let state = local_state::record_name(&prepared.intent().login_id);
    for name in [name, state] {
        assert!(
            engine.local_account_record(&name).await?.is_none(),
            "published {name}"
        );
    }
    Ok(())
}

async fn stale_users_cut(instance: &Instance, admin: &PublicKey) -> Result<()> {
    let prepared =
        PreparedLogin::ordinary(instance, admin.clone(), &NewAccount::passwordless("stale"))
            .await?;
    let install = prepared.validate(instance, admin).await?;
    let engine = instance.require_local_engine()?;
    let users = instance.users_db().await?;
    let before = engine.verified_snapshot(users.root_id()).await?;
    // Change only the frontier: the original grant stays active and the old tip stays Verified.
    let tx = users.new_transaction().await?;
    tx.get_settings()?
        .set_name("changed users settings")
        .await?;
    let tip = tx.commit().await?;
    assert!(!before.tips().contains(&tip));
    let after = engine.verified_snapshot(users.root_id()).await?;
    assert_eq!(after.tips(), &[tip]);
    for old_tip in before.tips() {
        assert_eq!(
            engine.get_verification_status(old_tip).await?,
            VerificationStatus::Verified
        );
    }

    assert_invalid_install(&*engine, &install).await;
    assert_unpublished(&*engine, &prepared, None).await
}

async fn occupied_genesis(instance: &Instance, admin: &PublicKey) -> Result<()> {
    let engine = instance.require_local_engine()?;
    for (name, status, rootless) in [
        ("held", VerificationStatus::Unverified, false),
        ("failed", VerificationStatus::Failed, false),
        ("partial", VerificationStatus::Unverified, true),
    ] {
        let prepared =
            PreparedLogin::ordinary(instance, admin.clone(), &NewAccount::passwordless(name))
                .await?;
        let install = prepared.validate(instance, admin).await?;
        let held = if rootless {
            let root = &prepared.intent().root;
            Entry::builder(root.clone())
                .add_parent(root.clone())
                .set_height(1)
                .set_subtree_data("fixture", b"partial history")
                .build()?
        } else {
            prepared.genesis.as_ref().unwrap().clone()
        };
        engine.put(held.clone()).await?;
        if status == VerificationStatus::Failed {
            engine
                .update_verification_status(held.id_ref(), status)
                .await?;
        }

        assert_invalid_install(&*engine, &install).await;
        assert_unpublished(&*engine, &prepared, Some((&held, status))).await?;
    }
    Ok(())
}

async fn unverified_existing_target(instance: &Instance, admin: &PublicKey) -> Result<()> {
    let key = PrivateKey::generate();
    let root =
        Database::prepare_genesis(instance, key.clone(), ordinary_settings("target")).await?;
    let engine = instance.require_local_engine()?;
    engine.put(root.clone()).await?;
    let prepared = PreparedLogin::existing(
        instance,
        admin.clone(),
        &NewAccount::passwordless("existing"),
        key,
        root.id_ref(),
    )?;

    assert!(matches!(
        prepared.validate(instance, admin).await,
        Err(Error::Account(error)) if matches!(*error, AccountError::InsufficientPermissions)
    ));
    assert_unpublished(
        &*engine,
        &prepared,
        Some((&root, VerificationStatus::Unverified)),
    )
    .await
}

async fn stale_owner_pin(
    instance: &Instance,
    owner: &mut AccountSession,
    admin: &PublicKey,
) -> Result<()> {
    let identity = Box::pin(owner.create_identity("owner identity", admin)).await?;
    let tips = identity.database().snapshot().await?.into_tips();
    let key = PrivateKey::generate();
    let signer = DatabaseKey::with_identity(
        identity.signing_key().clone(),
        identity.delegation_key_at(tips.clone()),
    );
    let auth = app_auth(identity.root_id(), tips.clone(), &key.public_key())?;
    let prepared = PreparedLogin::owned(
        instance,
        admin.clone(),
        &NewAccount::passwordless("app"),
        key,
        "app",
        signer,
        auth,
    )
    .await?;
    let install = prepared.validate(instance, admin).await?;
    let engine = instance.require_local_engine()?;
    // Invalidate a pinned member after validation, without changing the users cut.
    assert!(!tips.is_empty());
    for pin in &tips {
        engine
            .update_verification_status(pin, VerificationStatus::Unverified)
            .await?;
    }

    assert_invalid_install(&*engine, &install).await;
    assert_unpublished(&*engine, &prepared, None).await
}

async fn provision_refusals(backend: Box<dyn BackendImpl>) -> Result<()> {
    let (instance, mut owner) = Box::pin(Instance::create_backend(
        backend,
        NewAccount::passwordless("owner"),
    ))
    .await?;
    let admin = owner.get_default_key()?;
    Box::pin(stale_users_cut(&instance, &admin)).await?;
    Box::pin(occupied_genesis(&instance, &admin)).await?;
    Box::pin(unverified_existing_target(&instance, &admin)).await?;
    Box::pin(stale_owner_pin(&instance, &mut owner, &admin)).await
}

#[tokio::test]
async fn test_provision_refusals_in_memory() -> Result<()> {
    provision_refusals(Box::new(InMemory::new())).await
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn test_provision_refusals_sqlite() -> Result<()> {
    use crate::backend::database::Sqlite;

    provision_refusals(Box::new(Sqlite::in_memory().await?)).await
}
