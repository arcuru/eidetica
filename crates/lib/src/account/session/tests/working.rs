#[cfg(all(unix, feature = "service"))]
mod connected;
mod publication;

use super::*;
use crate::{
    account::AccountSigner,
    auth::{
        AuthKey,
        crypto::{PrivateKey, verify_entry_signature},
    },
};

async fn working_session() -> Result<(Instance, AccountSession)> {
    let (instance, initial) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
            .await?;
    drop(initial);
    instance.enable_working_fixture();
    let owner = instance.login_account("owner", "").await?;
    Ok((instance, owner))
}

async fn working_root(instance: &Instance, account: &ID) -> Result<ID> {
    let locator = instance
        .require_local_engine()?
        .local_account_record(&format!("account-db:{account}"))
        .await?
        .expect("registered login did not provision working state");
    let locator: serde_json::Value = serde_json::from_slice(&locator)?;
    Ok(serde_json::from_value(locator["root"].clone())?)
}

async fn signed_write(database: &Database, app: &PublicKey, label: &str) -> Result<()> {
    let tx = database.new_transaction().await?;
    tx.get_store::<DocStore>("data")
        .await?
        .set(label, "written")
        .await?;
    let entry = tx.commit().await?;
    verify_entry_signature(&database.get_entry(entry).await?, app)?;
    Ok(())
}

#[tokio::test]
async fn working_logins_share_mappings_with_distinct_custody() -> Result<()> {
    let (instance, mut owner) = working_session().await?;
    let account = owner.account().id().clone();
    let root = working_root(&instance, &account).await?;
    let owner_key = owner.get_default_key()?;
    let observer_secret = PrivateKey::generate();
    let observer_key = observer_secret.public_key();

    let tx = owner.account().database().new_transaction().await?;
    tx.get_settings()?
        .set_auth_key(&observer_key, AuthKey::active(None, Permission::Admin(5)))
        .await?;
    tx.commit().await?;
    let observer_login = owner
        .admin()
        .await?
        .register_account_login(
            &account,
            observer_secret,
            NewAccount::passwordless("observer"),
        )
        .await?;
    let mut observer = instance.login_account("observer", "").await?;
    assert_eq!(observer.login_id(), observer_login);
    assert_ne!(owner.login_id(), observer.login_id());
    assert_eq!(observer.account().id(), &account);
    assert_eq!(observer.get_default_key()?, observer_key);
    assert_ne!(owner_key, observer_key);
    assert!(owner.get_signing_key(&observer_key).is_err());
    assert!(observer.get_signing_key(&owner_key).is_err());

    let app_secret = PrivateKey::generate();
    let app = owner
        .import_private_key(app_secret.clone(), Some("app"))
        .await?;
    assert!(observer.get_signing_key(&app).is_err());
    assert_eq!(
        observer
            .import_private_key(app_secret.clone(), None)
            .await?,
        app
    );
    let target = owner.create_database(Doc::new(), &app).await?;
    let id = target.root_id();
    let identity = Some(SigKey::from_pubkey(&app));
    // No intervening async refresh on the observing session.
    assert_eq!(observer.find_key(id)?, Some(app.clone()));
    assert_eq!(observer.key_mapping(&app, id)?, identity);
    assert_eq!(observer.key_display_name(&app), Some("app"));
    // A real mapping cannot supply a missing target grant.
    let private = owner.create_database(Doc::new(), &owner_key).await?;
    assert_eq!(observer.find_key(private.root_id())?, None);
    observer
        .map_key(
            &observer_key,
            private.root_id(),
            SigKey::from_pubkey(&observer_key),
        )
        .await?;
    assert!(observer.open_database(private.root_id()).await.is_err());

    owner.set_reference("app", "root", id).await?;
    assert_eq!(observer.reference("app", "root").await?.as_ref(), Some(id));
    let retained = observer.open_reference("app", "root").await?.unwrap();
    assert_eq!(retained.root_id(), id);
    signed_write(&retained, &app, "before-revocation").await?;
    assert!(
        !observer
            .try_verified_store_tips(id, "data")
            .await?
            .unwrap()
            .is_empty()
    );

    let extra_secret = PrivateKey::generate();
    let extra = observer
        .import_private_key(extra_secret.clone(), None)
        .await?;
    assert_eq!(observer.key_mapping(&app, id)?, identity);
    assert_eq!(owner.key_mapping(&app, id)?, identity);
    assert!(owner.get_signing_key(&extra).is_err());
    assert_eq!(owner.get_default_key()?, owner_key);
    assert_eq!(observer.get_default_key()?, observer_key);

    owner
        .admin()
        .await?
        .create_account(NewAccount::passwordless("other"))
        .await?;
    let mut other = instance.login_account("other", "").await?;
    assert_ne!(other.account().id(), &account);
    assert_eq!(
        other.import_private_key(app_secret.clone(), None).await?,
        app
    );
    assert_eq!(other.find_key(id)?, None);
    assert_eq!(other.key_mapping(&app, id)?, None);
    assert_eq!(other.reference("app", "root").await?, None);
    assert!(other.open_database(id).await.is_err());
    other.logout()?;

    target.share().await?;
    assert!(target.is_shared().await?);
    assert_working_storage_has_no_secrets(
        &instance,
        [&owner, &observer],
        [&account, &root],
        [&app_secret, &extra_secret],
    )
    .await?;
    assert!(instance.write_callback_count(&account) + instance.write_callback_count(&root) > 0);

    // Change only Account Auth, not the working database or target Auth.
    let stale = observer.read_local_state().await?;
    let revision = observer.key_view.read().unwrap().revision;
    let tx = owner.account().database().new_transaction().await?;
    tx.get_settings()?.revoke_auth_key(&observer_key).await?;
    tx.commit().await?;
    assert!(observer.find_key(id).is_err());
    assert!(
        observer
            .working
            .as_ref()
            .unwrap()
            .state
            .finish_sample(revision, stale)
            .is_err_and(|e| e.is_conflict())
    );
    assert!(observer.key_mapping(&app, id).is_err());
    assert!(observer.open_database(id).await.is_err());
    assert!(observer.databases().await.is_err());
    assert!(observer.try_verified_store_tips(id, "data").await.is_err());
    assert_eq!(owner.key_mapping(&app, id)?, identity);
    signed_write(&retained, &app, "after-revocation").await?;

    observer.logout()?;
    assert!(
        target.is_shared().await?,
        "another login's logout revoked sharing"
    );
    owner.logout()?;
    assert_eq!(instance.write_callback_count(&account), 0);
    assert_eq!(instance.write_callback_count(&root), 0);
    assert!(target.is_shared().await.is_err());
    assert!(target.stop_sharing().await.is_err());
    signed_write(&target, &app, "after-logout").await?;
    Ok(())
}

#[tokio::test]
async fn pending_is_shared_does_not_keep_login_alive() -> Result<()> {
    use futures_util::FutureExt;

    let (instance, mut owner) = working_session().await?;
    let account = owner.account().id().clone();
    let root = working_root(&instance, &account).await?;
    let key = owner.get_default_key()?;
    let target = owner.create_database(Doc::new(), &key).await?;
    target.share().await?;
    assert_eq!(instance.write_callback_count(&account), 1);
    assert_eq!(instance.write_callback_count(&root), 1);

    // Pause inventory without borrowing or retaining the login's binding.
    let view = owner.working.as_ref().unwrap().state.clone();
    let pause = view.sampling.lock().await;
    let pending = tokio::task::unconstrained(target.is_shared());
    tokio::pin!(pending);
    assert!(futures_util::poll!(pending.as_mut()).is_pending());

    owner.logout()?;
    assert_eq!(instance.write_callback_count(&account), 0);
    assert_eq!(instance.write_callback_count(&root), 0);
    assert!(matches!(
        target.is_shared().now_or_never(),
        Some(Err(Error::Account(error)))
            if matches!(*error, AccountError::MissingDatabaseCapability { .. })
    ));

    drop(pause);
    assert!(pending.await?);
    signed_write(&target, &key, "after-logout").await?;
    Ok(())
}

async fn assert_working_storage_has_no_secrets(
    instance: &Instance,
    sessions: [&AccountSession; 2],
    trees: [&ID; 2],
    secrets: [&PrivateKey; 2],
) -> Result<()> {
    let engine = instance.require_local_engine()?;
    let mut payloads = Vec::new();
    let mut forbidden = Vec::new();
    for session in sessions {
        let bytes = engine
            .local_account_record(&format!("account-credentials:{}", session.login_id()))
            .await?
            .unwrap();
        let state: serde_json::Value = serde_json::from_slice(&bytes)?;
        assert!(state["last_login"].is_number());
        assert_eq!(state.as_object().unwrap().len(), 2);
        let bundle = &state["credentials"]["bundle"];
        forbidden.push(bundle["salt"].as_str().unwrap().as_bytes().to_vec());
        for field in ["nonce", "ciphertext"] {
            forbidden.push(serde_json::from_value::<Vec<u8>>(bundle[field].clone())?);
            forbidden.push(bundle[field].to_string().into_bytes());
        }
    }
    for tree in trees {
        for entry in engine.get_tree(tree).await? {
            payloads.push(entry.canonical_bytes()?);
        }
    }
    for needle in forbidden {
        assert!(
            !payloads
                .iter()
                .any(|bytes| bytes.windows(needle.len()).any(|window| window == needle))
        );
    }
    for secret in secrets {
        let raw = secret.to_bytes();
        let encoded = secret.to_prefixed_string();
        for needle in [raw.as_slice(), encoded.as_bytes()] {
            assert!(
                !payloads
                    .iter()
                    .any(|bytes| bytes.windows(needle.len()).any(|window| window == needle))
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn partial_import_repairs_only_the_missing_description() -> Result<()> {
    let (instance, mut owner) = working_session().await?;
    let secret = PrivateKey::generate();
    let alias_key = secret.public_key();
    let grant = async |permission| -> Result<()> {
        let tx = owner.account().database().new_transaction().await?;
        tx.get_settings()?
            .set_auth_key(&alias_key, AuthKey::active(None, permission))
            .await?;
        tx.commit().await?;
        Ok(())
    };
    grant(Permission::Read).await?;
    let alias = owner
        .admin()
        .await?
        .register_account_login(
            owner.account().id(),
            secret,
            NewAccount::passwordless("reader"),
        )
        .await?;
    let mut reader = instance.login_account("reader", "").await?;
    let app = PrivateKey::generate();
    let id = app.public_key();
    assert!(
        matches!(reader.import_private_key(app.clone(), Some("pending")).await,
        Err(Error::Account(error)) if matches!(*error, AccountError::KeyMetadataIncomplete {ref key_id, ..} if key_id == &id.to_string()))
    );
    reader.logout()?;
    let mut reader = instance.login_account("reader", "").await?;
    assert_eq!(reader.get_signing_key(&id)?.public_key(), id);
    let record = format!("account-credentials:{alias}");
    let engine = instance.require_local_engine()?;
    let before = engine.local_account_record(&record).await?.unwrap();
    assert!(reader.repair_key_metadata(&id, None).await.is_err());
    grant(Permission::Write(5)).await?;
    assert!(
        reader
            .repair_key_metadata(&owner.get_default_key()?, None)
            .await
            .is_err()
    );
    assert!(reader.import_private_key(app.clone(), None).await.is_err());
    let target = Database::create(&instance, app.clone(), Doc::new()).await?;
    assert!(
        reader
            .map_key(&id, target.root_id(), SigKey::from_pubkey(&id))
            .await
            .is_err()
    );
    reader.repair_key_metadata(&id, Some("repaired")).await?;
    reader
        .map_key(&id, target.root_id(), SigKey::from_pubkey(&id))
        .await?;
    // The other login can add custody without replacing the mapping or name.
    owner.import_private_key(app, Some("other")).await?;
    reader.repair_key_metadata(&id, Some("ignored")).await?;
    assert_eq!(reader.key_display_name(&id), Some("repaired"));
    assert_eq!(owner.key_display_name(&id), Some("repaired"));
    assert_eq!(reader.get_default_key()?, alias_key);
    assert_eq!(owner.find_key(target.root_id())?, Some(id));
    assert!(engine.local_account_record(&record).await?.unwrap() == before);
    // The first login's older root description must not become this login's default.
    let root = owner.get_default_key()?;
    reader
        .import_private_key(owner.get_signing_key(&root)?, None)
        .await?;
    assert_eq!(reader.get_default_key()?, alias_key);
    assert_eq!(
        instance
            .login_account("reader", "")
            .await?
            .get_default_key()?,
        alias_key
    );
    Ok(())
}

#[tokio::test]
async fn linked_apps_keep_separate_working_sets_even_for_a_common_signer() -> Result<()> {
    let (instance, owner) = working_session().await?;
    linked_apps(owner, || async { Ok(instance.clone()) }).await
}

async fn linked_apps(
    mut owner: AccountSession,
    connect: impl AsyncFn() -> Result<Instance>,
) -> Result<()> {
    let owner_key = owner.get_default_key()?;
    let identity = owner.create_identity("owner", &owner_key).await?;
    let common = PrivateKey::generate();
    let app = owner.import_private_key(common.clone(), None).await?;
    let private = owner.create_database(Doc::new(), &app).await?;
    let mut sibling = None;
    for name in ["one", "two"] {
        let account = owner
            .admin()
            .await?
            .provision_owned_app(name, &identity, NewAccount::passwordless(name))
            .await?;
        let mut child = connect().await?.login_account(name, "").await?;
        assert_eq!(child.account().id(), &account);
        assert!(child.get_signing_key(&owner_key).is_err());
        child.import_private_key(common.clone(), None).await?;
        assert!(child.databases().await?.is_empty());
        assert!(child.identities().await?.is_empty());
        assert!(child.open_database(private.root_id()).await.is_err());
        if let Some(id) = &sibling {
            assert_eq!(child.find_key(id)?, None);
        }
        let target = child.create_database(Doc::new(), &app).await?;
        assert_eq!(owner.find_key(target.root_id())?, None);
        sibling = Some(target.root_id().clone());
    }
    Ok(())
}

#[tokio::test]
async fn caller_held_session_does_not_publish_working_mappings() -> Result<()> {
    let (instance, mut owner) = working_session().await?;
    let account = owner.account().id();
    let root = working_root(&instance, account).await?;
    let signer = AccountSigner::new(account.clone(), owner.default_signing_key()?);
    let app_secret = PrivateKey::generate();
    let app = owner.import_private_key(app_secret.clone(), None).await?;
    let engine = instance.require_local_engine()?;
    let record = format!("account-credentials:{}", owner.login_id());
    let before = engine.local_account_record(&record).await?;
    let cut = engine.verified_snapshot(&root).await?;

    let mut held = AccountSession::from_signer(&instance, signer.clone()).await?;
    assert!(held.login_id().is_empty());
    assert!(held.account_info().is_none());
    assert!(held.get_signing_key(&app).is_err());
    held.import_private_key(app_secret, None).await?;
    let target = held.create_database(Doc::new(), &app).await?;
    let id = target.root_id();
    assert_eq!(held.find_key(id)?, Some(app.clone()));
    signed_write(&held.open_database(id).await?, &app, "caller-held").await?;
    assert!(target.share().await.is_err());

    assert_eq!(owner.find_key(id)?, None);
    assert!(owner.open_database(id).await.is_err());
    assert_eq!(engine.verified_snapshot(&root).await?, cut);
    assert_eq!(engine.local_account_record(&record).await?, before);
    held.logout()?;
    let reopened = AccountSession::from_signer(&instance, signer).await?;
    assert!(reopened.get_signing_key(&app).is_err());
    assert_eq!(reopened.find_key(id)?, None);
    Ok(())
}
