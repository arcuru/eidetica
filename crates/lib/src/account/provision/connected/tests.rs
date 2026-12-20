use super::*;
use crate::{backend::database::InMemory, service::ServiceServer};

#[tokio::test]
async fn provision_unix_rejects_substitution_and_changed_actor() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let (owner, session) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
            .await?;
    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    let path = dir.path().join("owner.sock");
    let url = format!("unix://{}", path.display());
    let service = ServiceServer::bind(owner.clone(), &path).await?;
    let (stop, rx) = tokio::sync::watch::channel(());
    let task = tokio::spawn(service.run(rx));
    let client = Instance::connect(&url).await?;
    let admin = client.login_account("admin", "").await?;
    let view = admin.admin().await?;
    let candidate = view
        .prepare_account(NewAccount::passwordless("candidate"))
        .await?;
    let intent = candidate.intent().clone();
    let actor = admin.get_default_key()?;
    let engine = owner.require_local_engine()?;
    let roots = engine.all_roots().await?;
    let login = LoginInstallation {
        login_id: intent.login_id.clone(),
        account_info: candidate.info.clone(),
        admin: actor.clone(),
        installation_proof: candidate.installation_proof.clone(),
    };
    let entry = candidate.genesis.clone();
    let receive = |login| {
        PreparedLogin::receive(
            &owner,
            &actor,
            ProvisionKind::Ordinary,
            entry.clone(),
            login,
        )
    };
    receive(login.clone())?;
    let mut changed = login.clone();
    changed.account_info.created_at += 1;
    assert!(receive(changed).is_err());
    let mut changed = login.clone();
    changed.account_info.credentials.root_key_id = PrivateKey::generate().public_key();
    assert!(receive(changed).is_err());
    let mut changed = login.clone();
    changed.account_info.credentials.bundle =
        session.account_info().unwrap().credentials.bundle.clone();
    assert!(receive(changed).is_err());
    let mut changed = login.clone();
    changed.login_id = uuid::Uuid::new_v4().to_string();
    assert!(receive(changed).is_err());
    assert!(
        PreparedLogin::receive(&owner, &actor, ProvisionKind::Existing, None, login.clone())
            .is_err()
    );
    assert!(!format!("{login:?}").contains("candidate"));

    let mut changed = view
        .prepare_account(NewAccount::passwordless("other"))
        .await?;
    changed.installation_proof = candidate.installation_proof.clone();
    assert!(
        matches!(view.install_prepared(changed).await, Err(crate::Error::Account(e)) if matches!(*e, AccountError::InsufficientPermissions))
    );
    client
        .remote_connection()
        .unwrap()
        .authenticate_signer(&PrivateKey::generate())
        .await?;
    assert!(
        matches!(view.install_prepared(candidate).await, Err(crate::Error::Account(e)) if matches!(*e, AccountError::InsufficientPermissions))
    );
    drop(stop);
    task.await.unwrap()?;

    // Even the same proven administrator cannot install on a signer-only service.
    let service = ServiceServer::bind(owner.clone(), &path)
        .await?
        .without_credentials();
    let (stop, rx) = tokio::sync::watch::channel(());
    let task = tokio::spawn(service.run(rx));
    let client = Instance::connect(&url).await?;
    client
        .remote_connection()
        .unwrap()
        .authenticate_signer(&session.default_signing_key()?)
        .await?;
    let candidate = PreparedLogin::ordinary(
        &client,
        actor.clone(),
        &NewAccount::passwordless("disabled"),
    )
    .await?;
    assert!(
        matches!(candidate.install(&client, &actor).await, Err(crate::Error::Account(e)) if matches!(*e, AccountError::InsufficientPermissions))
    );
    drop(stop);
    task.await.unwrap()?;
    assert_eq!(engine.all_roots().await?, roots);
    assert_eq!(session.admin().await?.list_accounts().await?, ["admin"]);
    Ok(())
}
