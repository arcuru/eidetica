use super::*;
use crate::backend::{
    CacheScope, ProjectionDescriptor, StoreStateLifecycle, StoreStateRequest, database::InMemory,
};

#[tokio::test]
async fn provision_owner_rejects_wrong_authority_shape_signature_and_locator() -> Result<()> {
    let (instance, owner) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
            .await?;
    let engine = instance.require_local_engine()?;
    let before = engine.all_roots().await?;
    let admin = owner.admin().await?;
    let actor = owner.get_default_key()?;
    let mut candidate = admin
        .prepare_account(NewAccount::passwordless("new"))
        .await?;
    assert!(
        candidate
            .validate(&instance, &PrivateKey::generate().public_key())
            .await
            .is_err()
    );
    let original = candidate.genesis.take().unwrap();
    candidate.genesis = Some(original.clone().with_auth(|auth| auth.signature = None));
    assert!(candidate.validate(&instance, &actor).await.is_err());
    // Even with matching coordinates, the owner's native signature check runs.
    candidate.intent.root = candidate.genesis.as_ref().unwrap().id();
    candidate.info.account_id = candidate.intent.root.clone();
    assert!(candidate.validate(&instance, &actor).await.is_err());

    // A correctly signed, authorized generic database is not necessarily the
    // requested Account. No cache may leak from successful native validation.
    let key = PrivateKey::generate();
    let mut settings = ordinary_settings("new");
    settings.set("extra", "not an Account field");
    let entry = Database::prepare_genesis(&instance, key.clone(), settings).await?;
    let id = entry.id();
    let candidate = PreparedLogin::seal(
        &instance,
        actor.clone(),
        &NewAccount::passwordless("new"),
        key,
        ProvisionKind::Ordinary,
        id.clone(),
        Some(entry),
    )?;
    assert!(candidate.validate(&instance, &actor).await.is_err());
    assert!(
        engine
            .resolve_store_state(&StoreStateRequest {
                database: id.clone(),
                store: "_auth_floors".into(),
                lifecycle: StoreStateLifecycle::Derived,
                scope: CacheScope::Shared,
                projection: ProjectionDescriptor {
                    name: "auth-frontier".into(),
                    version: 2
                },
                source_key: Snapshot::from([id]).cache_key_bytes(),
            })
            .await?
            .is_none()
    );
    assert_eq!(engine.all_roots().await?, before);
    assert!(engine.local_account_record("login:new").await?.is_none());
    Ok(())
}

#[tokio::test]
async fn provision_owned_requires_verified_proof_and_reverifies_cold() -> Result<()> {
    let (instance, mut owner) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
            .await?;
    let member = owner.add_private_key(Some("member")).await?;
    let identity = owner.create_identity("team", &member).await?;
    let admin = owner.admin().await?;
    let candidate = admin
        .prepare_owned_app("app", &identity, NewAccount::passwordless("app-login"))
        .await?;
    let root = candidate.intent().root.clone();
    let engine = instance.require_local_engine()?;
    instance
        .demote_to_unverified(identity.root_id(), identity.root_id())
        .await?;
    assert!(admin.install_prepared(candidate).await.is_err());
    assert!(engine.get(&root).await.unwrap_err().is_not_found());
    assert!(
        engine
            .local_account_record("login:app-login")
            .await?
            .is_none()
    );
    identity.database().verify().await?;
    let candidate = admin
        .prepare_owned_app("app", &identity, NewAccount::passwordless("app-login"))
        .await?;
    let intent = admin.install_prepared(candidate).await?;
    instance
        .demote_to_unverified(&intent.root, &intent.root)
        .await?;
    let report = database(&instance, &intent.root).verify().await?;
    assert_eq!(report.verified, 1);
    assert_eq!(
        intent.login(&instance, "").await?.account().id(),
        &intent.root
    );
    Ok(())
}
