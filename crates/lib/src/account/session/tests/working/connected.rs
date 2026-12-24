use super::*;
use crate::{
    account::{local_db::binding, system_databases::lookup_account_record},
    backend::BackendImpl,
    service::ServiceServer,
};
use std::os::unix::fs::PermissionsExt;
use tokio::{
    sync::watch,
    task::JoinHandle,
    time::{Duration, sleep, timeout},
};

async fn start_service(
    instance: &Instance,
    dir: &tempfile::TempDir,
) -> Result<(String, watch::Sender<()>, JoinHandle<Result<()>>)> {
    // Keep the sockets alive past logout and exercise lazy unsubscribe when
    // the service's short sweep timings are available.
    #[cfg(feature = "testing")]
    {
        use crate::service::client::{set_idle_grace_window_for_test, set_sweep_interval_for_test};
        set_idle_grace_window_for_test(Duration::from_millis(20));
        set_sweep_interval_for_test(Duration::from_millis(5));
    }
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    let server = ServiceServer::bind(instance.clone(), dir.path().join("working.sock")).await?;
    let url = format!("unix://{}", server.socket_path().display());
    let (shutdown, rx) = watch::channel(());
    Ok((url, shutdown, tokio::spawn(server.run(rx))))
}

async fn projected(instance: &Instance, id: &ID) -> Result<bool> {
    use crate::crdt::doc::path;
    let tx = instance
        .sync()
        .unwrap()
        .sync_tree()
        .new_transaction()
        .await?;
    let row = tx
        .get_store::<DocStore>("database_users")
        .await?
        .get_path_as::<String>(&path!(&id.to_string(), "combined_settings"))
        .await?;
    Ok(serde_json::from_str::<SyncSettings>(&row)?.sync_enabled)
}

async fn wait_for(message: &str, condition: impl Fn() -> bool) {
    timeout(Duration::from_secs(10), async {
        while !condition() {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect(message);
}

async fn wait_for_mapping(observer: &AccountSession, id: &ID, app: &PublicKey) -> Result<()> {
    let identity = SigKey::from_pubkey(app);
    // Only sync getters: an inventory read, reopen or reference lookup here
    // could hide a missing watch publication on this retained session.
    wait_for("observer did not publish the new mapping", || {
        observer.key_mapping(app, id).ok().flatten().as_ref() == Some(&identity)
    })
    .await;
    assert_eq!(observer.find_key(id)?.as_ref(), Some(app));
    Ok(())
}

#[tokio::test]
async fn connected_working_linked_apps_have_independent_bindings() -> Result<()> {
    let (instance, initial) = working_session().await?;
    drop(initial);
    let dir = tempfile::tempdir()?;
    let (url, shutdown, server) = start_service(&instance, &dir).await?;
    let owner = Instance::connect(&url)
        .await?
        .login_account("owner", "")
        .await?;
    linked_apps(owner, async || Instance::connect(&url).await).await?;
    drop(shutdown);
    server.await.unwrap()?;
    Ok(())
}

#[tokio::test]
async fn connected_working_publisher_and_genesis_are_independent() -> Result<()> {
    use crate::{
        account::{Account, local_db::fixture},
        auth::AuthSettings,
        service::protocol::ServiceResponse,
    };
    let primary = Box::new(InMemory::new())
        .activate_managed_local_account_state()
        .await?;
    let (instance, admin) =
        Instance::create_backend(primary, NewAccount::passwordless("owner")).await?;
    // The bootstrapped admin is already bound. Register the peer on a
    // separate Account, leaving its first publication to the service.
    let genesis_key = PrivateKey::generate();
    let mut auth = AuthSettings::new();
    auth.add_key(
        &genesis_key.public_key(),
        AuthKey::active(None, Permission::Admin(0)),
    )?;
    let account = Account::create(&instance, genesis_key.clone(), "unbound", auth).await?;
    let account = account.database();
    let key = PrivateKey::generate();
    let public = key.public_key();
    let grant = async |permission| {
        let tx = account.new_transaction().await?;
        tx.get_settings()?
            .set_auth_key(&public, AuthKey::active(None, permission))
            .await?;
        tx.commit().await
    };
    grant(Permission::Admin(5)).await?;
    admin
        .admin()
        .await?
        .register_account_login(account.root_id(), key, NewAccount::passwordless("peer"))
        .await?;
    let signer = AccountSigner::new(account.root_id().clone(), genesis_key);
    let candidate = fixture::candidate(&instance, &signer).await?;
    let dir = tempfile::tempdir()?;
    let (url, shutdown, server) = start_service(&instance, &dir).await?;
    let client = Instance::connect(&url).await?;
    let conn = client.remote_connection().unwrap();
    let (login, _, _, Some((proof, None))) = conn.trusted_login("peer", "").await? else {
        panic!("expected unbound login")
    };
    let publish = || conn.publish_account_database(&login, candidate.root_id().clone(), &proof);
    grant(Permission::Write(5)).await?;
    assert!(publish().await.is_err());
    assert!(binding(&instance, account.root_id()).await?.is_none());
    assert!(client.login_account("peer", "").await.is_err());
    grant(Permission::Admin(5)).await?;
    let (_, _, _, Some((new_proof, None))) = conn.trusted_login("peer", "").await? else {
        panic!("expected unbound login")
    };
    assert!(
        publish().await.is_err(),
        "same-login replacement revived a stale proof"
    );
    assert!(
        matches!(conn.publish_account_database(&login, candidate.root_id().clone(), &new_proof).await?, ServiceResponse::WorkingAccountState(Some(id)) if id == *candidate.root_id())
    );
    grant(Permission::Write(5)).await?;
    let peer = client.login_account("peer", "").await?;
    let before = conn.local_account_state(&login).await?;
    let native = serde_json::to_vec(&LocalAccountState::default())?;
    assert!(
        conn.exchange_local_account_state(&login, before.as_deref(), &native)
            .await
            .is_err()
    );
    assert_eq!(conn.local_account_state(&login).await?, before);
    assert_eq!(peer.get_default_key()?, public);
    drop(shutdown);
    server.await.unwrap()?;
    Ok(())
}

#[tokio::test]
async fn connected_working_replacement_and_drop_during_delivery() -> Result<()> {
    let (instance, mut writer) = working_session().await?;
    let account = writer.account().id().clone();
    let root = working_root(&instance, &account).await?;
    let dir = tempfile::tempdir()?;
    let (url, shutdown, server) = start_service(&instance, &dir).await?;
    let client = Instance::connect(&url).await?;
    let mut old = client.login_account("owner", "").await?;
    let key = writer.get_default_key()?;
    let target = ID::from_bytes("pending");
    let pause = Arc::new(tokio::sync::Barrier::new(2));
    let state = &old.working.as_ref().unwrap().state;
    *state.after_sample.lock().await = Some(pause.clone());
    writer
        .map_key(&key, &target, SigKey::from_pubkey(&key))
        .await?;
    timeout(Duration::from_secs(5), pause.wait()).await.unwrap();
    let revision = old.key_view.read().unwrap().revision;
    writer
        .map_key(&key, &ID::from_bytes("second"), SigKey::from_pubkey(&key))
        .await?;
    wait_for("second invalidation was suppressed", || {
        old.key_view.read().unwrap().revision > revision
    })
    .await;
    assert!(old.find_key(&target).is_err());
    let replacement = client.login_account("owner", "").await?;
    pause.wait().await;
    assert!(old.databases().await.is_err());
    assert!(old.find_key(&target).is_err());
    let secret = PrivateKey::generate();
    assert!(old.import_private_key(secret.clone(), None).await.is_err());
    assert_eq!(replacement.find_key(&target)?, Some(key.clone()));
    for tree in [&root, &account] {
        assert_eq!(client.write_callback_count(tree), 1);
    }
    let conn = client.remote_connection().unwrap();
    conn.pause_next_frame(pause.clone());
    writer
        .map_key(&key, &ID::from_bytes("third"), SigKey::from_pubkey(&key))
        .await?;
    timeout(Duration::from_secs(5), pause.wait()).await.unwrap();
    drop(replacement);
    for tree in [&root, &account] {
        assert_eq!(client.write_callback_count(tree), 0);
    }
    pause.wait().await;
    timeout(Duration::from_secs(5), conn.get_instance_metadata())
        .await
        .unwrap()?;
    let fresh = client.login_account("owner", "").await?;
    assert!(
        fresh.get_signing_key(&secret.public_key()).is_err(),
        "stale login changed custody"
    );
    drop(shutdown);
    server.await.unwrap()?;
    Ok(())
}

#[tokio::test]
async fn connected_working_same_login_publishes_to_retained_client() -> Result<()> {
    // Register a separate Account without logging in. Its first connected
    // login must submit and bind a candidate before either client can write.
    let primary = Box::new(InMemory::new())
        .activate_managed_local_account_state()
        .await?;
    let (instance, admin) =
        Instance::create_backend(primary, NewAccount::passwordless("admin")).await?;
    admin
        .admin()
        .await?
        .create_account(NewAccount::passwordless("owner"))
        .await?;
    admin.logout()?;
    let (_, info) = lookup_account_record(&instance.users_db().await?, "owner").await?;
    assert!(binding(&instance, &info.account_id).await?.is_none());
    let dir = tempfile::tempdir()?;
    let (url, shutdown, server) = start_service(&instance, &dir).await?;
    let writer_client = Instance::connect(&url).await?;
    let observer_client = Instance::connect(&url).await?;
    let mut writer = writer_client.login_account("owner", "").await?;
    assert_eq!(writer.account().id(), &info.account_id);
    assert!(binding(&instance, &info.account_id).await?.is_some());
    let app = writer
        .import_private_key(PrivateKey::generate(), None)
        .await?;
    let observer = observer_client.login_account("owner", "").await?;
    assert_eq!(observer.login_id(), writer.login_id());
    assert_eq!(observer.account().id(), writer.account().id());
    assert_eq!(observer.get_signing_key(&app)?.public_key(), app);

    // Creating outside AccountSession leaves a known, unmapped target.
    let target =
        Database::create(&writer_client, writer.get_signing_key(&app)?, Doc::new()).await?;
    let id = target.root_id();
    assert_eq!(observer.key_mapping(&app, id)?, None);
    writer.map_key(&app, id, SigKey::from_pubkey(&app)).await?;
    wait_for_mapping(&observer, id, &app).await?;
    signed_write(&observer.open_database(id).await?, &app, "same-login").await?;

    drop(shutdown);
    server.await.expect("service task panicked")?;
    Ok(())
}

#[tokio::test]
async fn connected_working_aliases_share_mappings_not_authority_or_lifetime() -> Result<()> {
    let (instance, initial) = working_session().await?;
    let account = initial.account().id().clone();
    let root = working_root(&instance, &account).await?;
    let alias_secret = PrivateKey::generate();
    let alias_key = alias_secret.public_key();
    let tx = initial.account().database().new_transaction().await?;
    tx.get_settings()?
        .set_auth_key(&alias_key, AuthKey::active(None, Permission::Admin(5)))
        .await?;
    tx.commit().await?;
    let alias = initial
        .admin()
        .await?
        .register_account_login(&account, alias_secret, NewAccount::passwordless("alias"))
        .await?;
    initial.logout()?;

    let dir = tempfile::tempdir()?;
    let (url, shutdown, server) = start_service(&instance, &dir).await?;
    instance.enable_sync().await?;
    let writer_client = Instance::connect(&url).await?;
    let observer_client = Instance::connect(&url).await?;
    let mut writer = writer_client.login_account("owner", "").await?;
    let mut observer = observer_client.login_account("alias", "").await?;
    let owner_key = writer.get_default_key()?;
    assert_eq!(observer.account().id(), &account);
    assert_eq!(observer.login_id(), alias);
    assert_ne!(observer.login_id(), writer.login_id());
    assert_eq!(observer.get_default_key()?, alias_key);
    assert!(observer.get_signing_key(&owner_key).is_err());
    assert!(writer.get_signing_key(&alias_key).is_err());

    let secret = PrivateKey::generate();
    let app = writer.import_private_key(secret.clone(), None).await?;
    assert!(observer.get_signing_key(&app).is_err());
    assert_eq!(observer.import_private_key(secret, None).await?, app);
    let target = writer.create_database(Doc::new(), &app).await?;
    let id = target.root_id();
    wait_for_mapping(&observer, id, &app).await?;

    assert_eq!(observer.reference("app", "root").await?, None);
    writer.set_reference("app", "root", id).await?;
    assert_eq!(observer.reference("app", "root").await?.as_ref(), Some(id));
    let retained = observer.open_reference("app", "root").await?.unwrap();
    assert_eq!(retained.root_id(), id);
    signed_write(&retained, &app, "before-revocation").await?;

    let private = writer.create_database(Doc::new(), &owner_key).await?;
    let private_id = private.root_id();
    writer
        .map_key(&app, private_id, SigKey::from_pubkey(&app))
        .await?;
    wait_for_mapping(&observer, private_id, &app).await?;
    writer.set_reference("app", "private", private_id).await?;
    assert_eq!(
        observer.reference("app", "private").await?.as_ref(),
        Some(private_id)
    );
    let denied = observer.open_reference("app", "private").await.unwrap_err();
    assert!(
        denied.to_string().contains("[auth::PermissionDenied]"),
        "expected target Auth denial, got {denied:?}"
    );

    assert!(!retained.is_shared().await?);
    target.share().await?;
    assert!(retained.is_shared().await?);
    assert!(projected(&instance, id).await?);
    retained.stop_sharing().await?;
    assert!(!target.is_shared().await?);
    assert!(!projected(&instance, id).await?);
    target.share().await?;
    wait_for_mapping(&observer, id, &app).await?;

    let watched = [&account, &root];
    for tree in watched {
        assert!(
            instance.write_callback_count(tree) >= 2,
            "missing service watches for {tree}"
        );
    }
    // Revoke only the alias's Account grant, not the app's target grant.
    let tx = writer.account().database().new_transaction().await?;
    tx.get_settings()?.revoke_auth_key(&alias_key).await?;
    tx.commit().await?;
    wait_for(
        "Account revocation did not retire the observer's mapping view",
        || observer.find_key(id).is_err() && observer.key_mapping(&app, id).is_err(),
    )
    .await;
    assert!(observer.open_database(id).await.is_err());
    wait_for_mapping(&writer, id, &app).await?;
    signed_write(&retained, &app, "after-revocation").await?;

    observer.logout()?;
    assert!(target.is_shared().await?);
    drop(writer);
    wait_for("client kept working watches after logout/drop", || {
        watched.iter().all(|tree| {
            writer_client.write_callback_count(tree) == 0
                && observer_client.write_callback_count(tree) == 0
        })
    })
    .await;

    let daemon_watches_released = || {
        watched
            .iter()
            .all(|tree| instance.write_callback_count(tree) == 0)
    };
    #[cfg(feature = "testing")]
    wait_for(
        "sweep kept dropped working watches on the daemon",
        daemon_watches_released,
    )
    .await;
    assert!(target.is_shared().await.is_err());
    assert!(retained.stop_sharing().await.is_err());
    signed_write(&retained, &app, "after-logout").await?;

    // Without the short sweep hooks, verify daemon cleanup on disconnect.
    drop((private, target, retained, writer_client, observer_client));
    wait_for(
        "daemon kept working watches after disconnect",
        daemon_watches_released,
    )
    .await;
    drop(shutdown);
    server.await.expect("service task panicked")?;
    Ok(())
}
