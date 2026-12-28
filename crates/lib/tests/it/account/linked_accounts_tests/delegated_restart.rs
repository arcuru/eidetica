use std::path::Path;

use eidetica::backend::{VerificationStatus, database::Sqlite};

use super::{
    Account, AccountSession, AccountSigner, DatabaseKey, Error, HttpTransport,
    IdentityRegistration, Instance, NewAccount, Permission, Result, SigKey, SyncError,
    SyncSettings, bounds, direct_auth, grant, installation, run_two_installations,
    start_sync_server, transfer_verified, verify_entry_signature, write,
};

#[test]
fn test_delegated_account_restart_embedded() -> Result<()> {
    run_two_installations(|| exercise_restart(false))
}

#[cfg(all(unix, feature = "service"))]
#[test]
fn test_delegated_account_restart_service() -> Result<()> {
    run_two_installations(|| exercise_restart(true))
}

async fn with_client<T>(
    instance: &Instance,
    socket: Option<&Path>,
    app: impl AsyncFnOnce(Instance, Option<String>) -> Result<T>,
) -> Result<T> {
    #[cfg(all(unix, feature = "service"))]
    if let Some(socket) = socket {
        let server = eidetica::service::ServiceServer::bind(instance.clone(), socket).await?;
        let (shutdown, rx) = tokio::sync::watch::channel(());
        let running = tokio::spawn(server.run(rx));
        let url = format!("unix://{}", socket.display());
        let result = async {
            let client = Instance::connect(&url).await?;
            app(client, Some(url)).await
        }
        .await;
        drop(shutdown);
        running.await.expect("service task panicked")?;
        return result;
    }
    assert!(socket.is_none());
    app(instance.clone(), None).await
}

async fn exercise_restart(connected: bool) -> Result<()> {
    let first = installation().await?;
    let mut owner = first.login_account("admin", "").await?;
    let owner_key = owner.add_private_key(None).await?;
    let team = owner.create_identity("team", &owner_key).await?;
    let owner_signer = owner.get_signing_key(&owner_key)?;

    let write_bound = Permission::Write(30);
    let mut original_auth = direct_auth(&owner_key)?;
    original_auth.add_delegated_tree(team.as_delegation(bounds(write_bound)).await?)?;
    let group =
        Account::create(&first, owner_signer.clone(), "Group", original_auth.clone()).await?;
    let unrelated =
        Account::create(&first, owner_signer, "Unrelated", direct_auth(&owner_key)?).await?;
    let root = group.id();
    let unrelated_id = unrelated.id();
    assert!(!original_auth.has_global_permission());

    Box::pin(first.enable_sync()).await?;
    start_sync_server(&first.sync().unwrap()).await;
    let ticket = team.database().share_ticket().await?;
    owner
        .track_database(root, &owner_key, SyncSettings::disabled())
        .await?;
    owner
        .track_database(unrelated_id, &owner_key, SyncSettings::disabled())
        .await?;
    let sharing = owner.open_database_with_key(root, &owner_key).await?;
    let group_ticket = sharing.share_ticket().await?;
    let unrelated_ticket = owner
        .open_database_with_key(unrelated_id, &owner_key)
        .await?
        .share_ticket()
        .await?;
    let _initial = write(group.database(), "from sharing installation").await?;
    let dir = tempfile::tempdir()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    }
    let db_path = dir.path().join("recipient.sqlite");
    let socket_before = dir.path().join("before.sock");
    let socket_after = dir.path().join("after.sock");
    let password = "recipient-local password";
    let (key, exact_path) = {
        let (second, bootstrap_admin) = Instance::create_backend(
            Box::new(Sqlite::open(&db_path).await?),
            NewAccount::with_password("recipient", password),
        )
        .await?;
        drop(bootstrap_admin);
        Box::pin(second.enable_sync()).await?;
        second
            .sync()
            .unwrap()
            .register_transport("http", HttpTransport::builder())
            .await?;
        let saved = with_client(
            &second,
            connected.then_some(socket_before.as_path()),
            async |client, _| {
                let mut local = client.login_account("recipient", password).await?;
                let key = local
                    .add_private_key(Some("Group installation key"))
                    .await?;
                assert_ne!(key, owner_key);
                // The public Identity can be replicated before the new key
                // becomes a concrete member. Its proof alone is not authority.
                second.sync().unwrap().sync_with_ticket(&ticket).await?;
                assert!(second.has_database(team.root_id()).await);
                assert!(team.keys().await?.get_key_by_pubkey(&key).is_err());
                let membership = Permission::Write(5);
                assert!(matches!(
                    Box::pin(local.register_identity(
                        "team",
                        &ticket,
                        &key,
                        membership,
                        SyncSettings::disabled(),
                    ))
                    .await?,
                    IdentityRegistration::Pending
                ));
                let pending = owner
                    .pending_access_requests(team.root_id(), &owner_key)
                    .await?;
                let [(request_id, request)] = pending.as_slice() else {
                    panic!("expected one Identity membership request");
                };
                assert!(request.require_direct_key);
                assert_eq!(request.requesting_pubkey, key);
                team.add_key(&key, grant(membership)).await?;
                owner
                    .complete_access_request(team.root_id(), request_id, &owner_key)
                    .await?;
                let IdentityRegistration::Active(member) = Box::pin(local.register_identity(
                    "team",
                    &ticket,
                    &key,
                    membership,
                    SyncSettings::disabled(),
                ))
                .await?
                else {
                    panic!("approved Identity did not activate");
                };
                assert!(!second.has_database(root).await);

                assert!(
                    member
                        .fetch_account(&unrelated_ticket, &first.id())
                        .await
                        .is_err()
                );
                assert!(!second.has_database(unrelated_id).await);
                sharing.stop_sharing().await?;
                assert!(
                    member
                        .fetch_account(&group_ticket, &first.id())
                        .await
                        .is_err()
                );
                assert!(!second.has_database(root).await);
                sharing.share().await?;
                assert!(
                    member
                        .fetch_account(&group_ticket, &second.id())
                        .await
                        .is_err()
                );
                assert!(!second.has_database(root).await);
                let fetched = member.fetch_account(&group_ticket, &first.id()).await?;
                assert_eq!(fetched.id(), root);
                assert_eq!(fetched.get_name().await?, "Group");
                assert_eq!(
                    fetched.database().snapshot().await?,
                    group.database().snapshot().await?
                );
                assert!(second.has_database(root).await);
                assert!(!second.has_database(unrelated_id).await);
                let first_sync = first.sync().unwrap();
                let second_sync = second.sync().unwrap();
                assert!(first_sync.get_tree_peers(root).await?.is_empty());
                assert!(second_sync.get_tree_peers(root).await?.is_empty());
                assert!(
                    owner
                        .pending_access_requests(root, &owner_key)
                        .await?
                        .is_empty()
                );
                assert!(
                    owner
                        .pending_access_requests(unrelated_id, &owner_key)
                        .await?
                        .is_empty()
                );
                assert!(local.key_mapping(&key, root)?.is_none());
                let path = fetched
                    .auth_identity()
                    .expect("explicit Identity path")
                    .clone();
                assert_eq!(path, member.delegation_key().await?);
                local.map_key(&key, root, path.clone()).await?;
                local.logout()?;
                Ok((key, path))
            },
        )
        .await?;
        // Closing the client socket doesn't drain installation-owned sync work.
        let sync = second.sync().expect("sync enabled on the recipient");
        sync.stop_server_for_shutdown().await?;
        sync.drain_peer_work_for_shutdown().await;
        let original = second.downgrade();
        drop(second);
        assert!(original.upgrade().is_none(), "original host still running");
        saved
    };

    let second = Instance::open_backend(Box::new(Sqlite::open(&db_path).await?)).await?;
    Box::pin(second.enable_sync()).await?;
    second
        .sync()
        .unwrap()
        .register_transport("http", HttpTransport::builder())
        .await?;
    with_client(
        &second,
        connected.then_some(socket_after.as_path()),
        async |client, url| {
            let local = client.login_account("recipient", password).await?;
            assert_ne!(local.account().id(), root);
            let member = local.activate_identity("team").await?;
            let path = local.key_mapping(&key, root)?.expect("saved path");
            assert_eq!(path, exact_path);
            let signer = AccountSigner::new(
                root.clone(),
                DatabaseKey::with_identity(local.get_signing_key(&key)?, path.clone()),
            );
            local.logout()?;
            let access = match &url {
                Some(url) => signer.connect(url).await?,
                None => client,
            };
            assert!(
                signer
                    .with_identity(SigKey::from_pubkey(&key))
                    .open_account(&access)
                    .await
                    .is_err()
            );
            assert!(signer.open_database(&access, unrelated_id).await.is_err());

            let reopened = AccountSession::from_signer(&access, signer.clone()).await?;
            assert_eq!(reopened.account().id(), root);
            assert_eq!(reopened.account().get_name().await?, "Group");
            assert!(reopened.account_info().is_none());
            assert_eq!(reopened.account().auth_identity(), Some(&path));
            let db = reopened.account().database();
            // The delegated permission resolver runs on the host. Connected
            // clients exercise the bound through the signed write and the
            // denied Auth edit, not a client-side cross-tree permission query.
            if url.is_none() {
                assert_eq!(db.current_permission().await?, write_bound);
            }
            let entry = write(db, "after restart").await?;
            assert_eq!(entry.auth().key, path);
            verify_entry_signature(&entry, &key)?;
            let tx = db.new_transaction().await?;
            tx.get_settings()?
                .set_auth_key(&key, grant(Permission::Read))
                .await?;
            assert!(
                tx.commit().await.is_err(),
                "Write must not change Account Auth"
            );
            assert_eq!(
                db.get_settings().await?.auth_snapshot().await?.as_doc(),
                original_auth.as_doc()
            );
            reopened.logout()?;

            // The recipient already has a local branch. Prove the warm fetch
            // ingests a new peer entry rather than only opening the local copy.
            let backend = second.backend().local_engine().unwrap();
            let warm = write(group.database(), "warm refresh before revocation").await?.id();
            assert!(!second.has_entry(&warm).await);
            let fetched = member.fetch_account(&group_ticket, &first.id()).await?;
            assert_eq!(fetched.id(), root);
            assert_eq!(
                backend.get_verification_status(&warm).await?,
                VerificationStatus::Verified
            );
            let held = fetched.database().snapshot().await?;
            let stale_identity = backend.verified_snapshot(team.root_id()).await?;

            team.revoke_key(&key).await?;
            let fresh = write(group.database(), "after revocation: must not transfer").await?.id();
            assert!(!second.has_entry(&fresh).await);
            // B has not replicated the removal yet. A knows it and refuses a
            // fresh pull even though the target Account's Auth is unchanged.
            let error = member
                .fetch_account(&group_ticket, &first.id())
                .await
                .expect_err("warm fetch must refuse revoked membership");
            let reason = "passive read unavailable";
            match (connected, &error) {
                (false, Error::Sync(sync)) => assert!(
                    matches!(sync.as_ref(), SyncError::PermissionDenied(message) if message == reason),
                    "expected passive-read permission denial, got {error:?}"
                ),
                // The service currently wraps this SyncError in its wire error fallback.
                (true, Error::Io(io)) => assert_eq!(
                    io.to_string(),
                    format!("[sync::PermissionDenied] Permission denied: {reason}")
                ),
                _ => panic!("expected passive-read permission denial, got {error:?}"),
            }
            assert_eq!(backend.verified_snapshot(team.root_id()).await?, stale_identity);
            assert_eq!(member.open_account(root).await?.database().snapshot().await?, held);
            let missing = backend.get(&fresh).await.expect_err("revoked marker transferred");
            assert!(
                missing.is_not_found(),
                "expected the revoked marker to be absent, got {missing:?}"
            );
            assert_eq!(
                group
                    .database()
                    .get_settings()
                    .await?
                    .auth_snapshot()
                    .await?
                    .as_doc(),
                original_auth.as_doc()
            );
            assert!(
                owner
                    .pending_access_requests(root, &owner_key)
                    .await?
                    .is_empty()
            );
            transfer_verified(&first, &second, team.root_id()).await?;
            let access = match &url {
                Some(url) => signer.connect(url).await?,
                None => second.clone(),
            };
            assert!(
                AccountSession::from_signer(&access, signer).await.is_err(),
                "saved path cannot restore revoked membership"
            );
            Ok(())
        },
    )
    .await
}
