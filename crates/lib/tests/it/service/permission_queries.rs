//! Compare SDK permission queries with admission on the same daemon-owned history.

use eidetica::{
    Database, Error, Instance, NewAccount, Snapshot, WriteSource,
    account::SyncSettings,
    auth::{
        AuthError,
        types::{AuthKey, Permission, SigKey},
    },
    backend::{VerificationStatus, database::InMemory},
    crdt::Doc,
};

use super::{create_user_via_admin, start_test_server};
use crate::auth::live_authority::live_delegation_pair;

#[tokio::test]
async fn delegated_permission_queries_are_not_socket_admission() -> eidetica::Result<()> {
    let (socket, _shutdown, server, _dir) = start_test_server().await;
    create_user_via_admin(&server, "member").await;
    let mut local = server.login_account("member", "").await?;
    let member = local.get_default_key()?;
    let (_identity, target, delegated) = live_delegation_pair(&server, &member).await;
    let root = target.root_id();

    let initial = SyncSettings::enabled();
    local.track_database(root, &member, initial.clone()).await?;
    let client = Instance::connect(format!("unix://{}", socket.display())).await?;
    let mut remote = client.login_account("member", "").await?;

    // Prove admission with the tracked delegated identity before adding any
    // direct grant that would let an accidental session-identity fallback pass.
    let local_db = local.open_database(root).await?;
    let remote_db = remote.open_database(root).await?;
    assert_eq!(local_db.auth_identity(), Some(&delegated));
    assert_eq!(remote_db.auth_identity(), Some(&delegated));
    let snapshot = local_db.snapshot().await?;
    assert!(!snapshot.is_empty());
    assert_eq!(remote_db.snapshot().await?, snapshot);

    // The weaker direct grant lets the connection read settings for discovery.
    // It cannot account for the delegated Write result on the embedded side.
    let tx = target.new_transaction().await?;
    tx.get_settings()?
        .set_auth_key(&member, AuthKey::active(None, Permission::Read))
        .await?;
    tx.commit().await?;

    let local_keys = Database::find_sigkeys(&server, root, &member).await?;
    let remote_keys = Database::find_sigkeys(&client, root, &member).await?;
    assert!(matches!(
        remote_keys.as_slice(),
        [(SigKey::Direct { .. }, Permission::Read)]
    ));
    let write = Permission::Write(10);
    assert_eq!(local_keys.first(), Some(&(delegated.clone(), write)));
    assert_eq!(&local_keys[1..], remote_keys.as_slice());
    assert!(Database::can_access(&server, root, &member, &write).await?);
    assert!(!Database::can_access(&client, root, &member, &write).await?);
    assert!(Database::can_access(&client, root, &member, &Permission::Read).await?);

    assert_eq!(local_db.current_permission().await?, write);

    let error = remote_db.current_permission().await.unwrap_err();
    assert!(
        matches!(error, Error::Auth(ref e) if matches!(
            e.as_ref(), AuthError::InvalidAuthConfiguration { reason }
            if reason.contains("local backend engine on remote instance")
        )),
        "{error:?}"
    );
    let preflight = error.to_string();

    server.enable_sync().await?;
    assert_eq!(local_db.ticket().await?.database_id(), root);
    assert_eq!(remote_db.ticket().await.unwrap_err().to_string(), preflight);
    assert_eq!(
        remote_db.set_shared(false).await.unwrap_err().to_string(),
        preflight
    );
    assert_eq!(
        remote
            .set_sync_preferences(root, false, true, Some(60))
            .await
            .unwrap_err()
            .to_string(),
        preflight
    );
    assert_eq!(local_db.sync_settings().await?, initial);
    assert_eq!(remote.database(root).await?.sync_settings, initial);

    local_db.stop_sharing().await?;
    assert!(!remote.database(root).await?.sync_settings.sync_enabled);
    assert_eq!(
        remote_db.share_ticket().await.unwrap_err().to_string(),
        preflight
    );
    assert!(!local_db.is_shared().await?);
    assert_eq!(local_db.share_ticket().await?.database_id(), root);
    local
        .set_sync_preferences(root, false, true, Some(60))
        .await?;
    assert_eq!(
        remote.database(root).await?.sync_settings,
        SyncSettings {
            sync_on_commit: true,
            interval_seconds: Some(60),
            ..SyncSettings::disabled()
        }
    );
    Ok(())
}

#[tokio::test]
async fn direct_permission_query_on_opt_in_handle_uses_different_cut() -> eidetica::Result<()> {
    let (socket, _shutdown, server, _dir) = start_test_server().await;
    create_user_via_admin(&server, "owner").await;
    let mut owner = server.login_account("owner", "").await?;
    let key = owner.get_default_key()?;
    let local = owner.create_database(Doc::new(), &key).await?;
    let root = local.root_id();
    let checkpoint = local.snapshot().await?;
    let expected = local.current_permission().await?;
    assert!(expected.can_admin());

    let client = Instance::connect(format!("unix://{}", socket.display())).await?;
    let remote = client
        .login_account("owner", "")
        .await?
        .open_database(root)
        .await?;

    // Author ordinary settings edits on another replica, then deliver the
    // second before its parent. No authorization setting changes on either cut.
    let (source, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("source"),
    )
    .await?;
    source
        .put_entry(
            root,
            VerificationStatus::Unverified,
            server.backend().get(root).await?,
            WriteSource::Remote,
        )
        .await?;
    let source_db = Database::open(&source, root)
        .await?
        .with_key(owner.get_signing_key(&key)?);
    let tx = source_db.new_transaction().await?;
    tx.get_settings()?.set_name("first").await?;
    let first = tx.commit().await?;
    let tx = source_db.new_transaction().await?;
    tx.get_settings()?.set_name("second").await?;
    let second = tx.commit().await?;
    server
        .put_entry(
            root,
            VerificationStatus::Unverified,
            source.backend().get(&second).await?,
            WriteSource::Remote,
        )
        .await?;

    let local_opted = local.clone().allow_unverified();
    let remote_opted = remote.clone().allow_unverified();
    let diagnostic_cut = Snapshot::new(vec![root.clone(), second.clone()]);
    assert_eq!(local_opted.snapshot().await?, diagnostic_cut);
    assert_eq!(remote_opted.snapshot().await?, diagnostic_cut);
    assert_eq!(local.snapshot().await?, checkpoint);
    assert_eq!(remote.snapshot().await?, checkpoint);
    assert_eq!(local_opted.current_permission().await?, expected);
    assert_eq!(remote.current_permission().await?, expected);
    assert!(
        remote_opted.current_permission().await.is_err(),
        "connected preflight selects the incomplete diagnostic settings cut"
    );

    server
        .put_entry(
            root,
            VerificationStatus::Unverified,
            source.backend().get(&first).await?,
            WriteSource::Remote,
        )
        .await?;
    local.verify().await?;
    let promoted = Snapshot::new(vec![second]);
    assert_eq!(remote.snapshot().await?, promoted);
    assert_eq!(remote_opted.snapshot().await?, promoted);
    assert_eq!(remote_opted.current_permission().await?, expected);
    Ok(())
}
