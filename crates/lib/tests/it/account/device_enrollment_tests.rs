use std::sync::Arc;

use eidetica::{
    Database, Error, FixedClock, Instance, Result,
    account::SyncSettings,
    auth::{AuthKey, KeyStatus, Permission, PermissionBounds, SigKey},
    backend::database::InMemory,
    crdt::Doc,
    store::DocStore,
    sync::{Address, BootstrapRequest, DatabaseTicket, SyncError, transports::iroh::IrohTransport},
};

use super::helpers::{login_account, setup_local_instance_with_users};
use crate::helpers::LocalBackendTestExt;

async fn write_note(db: &Database, value: &str) -> Result<eidetica::entry::ID> {
    let tx = db.new_transaction().await?;
    tx.get_store::<DocStore>("content")
        .await?
        .set("message", value)
        .await?;
    tx.commit().await
}

fn assert_read_refused(result: Result<()>) {
    assert!(
        matches!(&result, Err(Error::Sync(error)) if matches!(error.as_ref(), SyncError::SyncProtocolError(reason) if reason.contains("not authorized to read this database") || reason.contains("Authentication required:"))),
        "expected a read refusal from the serving peer, got {result:?}"
    );
}

#[tokio::test]
async fn device_membership_refuses_held_private_identity_before_route_selection() -> Result<()> {
    let (laptop, _) = setup_local_instance_with_users(&[("owner", "")]).await;
    let mut owner = login_account(&laptop, "owner", "").await;
    let owner_key = owner.get_default_key()?;
    assert_ne!(owner_key, laptop.id());
    let team = owner.create_identity("team", &owner_key).await?;
    let tx = team.database().new_transaction().await?;
    tx.get_settings()?
        .set_global_auth_key(AuthKey::new(None, Permission::Read, KeyStatus::Revoked))
        .await?;
    tx.commit().await?;
    assert!(!team.database().snapshot().await?.is_empty());

    laptop.enable_sync().await?;
    let sync = laptop.sync().unwrap();
    // An addressless ticket makes route selection fail deterministically, with no
    // listener or timeout. The held replica must be refused before that point.
    let ticket = DatabaseTicket::new(team.root_id().clone());
    let result = sync.request_device_membership(&ticket, "this laptop").await;
    assert!(
        matches!(&result, Err(Error::Sync(error)) if matches!(error.as_ref(), SyncError::AuthenticationFailed(reason) if reason == "held database is not readable by the requesting key")),
        "expected local refusal before route selection, got {result:?}"
    );
    Ok(())
}

#[tokio::test]
async fn device_membership_enrolls_once_and_syncs_two_cold_delegators() -> Result<()> {
    let (owner_laptop, _) =
        setup_local_instance_with_users(&[("owner", ""), ("non-admin", "")]).await;
    owner_laptop.enable_sync().await?;
    let owner_sync = owner_laptop.sync().unwrap();
    owner_sync
        .register_transport("iroh", IrohTransport::builder().loopback_for_tests(0))
        .await?;
    owner_sync.accept_connections().await?;
    let owner_address = Address::iroh(&owner_sync.get_server_address().await?);

    let mut owner = login_account(&owner_laptop, "owner", "").await;
    let owner_key = owner.get_default_key()?;
    let team = owner.create_identity("team", &owner_key).await?;
    let team_ticket = team.database().share_ticket().await?;
    let notes = owner.create_database(Doc::new(), &owner_key).await?;
    let projects = owner.create_database(Doc::new(), &owner_key).await?;
    let delegation = team
        .as_delegation(PermissionBounds {
            max: Permission::Write(5),
            min: None,
        })
        .await?;
    for db in [&notes, &projects] {
        let tx = db.new_transaction().await?;
        tx.get_settings()?
            .add_delegated_tree(delegation.clone())
            .await?;
        tx.commit().await?;
        write_note(db, "private before enrollment").await?;
        owner
            .track_database(db.root_id(), &owner_key, SyncSettings::on_commit())
            .await?;
    }

    // Laptop 2 starts cold and has an unrelated foreground Account signer.
    let (laptop, _) = setup_local_instance_with_users(&[("local", "")]).await;
    let local = login_account(&laptop, "local", "").await;
    let local_key = local.get_default_key()?;
    let device = laptop.id();
    assert_ne!(local_key, laptop.id());
    laptop.enable_sync().await?;
    let sync = laptop.sync().unwrap();
    sync.register_transport("iroh", IrohTransport::builder().loopback_for_tests(0))
        .await?;
    let peer = sync.connect_to_peer(&owner_address).await?;
    assert_eq!(peer, owner_laptop.id());
    sync.add_peer_address(&peer, owner_address).await?;
    assert!(!laptop.has_entry(team.root_id()).await);
    let pending = sync
        .request_device_membership(&team_ticket, "new laptop")
        .await;
    assert!(
        matches!(pending, Err(Error::Sync(error)) if matches!(*error, SyncError::BootstrapPending { .. }))
    );
    assert!(!laptop.has_entry(team.root_id()).await);
    for db in [&notes, &projects] {
        assert_read_refused(sync.sync_tree_with_peer(&peer, db.root_id()).await);
        assert!(!laptop.has_entry(db.root_id()).await);
    }

    let requests = owner
        .pending_access_requests(team.root_id(), team.key_id())
        .await?;
    let [
        (
            request_id,
            BootstrapRequest {
                requesting_pubkey,
                require_direct_key: true,
                requested_permission: Permission::Read,
                ..
            },
        ),
    ] = requests.as_slice()
    else {
        panic!("expected exactly one direct Read membership on Team");
    };
    assert_eq!(requesting_pubkey, &laptop.id());
    let non_admin = login_account(&owner_laptop, "non-admin", "").await;
    assert!(matches!(
        non_admin.approve_bootstrap_request(&owner_sync, request_id, &non_admin.get_default_key()?).await,
        Err(Error::Sync(error)) if matches!(*error, SyncError::InsufficientPermission { .. })
    ));
    owner
        .approve_bootstrap_request(&owner_sync, request_id, team.key_id())
        .await?;

    // Reopen after a restart with only the persisted instance state and app's
    // trusted ticket. No in-memory request token or private-key export is needed.
    let state = tempfile::tempdir()?;
    let path = state.path().join("laptop.json");
    laptop
        .backend()
        .engine()
        .as_any()
        .downcast_ref::<InMemory>()
        .expect("test helper uses InMemory")
        .save_to_file(&path)?;
    drop((sync, local, laptop));
    let laptop = Instance::open_backend_with_clock(
        Box::new(InMemory::load_from_file(&path).await?),
        Arc::new(FixedClock::default()),
    )
    .await?;
    assert_eq!(laptop.id(), device);
    let mut local = login_account(&laptop, "local", "").await;
    laptop.enable_sync().await?;
    let sync = laptop.sync().unwrap();
    sync.register_transport("iroh", IrohTransport::builder().loopback_for_tests(0))
        .await?;
    sync.accept_connections().await?;
    owner_sync
        .add_peer_address(&device, Address::iroh(&sync.get_server_address().await?))
        .await?;
    sync.request_device_membership(&team_ticket, "new laptop")
        .await?;
    let joined = Database::open(&laptop, team.root_id()).await?;
    assert_eq!(joined.snapshot().await?, team.database().snapshot().await?);
    assert_eq!(
        joined
            .get_settings()
            .await?
            .get_auth_key(&laptop.id())
            .await?
            .permissions(),
        &Permission::Read
    );

    for db in [&notes, &projects] {
        // The Identity commit alone cannot authorize an unadopted target cut.
        assert_read_refused(sync.sync_tree_with_peer(&peer, db.root_id()).await);
        assert!(!laptop.has_entry(db.root_id()).await);
        let auth_before = db.get_settings().await?.auth_snapshot().await?;
        // An ordinary write by the existing Identity writer advances the cut;
        // it does not add a new grant or rewrite target Settings.
        let writer = team.open_database(db.root_id()).await?;
        write_note(&writer, "first post-approval write").await?;
        sync.sync_tree_with_peer(&peer, db.root_id()).await?;
        let replica = Database::open(&laptop, db.root_id()).await?;
        assert_eq!(replica.snapshot().await?, db.snapshot().await?);
        let content = replica.get_store_viewer::<DocStore>("content").await?;
        assert_eq!(
            content.get_as::<String>("message").await?,
            "first post-approval write"
        );
        assert_eq!(
            db.get_settings().await?.auth_snapshot().await?.as_doc(),
            auth_before.as_doc()
        );
        assert!(
            owner
                .pending_access_requests(db.root_id(), &owner_key)
                .await?
                .is_empty()
        );
    }

    // The owner now sends an on-commit batch without any pull from Laptop 2.
    let writer = team.open_database(notes.root_id()).await?;
    let pushed = write_note(&writer, "queued owner update").await?;
    owner_laptop.flush_sync().await?;
    assert!(
        laptop.has_entry(&pushed).await,
        "authorized recipient must receive the queued write"
    );
    let authorized_notes = notes.snapshot().await?;
    assert_eq!(
        Database::open(&laptop, notes.root_id())
            .await?
            .snapshot()
            .await?,
        authorized_notes
    );

    // Device enrollment did not create or replace a foreground signing handle.
    assert_eq!(local.get_default_key()?, local_key);
    assert!(local.identities().await?.is_empty());
    let local_db = local.create_database(Doc::new(), &local_key).await?;
    let write = local_db
        .get_entry(&write_note(&local_db, "local edit").await?)
        .await?;
    assert!(
        matches!(&write.auth().key, SigKey::Direct { hint } if hint.pubkey.as_ref() == Some(&local_key))
    );

    team.revoke_key(&laptop.id()).await?;
    let mut refused = Vec::new();
    for db in [&notes, &projects] {
        let writer = team.open_database(db.root_id()).await?;
        let post_revocation = write_note(&writer, "post-revocation content").await?;
        assert_read_refused(sync.sync_tree_with_peer(&peer, db.root_id()).await);
        refused.push(post_revocation);
    }
    // The same route delivered an earlier update. Revocation is terminal,
    // so the first flush reports the loss and the next has nothing to retry.
    let failure = owner_laptop.flush_sync().await.unwrap_err();
    assert!(
        matches!(&failure, Error::Sync(e) if matches!(e.as_ref(), SyncError::Network(message) if message.contains("discarded entries, 0 entries scheduled for retry"))),
        "{failure}"
    );
    owner_laptop.flush_sync().await?;
    for id in &refused {
        assert!(!laptop.has_entry(id).await);
    }
    sync.sync_tree_snapshot_with_peer_as(&peer, notes.root_id(), &authorized_notes, None)
        .await?;
    assert!(!laptop.has_entry(&refused[0]).await);
    // An old approval can be acknowledged but cannot restore the grant.
    let removed = team.database().snapshot().await?;
    owner
        .approve_bootstrap_request(&owner_sync, request_id, team.key_id())
        .await?;
    assert_eq!(team.database().snapshot().await?, removed);
    // Even if the same request ID is back to Pending, a stale approval cannot
    // silently revive membership. An explicit grant would be a new decision.
    let retry = sync
        .request_device_membership(&team_ticket, "new laptop")
        .await;
    assert!(
        matches!(retry, Err(Error::Sync(error)) if matches!(*error, SyncError::BootstrapPending { request_id: ref pending, .. } if pending == request_id))
    );
    let approval = owner
        .approve_bootstrap_request(&owner_sync, request_id, team.key_id())
        .await;
    assert!(
        matches!(approval, Err(Error::Sync(error)) if matches!(*error, SyncError::PermissionDenied(_)))
    );
    assert_eq!(team.database().snapshot().await?, removed);
    assert!(!team.keys().await?.get_key_by_pubkey(&device)?.is_active());
    Ok(())
}
