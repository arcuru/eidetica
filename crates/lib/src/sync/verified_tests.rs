//! Deterministic checkpoint and send-boundary tests without a running queue timer.
use super::*;
use crate::{
    Entry, NewAccount, Snapshot,
    auth::{AuthKey, AuthSettings, SigKey},
    backend::{VerificationStatus, database::InMemory},
    constants::{LOCAL_ACCOUNT_STATE, SETTINGS},
    crdt::{Codec, Doc},
    store::DocStore,
};

pub(super) async fn seed_verified_entry(instance: &Instance, entry: Entry) -> Result<ID> {
    let engine = instance.require_local_engine()?;
    let id = entry.id();
    engine.put(entry).await?;
    engine
        .update_verification_status(&id, VerificationStatus::Verified)
        .await?;
    Ok(id)
}

pub(super) async fn seed_marked_history(instance: &Instance) -> Result<(ID, ID)> {
    let key = instance.signing_key()?;
    let pubkey = key.public_key();
    let mut auth = AuthSettings::new();
    auth.add_key(&pubkey, AuthKey::active(None, Permission::Admin(0)))?;
    let mut settings = Doc::new();
    settings.set("auth", auth.as_doc().clone());

    // Model pre-existing local history without going through admission or verification.
    // Genesis is local even when the marker payload cannot be decoded.
    let root = Entry::root_builder()
        .set_subtree_data(SETTINGS, settings.encode()?)
        .set_subtree_data(LOCAL_ACCOUNT_STATE, vec![0xff])
        .build()?
        .with_auth(|auth| auth.key = SigKey::from_pubkey(&pubkey))
        .sign(key)?;
    let root = seed_verified_entry(instance, root).await?;
    let mut data = Doc::new();
    data.set("label", "child");
    let child = Entry::builder(root.clone())
        .add_parent(root.clone())
        .set_height(1)
        .set_subtree_data("data", data.encode()?)
        .build()?
        .with_auth(|auth| auth.key = SigKey::from_pubkey(&pubkey))
        .sign(key)?;
    let child = seed_verified_entry(instance, child).await?;
    Ok((root, child))
}

#[tokio::test]
async fn local_account_genesis_blocks_sync_despite_stale_enablement() -> Result<()> {
    let (instance, _) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
            .await?;
    let (root, child) = seed_marked_history(&instance).await?;
    let control = Database::create(&instance, instance.signing_key()?.clone(), Doc::new()).await?;
    // A later write to a similarly named store cannot reclassify ordinary history.
    let tx = control.new_transaction().await?;
    tx.update_subtree(LOCAL_ACCOUNT_STATE, vec![0xff]).await?;
    tx.commit().await?;
    assert_peer_exclusion(instance, root, child, control.root_id()).await
}

#[tokio::test]
async fn managed_restart_excludes_real_working_history_before_login() -> Result<()> {
    use crate::{account::local_db, backend::BackendImpl};
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("managed.json");
    let backend = Box::new(InMemory::new())
        .activate_managed_local_account_state()
        .await?;
    let (instance, mut login) =
        Instance::create_backend(backend, NewAccount::passwordless("owner")).await?;
    // Managed serving needs a live, device-readable contribution, not just
    // a stale combined setting. Persist the control before closing the host.
    let key = login.get_default_key()?;
    let control = login.create_database(Doc::new(), &key).await?;
    let tx = control.new_transaction().await?;
    tx.get_settings()?
        .set_auth_key(&instance.id(), AuthKey::active(None, Permission::Read))
        .await?;
    tx.commit().await?;
    login
        .track_database(
            control.root_id(),
            &key,
            crate::account::SyncSettings::on_commit(),
        )
        .await?;
    let control_id = control.root_id().clone();
    drop(control);
    let root = local_db::binding(&instance, login.account().id())
        .await?
        .unwrap();
    let child = instance
        .require_local_engine()?
        .verified_snapshot(&root)
        .await?
        .into_tips()
        .pop()
        .unwrap();
    assert_ne!(child, root);
    instance.snapshot_to_path(&file)?;
    drop((login, instance));
    let reopened = Instance::open_backend(Box::new(InMemory::load_from_file(&file).await?)).await?;
    assert_peer_exclusion(reopened, root, child, &control_id).await
}

async fn assert_peer_exclusion(
    instance: Instance,
    root: ID,
    child: ID,
    control_id: &ID,
) -> Result<()> {
    use super::{
        account_sync_manager::AccountSyncManager,
        handler::{SyncHandler, SyncHandlerImpl},
        peer_manager::PeerManager,
        protocol::{RequestContext, SyncRequest, SyncRequestAuth, SyncResponse, SyncTreeRequest},
    };
    let db = Database::open(&instance, &root).await?;
    let root = db.root_id();
    let key = instance.signing_key()?;
    let control = Database::open(&instance, control_id).await?;
    let engine = instance.require_local_engine()?;
    assert_eq!(
        engine.verified_snapshot(root).await?,
        Snapshot::new(vec![child.clone()])
    );

    let sync = Sync::new(instance.clone()).await?;
    if instance.uses_working_storage() {
        sync.reconcile_account_settings().await?;
    }
    let peer = PublicKey::random();
    sync.register_peer(&peer, None).await?;
    // Seed stale settings and routing below the public admission checks.
    let tx = sync.sync_tree.new_transaction().await?;
    for tree in [root, control.root_id()] {
        AccountSyncManager::new(&tx)
            .set_combined_settings(tree, &crate::account::SyncSettings::on_commit())
            .await?;
    }
    PeerManager::new(&tx).add_tree_sync(&peer, root).await?;
    tx.commit().await?;
    let sync = Sync::load(instance.clone(), sync.sync_tree_root_id()).await?;
    let handler = SyncHandlerImpl::new(instance.clone(), sync.sync_tree_root_id().clone());
    let available = handler.get_available_trees().await;
    assert!(
        available
            .iter()
            .any(|info| &info.tree_id == control.root_id())
    );
    assert!(!available.iter().any(|info| &info.tree_id == root));
    for tree in [root, control.root_id()] {
        for our_tips in [Snapshot::EMPTY, Snapshot::new(vec![tree.clone()])] {
            let auth = SyncRequestAuth::try_sign(
                key,
                &instance.id(),
                tree,
                &our_tips,
                &[],
                instance.clock().now_millis(),
            )?;
            let request = SyncRequest::SyncTree(SyncTreeRequest {
                tree_id: tree.clone(),
                our_tips,
                peer_pubkey: None,
                requesting_key: Some(key.public_key()),
                requesting_key_name: Some("owner".into()),
                requested_permission: None,
                metadata: None,
                auth: Some(auth),
                dependency_path: vec![],
                bounds: None,
            });
            assert_eq!(
                utils::check_outgoing_request(&instance, &request)
                    .await
                    .is_ok(),
                tree != root
            );
            let reply = handler
                .handle_request(&request, &RequestContext::default())
                .await;
            if tree == root {
                assert_eq!(
                    reply,
                    SyncResponse::Error(format!("Tree not found: {root}"))
                );
            } else {
                assert!(
                    matches!(
                        reply,
                        SyncResponse::Bootstrap(_) | SyncResponse::Incremental(_)
                    ),
                    "{reply:?}"
                );
            }
        }
    }
    let passive = SyncRequest::PassiveRead {
        tree_id: root.clone(),
        agent: control.root_id().clone(),
        tips: Snapshot::EMPTY,
        auth: SyncRequestAuth::try_sign_passive(
            key,
            &instance.id(),
            root,
            control.root_id(),
            &Snapshot::EMPTY,
            instance.clock().now_millis(),
        )?,
    };
    assert!(
        utils::check_outgoing_request(&instance, &passive)
            .await
            .is_err()
    );
    assert!(
        matches!(sync.create_ticket(root).await, Err(crate::Error::Sync(e)) if matches!(*e, SyncError::PermissionDenied(_)))
    );
    assert!(sync.add_tree_sync(&peer, root).await.is_err());
    assert!(
        sync.register_sync_peer(SyncPeerInfo {
            peer_pubkey: peer,
            tree_id: root.clone(),
            addresses: vec![],
            auth: None,
            display_name: None
        })
        .await
        .is_err()
    );
    assert!(sync.tree_pull_tips(root).await.is_err());
    // A peer that already has genesis cannot get just the child, even on retry.
    assert!(
        utils::require_verified_entries(engine.as_ref(), &[engine.get(&child).await?])
            .await
            .is_err()
    );
    assert!(
        utils::collect_ancestors_to_send(engine.as_ref(), &[child], std::slice::from_ref(root))
            .await
            .is_err()
    );
    let (commands, _receiver) = mpsc::channel(1);
    sync.background_tx.set(commands).unwrap();
    sync.on_local_write(&db).await?;
    assert!(sync.queue.is_empty());
    Ok(())
}

#[tokio::test]
async fn verified_sync_owns_per_peer_checkpoints_independently_of_application_view() -> Result<()> {
    let (instance, mut owner) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
            .await?;
    let key = owner.get_default_key()?;
    let db = owner.create_database(Doc::new(), &key).await?;
    let sync = Sync::new(instance.clone()).await?;
    // Install only the command sender: the test owns queue draining; no timer races.
    let (commands, _receiver) = mpsc::channel(1);
    sync.background_tx.set(commands).unwrap();
    owner
        .track_database(
            db.root_id().clone(),
            &key,
            crate::account::types::SyncSettings::on_commit(),
        )
        .await?;
    sync.sync_account(owner.login_id(), owner.account().id())
        .await?;
    let peer = crate::auth::crypto::PublicKey::random();
    sync.register_peer(&peer, None).await?;
    sync.add_tree_sync(&peer, db.root_id()).await?;
    let engine = instance.require_local_engine()?;
    let pending = Entry::builder(db.root_id().clone())
        .add_parent(db.root_id().clone())
        .set_height(1)
        .set_subtree_data("test", b"pending")
        .build()?;
    let failed = Entry::builder(db.root_id().clone())
        .add_parent(db.root_id().clone())
        .set_height(1)
        .set_subtree_data("test", b"failed")
        .build()?;
    engine.put(pending.clone()).await?;
    engine.put(failed.clone()).await?;
    engine
        .update_verification_status(&failed.id(), VerificationStatus::Failed)
        .await?;
    let opt_in = db.clone().allow_unverified();
    sync.on_local_write(&opt_in).await?;
    let first = sync.queue.drain();
    let ids: Vec<_> = first.values().flatten().map(|(id, _)| id.clone()).collect();
    assert!(
        ids.contains(db.root_id()),
        "first queueing includes the Verified ancestry"
    );
    assert!(!ids.contains(&pending.id()));
    assert!(!ids.contains(&failed.id()));
    assert_eq!(
        sync.write_cursors
            .lock()
            .await
            .get(&(PeerId::new(peer.clone()), db.root_id().clone())),
        Some(&engine.verified_snapshot(db.root_id()).await?)
    );
    sync.on_local_write(&db).await?;
    assert!(
        sync.queue.is_empty(),
        "no requeue for an unchanged Verified frontier"
    );

    // Promotion is detected even though structural tips have not moved.
    let raw_before = engine.snapshot(db.root_id()).await?;
    engine
        .update_verification_status(&pending.id(), VerificationStatus::Verified)
        .await?;
    sync.on_local_write(&opt_in).await?;
    let promoted = sync.queue.drain();
    assert_eq!(
        promoted[&PeerId::new(peer)]
            .iter()
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>(),
        vec![pending.id()]
    );
    assert_eq!(engine.snapshot(db.root_id()).await?, raw_before);

    // A newly configured peer owns a fresh checkpoint, not the older peer's.
    let later_peer = crate::auth::crypto::PublicKey::random();
    sync.register_peer(&later_peer, None).await?;
    sync.add_tree_sync(&later_peer, db.root_id()).await?;
    sync.on_local_write(&db).await?;
    let later = sync.queue.drain();
    assert_eq!(later.len(), 1);
    assert!(
        later[&PeerId::new(later_peer)]
            .iter()
            .any(|(id, _)| id == db.root_id())
    );
    assert!(!sync.write_cursors.lock().await.is_empty());
    let resumed = Sync::load(instance.clone(), sync.sync_tree_root_id()).await?;
    assert!(
        resumed.write_cursors.lock().await.is_empty(),
        "restart does not invent acknowledged delivery"
    );
    let (commands, _receiver) = mpsc::channel(1);
    resumed.background_tx.set(commands).unwrap();
    resumed.on_local_write(&opt_in).await?;
    let replay = resumed.queue.drain();
    assert_eq!(replay.len(), 2);
    for entries in replay.values() {
        assert!(entries.iter().any(|(id, _)| id == db.root_id()));
        assert!(!entries.iter().any(|(id, _)| id == &failed.id()));
    }
    Ok(())
}

#[tokio::test]
async fn verified_sync_rechecks_retained_retry_payloads() -> Result<()> {
    let (instance, mut owner) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
            .await?;
    let key = owner.get_default_key()?;
    let db = owner.create_database(Doc::new(), &key).await?;
    let tx = db.new_transaction().await?;
    tx.get_store::<DocStore>("test")
        .await?
        .set_string("value", "hello")
        .await?;
    let id = tx.commit().await?;
    let engine = instance.require_local_engine()?;
    let payload = vec![engine.get(&id).await?];
    utils::require_verified_entries(engine.as_ref(), &payload).await?;
    instance.demote_to_unverified(db.root_id(), &id).await?;
    assert!(
        utils::require_verified_entries(engine.as_ref(), &payload)
            .await
            .is_err()
    );
    engine
        .update_verification_status(&id, VerificationStatus::Failed)
        .await?;
    assert!(
        utils::require_verified_entries(engine.as_ref(), &payload)
            .await
            .is_err()
    );
    assert!(
        utils::require_verified_entries(engine.as_ref(), &[Entry::root_builder().build()?])
            .await
            .is_err()
    );
    utils::require_verified_entries(engine.as_ref(), &[]).await?;
    assert_eq!(
        engine.verified_snapshot(db.root_id()).await?,
        Snapshot::new(vec![db.root_id().clone()])
    );
    Ok(())
}
