//! Exercise the opt-in socket even when the integration backend is local.

use std::{os::unix::fs::PermissionsExt, sync::Arc, time::Duration};

use eidetica::{
    Database, DatabaseKey, Error, ID, Instance, NewAccount,
    auth::{AuthKey, KeyHint, Permission, PrivateKey, SigKey},
    crdt::Doc,
    service::read_v1::{ReadClient, ReadError, ReadServer},
    state::{ReadScope, StateError, StateReader},
};
use tokio::{sync::watch, time::timeout};

use crate::helpers::LocalBackendTestExt;

#[tokio::test]
async fn v1_blob_range_requires_current_read_and_admits_before_touch()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("read.sock");
    let (instance, _) = Instance::create_backend(
        crate::helpers::test_backend().await,
        NewAccount::passwordless("admin"),
    )
    .await?;
    let owner = DatabaseKey::new(PrivateKey::generate());
    let reader = DatabaseKey::new(PrivateKey::generate());
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let root = db.root_id();
    let cid = instance.put_blob(vec![0xab; 128 * 1024]).await?;
    let engine = instance.backend().engine();
    engine.touch_blob_accessed(&cid, 1).await?;
    let accessed = async || {
        engine
            .all_blob_meta()
            .await
            .unwrap()
            .into_iter()
            .find(|meta| meta.cid == cid)
            .unwrap()
            .last_accessed
    };
    let server = ReadServer::bind(instance.clone(), &path).await?;
    let (stop, rx) = watch::channel(());
    let task = tokio::spawn(server.run(rx));
    let client = ReadClient::connect(&path).await?;

    for (signer, root) in [
        (&reader, root),
        (&owner, &ID::from_dagcbor_bytes(b"unknown")),
    ] {
        assert!(matches!(
            client.fetch_blob_range(signer, root, &cid, 0..1).await,
            Err(ReadError::Denied)
        ));
    }
    assert!(matches!(
        client.fetch_blob_range(&owner, root, root, 0..1).await,
        Err(ReadError::InvalidData(_))
    ));
    assert!(matches!(
        client
            .fetch_blob_range(&owner, root, &cid, 0..u64::MAX)
            .await,
        Err(ReadError::Limit)
    ));
    assert_eq!(
        accessed().await,
        1,
        "refused read must not refresh local recency"
    );

    let key = reader.public_key();
    db.with_transaction(|tx| async move {
        tx.get_settings()?
            .set_auth_key(&key, AuthKey::active(None, Permission::Read))
            .await
    })
    .await?;
    assert_eq!(
        client.fetch_blob_range(&reader, root, &cid, 3..7).await?,
        Some(vec![0xab; 4])
    );
    assert!(
        accessed().await > 1,
        "accepted local read keeps existing recency behavior"
    );
    let key = reader.public_key();
    db.with_transaction(|tx| async move { tx.get_settings()?.revoke_auth_key(&key).await })
        .await?;
    assert!(matches!(
        client.fetch_blob_range(&reader, root, &cid, 3..7).await,
        Err(ReadError::Denied)
    ));
    assert!(matches!(
        client
            .fetch_blob_range(&owner, root, &ID::from_bytes(b"missing"), 0..1)
            .await,
        Err(ReadError::BlobSyncDisabled)
    ));

    drop((client, stop));
    timeout(Duration::from_secs(5), task).await???;
    Ok(())
}

#[tokio::test]
async fn capture_pins_one_verified_cut_without_granting_a_session()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    let path = dir.path().join("read.sock");
    let (instance, session) = Instance::create_backend(
        crate::helpers::test_backend().await,
        NewAccount::passwordless("admin"),
    )
    .await?;
    let owner = DatabaseKey::new(PrivateKey::generate());
    let member = DatabaseKey::new(PrivateKey::generate());
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let root = db.root_id();
    let blocked = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let blocked_root = blocked.root_id().clone();
    let server = ReadServer::bind(instance.clone(), &path)
        .await?
        .with_state_admission(Arc::new(move |tree, _| tree != &blocked_root));
    let (stop, rx) = watch::channel(());
    let task = tokio::spawn(server.run(rx));
    let client = ReadClient::connect(&path).await?;
    assert!(matches!(
        client.capture(&owner, blocked.root_id()).await,
        Err(ReadError::Refused)
    ));
    assert!(matches!(
        client.capture(&member, root).await,
        Err(ReadError::Denied)
    ));
    let admin = DatabaseKey::new(session.get_signing_key(&session.get_default_key()?)?);
    let users = instance
        .backend()
        .get_instance_metadata()
        .await?
        .unwrap()
        .users_db;
    StateReader::new(&instance, &admin)
        .capture(&users, ReadScope::Verified)
        .await?;
    assert!(matches!(
        client.capture(&admin, &users).await,
        Err(ReadError::Denied)
    ));

    let key = member.public_key();
    db.with_transaction(|tx| async move {
        tx.get_settings()?
            .set_auth_key(&key, AuthKey::active(None, Permission::Read))
            .await
    })
    .await?;
    let native = StateReader::new(&instance, &member)
        .capture(root, ReadScope::Verified)
        .await?;
    let granted = client.capture(&member, root).await?;
    assert_eq!(granted.at, native);

    // The name matches no grant: both clients must prefer the matching key.
    let with_hint = |pubkey| {
        DatabaseKey::with_identity(
            member.signing_key().clone(),
            SigKey::Direct {
                hint: KeyHint {
                    name: Some("unregistered-name".into()),
                    ..KeyHint::from_pubkey(&pubkey)
                },
            },
        )
    };
    let combined = with_hint(member.public_key());
    let native = StateReader::new(&instance, &combined)
        .capture(root, ReadScope::Verified)
        .await?;
    assert_eq!(client.capture(&combined, root).await?.at, native);
    let mismatch = with_hint(owner.public_key());
    assert!(matches!(
        StateReader::new(&instance, &mismatch)
            .capture(root, ReadScope::Verified)
            .await,
        Err(Error::State(StateError::Denied))
    ));
    assert!(matches!(
        client.capture(&mismatch, root).await,
        Err(ReadError::Denied)
    ));

    let key = member.public_key();
    db.with_transaction(|tx| async move { tx.get_settings()?.revoke_auth_key(&key).await })
        .await?;
    let latest = client.capture(&owner, root).await?;
    assert_eq!(latest.producer, granted.producer);
    assert_ne!(latest.at.snapshot(), granted.at.snapshot());
    assert_eq!(latest.at.snapshot(), &db.snapshot().await?);
    assert!(matches!(
        client.capture(&member, root).await,
        Err(ReadError::Denied)
    ));
    drop((client, stop));
    timeout(Duration::from_secs(5), task).await???;
    Ok(())
}
