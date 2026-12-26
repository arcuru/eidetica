//! Exercise the opt-in socket even when the integration backend is local.

use std::{os::unix::fs::PermissionsExt, sync::Arc, time::Duration};

use eidetica::{
    Database, DatabaseKey, Error, ID, Instance, NewAccount,
    auth::{AuthKey, KeyHint, Permission, PrivateKey, SigKey},
    crdt::Doc,
    service::read_v1::{ReadClient, ReadError, ReadServer},
    state::{ReadScope, StateError, StateOperation, StateReader},
    store::DocStore,
};
use tokio::{sync::watch, time::timeout};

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
        .with_point_reads()
        .with_state_admission(Arc::new(move |tree, op| {
            tree != &blocked_root || matches!(op, StateOperation::GetEntry { .. })
        }));
    let (stop, rx) = watch::channel(());
    let task = tokio::spawn(server.run(rx));
    let client = ReadClient::connect(&path).await?;
    assert!(matches!(
        client.capture(&owner, blocked.root_id()).await,
        Err(ReadError::Refused)
    ));
    assert!(
        client
            .get_entry(&owner, blocked.root_id(), blocked.root_id())
            .await?
            .is_some()
    );
    assert!(matches!(
        client
            .verify_entry_signature(&owner, blocked.root_id(), blocked.root_id())
            .await,
        Err(ReadError::Refused)
    ));
    assert!(matches!(
        client.capture(&member, root).await,
        Err(ReadError::Denied)
    ));
    assert!(matches!(
        client.get_entry(&member, root, root).await,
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
    let tx = db.new_transaction().await?;
    tx.get_store::<DocStore>("content")
        .await?
        .set("value", "tip payload")
        .await?;
    let tip = tx.commit().await?;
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

    for id in [root, &tip] {
        let expected = db.get_entry(id).await?;
        assert!(db.verify_entry_signature(id).await?);
        for key in [&member, &combined] {
            let entry = client
                .get_entry(key, root, id)
                .await?
                .expect("authorized entry should exist");
            assert_eq!(entry.canonical_bytes()?, expected.canonical_bytes()?);
            assert!(client.verify_entry_signature(key, root, id).await?);
        }
    }
    assert!(matches!(
        client.get_entry(&mismatch, root, root).await,
        Err(ReadError::Denied)
    ));
    assert!(matches!(
        client.verify_entry_signature(&mismatch, root, root).await,
        Err(ReadError::Denied)
    ));
    let missing = ID::from_dagcbor_bytes(b"missing read-v1 entry");
    assert!(client.get_entry(&member, root, &missing).await?.is_none());
    assert!(matches!(
        client.verify_entry_signature(&member, root, &missing).await,
        Err(ReadError::EntryNotFound)
    ));
    assert!(matches!(
        client
            .verify_entry_signature(&owner, root, blocked.root_id())
            .await,
        Err(ReadError::InvalidBoundary)
    ));
    assert!(matches!(
        client
            .verify_entry_signature(&member, root, blocked.root_id())
            .await,
        Err(ReadError::Denied)
    ));
    // Read on the requested database does not expose an Entry owned by the users DB.
    assert!(matches!(
        client.get_entry(&member, root, &users).await,
        Err(ReadError::Denied)
    ));
    assert!(matches!(
        client.verify_entry_signature(&member, root, &users).await,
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
    assert!(matches!(
        client.get_entry(&member, root, root).await,
        Err(ReadError::Denied)
    ));
    for id in [root, &missing] {
        assert!(matches!(
            client.verify_entry_signature(&member, root, id).await,
            Err(ReadError::Denied)
        ));
    }

    let tx = db.new_transaction().await?;
    tx.get_store::<DocStore>("content")
        .await?
        .set("value", "x".repeat(128 * 1024 + 1))
        .await?;
    let oversized = tx.commit().await?;
    assert!(matches!(
        client.get_entry(&owner, root, &oversized).await,
        Err(ReadError::Limit)
    ));
    assert!(matches!(
        client
            .verify_entry_signature(&owner, root, &oversized)
            .await,
        Err(ReadError::Limit)
    ));
    drop((client, stop));
    timeout(Duration::from_secs(5), task).await???;
    Ok(())
}
