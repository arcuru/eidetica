//! Exercise the opt-in socket even when the integration backend is local.

use std::{os::unix::fs::PermissionsExt, sync::Arc, time::Duration};

use eidetica::{
    Database, DatabaseKey, Error, ID, Instance, NewAccount,
    auth::{AuthKey, KeyHint, Permission, PrivateKey, SigKey},
    blob::{MAX_BLOB_AVAILABILITY_BATCH, MAX_WANTED_BLOBS, WantedBlobState},
    crdt::Doc,
    service::read_v1::{ReadClient, ReadError, ReadServer},
    state::{ReadScope, StateError, StateReader},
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

#[tokio::test]
async fn blob_status_sdk_wait_is_fixed_and_cancellation_keeps_wants()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("read.sock");
    let (instance, mut account) = Instance::create_backend(
        crate::helpers::test_backend().await,
        NewAccount::passwordless("owner"),
    )
    .await?;
    let database_key = account.get_default_key()?;
    let database = account.create_database(Doc::new(), &database_key).await?;
    let signer = PrivateKey::generate(); // No local login or database Read grant.
    let x = ID::from_bytes(b"original fixed wait");
    let y = instance
        .put_blob(b"already available replacement".to_vec())
        .await?;
    let z = ID::from_bytes(b"wanted across cancellation");
    database.set_wanted_blobs([x.clone()]).await?;

    let server = ReadServer::bind(instance.clone(), &path)
        .await?
        .with_blob_status();
    let (stop, rx) = watch::channel(());
    let task = tokio::spawn(server.run(rx));
    let client = ReadClient::connect(&path).await?;
    let mut cids = vec![y.clone(); MAX_BLOB_AVAILABILITY_BATCH];
    cids.extend([x.clone(), y.clone(), x.clone()]);
    let rows = client.blob_status(&signer, &cids).await?;
    assert_eq!(rows, database.blob_status(&cids).await?);
    assert!(rows[0].is_available());
    assert_eq!(
        rows[MAX_BLOB_AVAILABILITY_BATCH].state,
        WantedBlobState::Pending { last_fetch: None }
    );
    assert!(client.blob_status(&signer, &[]).await?.is_empty());
    assert!(matches!(
        client
            .blob_status(&signer, &vec![x.clone(); MAX_WANTED_BLOBS + 1])
            .await,
        Err(ReadError::LocalLimit)
    ));
    assert!(matches!(
        client
            .blob_status(&signer, &[database.root_id().clone()])
            .await,
        Err(ReadError::InvalidData(_))
    ));

    // The database's Verified cut is usable while the original blob is pending.
    let read_key = DatabaseKey::new(account.get_signing_key(&database_key)?);
    assert_eq!(
        client
            .capture(&read_key, database.root_id())
            .await?
            .at
            .snapshot(),
        &database.snapshot().await?
    );
    assert!(matches!(
        client
            .capture(&DatabaseKey::new(signer.clone()), database.root_id())
            .await,
        Err(ReadError::Denied)
    ));

    let original = [x];
    {
        let wait = client.wait_for_blobs(&signer, &original);
        tokio::pin!(wait);
        assert!(
            timeout(Duration::from_millis(250), &mut wait)
                .await
                .is_err()
        );
        database.set_wanted_blobs([y.clone()]).await?;
        assert!(
            timeout(Duration::from_millis(500), &mut wait)
                .await
                .is_err(),
            "wait retargeted to the available replacement"
        );
        instance.put_blob(b"original fixed wait".to_vec()).await?;
        timeout(Duration::from_secs(5), wait).await??;
    }
    assert_eq!(database.wanted_blobs().await?, vec![y]);

    database.set_wanted_blobs([z.clone()]).await?;
    drop(client);
    let client = ReadClient::connect(&path).await?;
    assert_eq!(database.wanted_blobs().await?, vec![z.clone()]);
    assert!(
        !client
            .blob_status(&signer, std::slice::from_ref(&z))
            .await?[0]
            .is_available()
    );
    assert!(
        timeout(
            Duration::from_millis(250),
            client.wait_for_blobs(&signer, std::slice::from_ref(&z))
        )
        .await
        .is_err()
    );
    assert_eq!(database.wanted_blobs().await?, vec![z.clone()]);
    instance
        .put_blob(b"wanted across cancellation".to_vec())
        .await?;
    instance
        .gc_blobs(eidetica::GcOptions {
            max_total_bytes: None,
            min_age_ms: 0,
        })
        .await?;
    assert!(client.blob_status(&signer, &[z]).await?[0].is_available());

    drop((client, stop));
    timeout(Duration::from_secs(5), task).await???;
    Ok(())
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn blob_status_sdk_does_not_turn_storage_failure_into_pending()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("read.sock");
    let backend = eidetica::backend::database::Sqlite::open(dir.path().join("status.db")).await?;
    let (instance, _) =
        Instance::create_backend(Box::new(backend), NewAccount::passwordless("owner")).await?;
    // Use the disk tier, not an inline SQLite value.
    let cid = instance.put_blob(vec![0xA5; 64 * 1024]).await?;
    let server = ReadServer::bind(instance, &path).await?.with_blob_status();
    let (stop, rx) = watch::channel(());
    let task = tokio::spawn(server.run(rx));
    let client = ReadClient::connect(&path).await?;
    let key = PrivateKey::generate();
    let cids = [cid];
    assert!(client.blob_status(&key, &cids).await?[0].is_available());
    std::fs::remove_file(crate::helpers::only_blob_file(
        &dir.path().join("status.db.blobs"),
    ))?;
    assert!(matches!(
        client.blob_status(&key, &cids).await,
        Err(ReadError::Incomplete)
    ));
    assert!(matches!(
        client.wait_for_blobs(&key, &cids).await,
        Err(ReadError::Incomplete)
    ));
    drop((client, stop));
    timeout(Duration::from_secs(5), task).await???;
    Ok(())
}
