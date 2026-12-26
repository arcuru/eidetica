//! Exercise the opt-in socket even when the integration backend is local.

use std::{os::unix::fs::PermissionsExt, sync::Arc, time::Duration};

use eidetica::{
    Database, DatabaseKey, Error, Instance, NewAccount, Snapshot, WriteSource,
    auth::{AuthKey, KeyHint, Permission, PrivateKey, SigKey},
    backend::VerificationStatus,
    crdt::Doc,
    service::read_v1::{ReadClient, ReadError, ReadServer},
    state::{ReadScope, StateError, StateReader},
};
use tokio::{sync::watch, time::timeout};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[tokio::test]
async fn watch_wakes_capture_without_advancing_the_callers_checkpoint() -> TestResult {
    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    let path = dir.path().join("watch.sock");
    let (instance, _) = Instance::create_backend(
        crate::helpers::test_backend().await,
        NewAccount::passwordless("watch"),
    )
    .await?;
    let owner = DatabaseKey::new(PrivateKey::generate());
    let source = crate::helpers::test_local_instance().await;
    let origin = Database::create(&source, owner.clone(), Doc::new()).await?;
    let root = origin.root_id();
    let reader = DatabaseKey::new(PrivateKey::generate());
    let key = reader.public_key();
    let grant = origin.new_transaction().await?;
    grant
        .get_settings()?
        .set_auth_key(&key, AuthKey::active(None, Permission::Read))
        .await?;
    let grant = grant.commit().await?;
    let added = crate::helpers::commit_data_value(&origin, "held for promotion").await;
    for id in [root, &grant] {
        instance
            .put_entry(
                root,
                VerificationStatus::Verified,
                source.backend().get(id).await?,
                WriteSource::Remote,
            )
            .await?;
    }
    let db = Database::open(&instance, root).await?.with_key(owner);
    let (stop, rx) = watch::channel(());
    let server = tokio::spawn(
        ReadServer::bind(instance.clone(), &path)
            .await?
            .with_snapshot_watches()
            .run(rx),
    );
    let client = ReadClient::connect(&path).await?;
    let mut verified = client
        .watch_snapshot(&reader, root, ReadScope::Verified)
        .await?;
    let mut checkpoint = client.capture(&reader, root).await?;
    assert_eq!(verified.initial(), &checkpoint);

    instance
        .put_entry(
            root,
            VerificationStatus::Unverified,
            source.backend().get(&added).await?,
            WriteSource::Remote,
        )
        .await?;
    // Diagnostic initial selection can include raw entries, but only after
    // proving Read at the Verified cut. It is not a Verified read boundary.
    let diagnostic = client
        .watch_snapshot(&reader, root, ReadScope::AllowUnverified)
        .await?;
    assert_eq!(
        diagnostic.initial().at.snapshot(),
        &Snapshot::from([added.clone()])
    );
    assert_eq!(diagnostic.initial().at.scope(), ReadScope::AllowUnverified);
    assert_eq!(diagnostic.initial().producer, checkpoint.producer);
    assert!(
        timeout(Duration::from_millis(100), verified.next_snapshot())
            .await
            .is_err()
    );
    assert_eq!(db.verify().await?.verified, 1);
    let wake = timeout(Duration::from_secs(5), verified.next_snapshot()).await??;
    assert_eq!(wake.at.snapshot(), &Snapshot::from([added.clone()]));

    // A wake is not the result or checkpoint. Capture can bracket a later
    // processed cut if another write lands before the read starts.
    let later = crate::helpers::commit_data_value(&db, "after the wake").await;
    let processed = client.capture(&reader, root).await?;
    assert_eq!(wake.producer, processed.producer);
    assert_eq!(wake.database(), processed.database());
    assert_eq!(wake.at.scope(), processed.at.scope());
    assert_ne!(wake.at.snapshot(), processed.at.snapshot());
    let delta = db
        .ids_added(checkpoint.at.snapshot(), processed.at.snapshot())
        .await?;
    assert_eq!(delta.len(), 2);
    assert!(delta.contains(&added) && delta.contains(&later));
    assert_eq!(verified.initial(), &checkpoint);
    checkpoint = processed;
    assert_eq!(checkpoint.at.snapshot(), &Snapshot::from([later]));

    drop((diagnostic, verified, client, stop));
    timeout(Duration::from_secs(5), server).await???;
    assert_eq!(instance.write_callback_count(root), 0);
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
        .with_snapshot_watches()
        .with_state_admission(Arc::new(move |tree, _| tree != &blocked_root));
    let (stop, rx) = watch::channel(());
    let task = tokio::spawn(server.run(rx));
    let client = ReadClient::connect(&path).await?;
    assert!(matches!(
        client.capture(&owner, blocked.root_id()).await,
        Err(ReadError::Refused)
    ));
    assert!(matches!(
        client
            .watch_snapshot(&owner, blocked.root_id(), ReadScope::Verified)
            .await,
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
    assert!(matches!(
        client
            .watch_snapshot(&admin, &users, ReadScope::AllowUnverified)
            .await,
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
    for scope in [ReadScope::Verified, ReadScope::AllowUnverified] {
        assert!(matches!(
            client.watch_snapshot(&member, root, scope).await,
            Err(ReadError::Denied)
        ));
    }
    drop((client, stop));
    timeout(Duration::from_secs(5), task).await???;
    Ok(())
}
