//! Actual SDK writes through the daemon's v1 Unix socket.

use std::{os::unix::fs::PermissionsExt, time::Duration};

use eidetica::{
    Database, DatabaseKey, Instance, NewAccount, Snapshot,
    auth::{AuthKey, Permission, PrivateKey, verify_entry_signature},
    crdt::Doc,
    service::read_v1::{CommitError, ReadClient, ReadServer},
    store::DocStore,
};
use tokio::{sync::watch, time::timeout};

#[tokio::test]
async fn test_v1_submit_acknowledges_the_exact_signed_entry_at_a_fixed_cut()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    let path = dir.path().join("service.sock");
    let (instance, _) = Instance::create_backend(
        crate::helpers::test_backend().await,
        NewAccount::passwordless("admin"),
    )
    .await?;
    let owner = DatabaseKey::new(PrivateKey::generate());
    let readonly = DatabaseKey::new(PrivateKey::generate());
    let db = Database::create(&instance, owner.clone(), Doc::new()).await?;
    let reader = readonly.public_key();
    db.with_transaction(|tx| async move {
        tx.get_settings()?
            .set_auth_key(&reader, AuthKey::active(None, Permission::Read))
            .await
    })
    .await?;
    let daemon = ReadServer::bind(instance.clone(), &path).await?;
    let (stop, shutdown) = watch::channel(());
    let service = tokio::spawn(daemon.run(shutdown));
    let client = ReadClient::connect(&path).await?;
    let root = db.root_id();
    let base = client.capture(&owner, root).await?;
    let tx = db.new_transaction_at(base.at.snapshot()).await?;
    let payload = "x".repeat(192 * 1024); // Larger than one gRPC message.
    tx.get_store::<DocStore>("notes")
        .await?
        .set("large", payload.as_str())
        .await?;
    let prepared = tx.prepare_entry().await?;
    let canonical = prepared.canonical_bytes()?;
    let id = prepared.id();
    verify_entry_signature(&prepared, &owner.public_key())?;
    assert!(db.get_entry(&id).await.unwrap_err().is_not_found());
    assert_eq!(db.snapshot().await?, *base.at.snapshot());

    // The daemon advances after preparation; submitting must not re-sign or
    // silently rebase the prepared Entry onto the newer frontier.
    let later = db.new_transaction().await?;
    later
        .get_store::<DocStore>("other")
        .await?
        .set("later", "yes")
        .await?;
    let advanced = later.commit().await?;
    // Even a read-only transporter may deliver the owner's valid signature.
    let ack = client
        .submit_signed_entry(readonly.signing_key(), root, &prepared)
        .await?;
    assert_eq!(ack, id);
    let committed = db.get_entry(&id).await?;
    assert_eq!(committed.canonical_bytes()?, canonical);
    verify_entry_signature(&committed, &owner.public_key())?;
    let verified = client.capture(&owner, root).await?;
    assert_eq!(
        verified.at.snapshot(),
        &Snapshot::from([id.clone(), advanced])
    );
    let doc = client
        .read_state(&owner, root, verified.at.snapshot(), "notes")
        .await?
        .collect_complete()
        .await?;
    assert_eq!(
        doc.value.get("large").and_then(|v| v.as_text()),
        Some(payload.as_str())
    );

    let unauthored = db.new_transaction().await?;
    unauthored
        .get_store::<DocStore>("denied")
        .await?
        .set("key", "candidate")
        .await?;
    let forbidden = unauthored
        .prepare_entry()
        .await?
        .with_auth(|auth| auth.key = readonly.identity().clone())
        .sign(readonly.signing_key())?;
    let forbidden_id = forbidden.id();
    // Conversely, a privileged transporter cannot lend its authority to the Entry.
    assert!(
        matches!(client.submit_signed_entry(owner.signing_key(), root, &forbidden).await,
        Err(CommitError::NotVerified { entry }) if entry == forbidden_id)
    );
    assert_eq!(client.capture(&owner, root).await?, verified);
    assert_eq!(
        db.get_entry(&forbidden_id).await?.canonical_bytes()?,
        forbidden.canonical_bytes()?
    );

    // Separately admitted Entries don't share one aggregate upload limit.
    let mut total = 0;
    for i in 0..12 {
        let tx = db.new_transaction().await?;
        tx.get_store::<DocStore>(&format!("small-{i}"))
            .await?
            .set("value", "y".repeat(12 * 1024))
            .await?;
        let small = tx.prepare_entry().await?;
        let len = small.canonical_bytes()?.len();
        assert!(len < 64 * 1024);
        total += len;
        assert_eq!(
            client
                .submit_signed_entry(owner.signing_key(), root, &small)
                .await?,
            small.id()
        );
    }
    assert!(total > 128 * 1024);

    let tx = db.new_transaction().await?;
    tx.get_store::<DocStore>("oversize")
        .await?
        .set("large", "z".repeat(32 * 1024 * 1024))
        .await?;
    let oversize = tx.prepare_entry().await?;
    assert!(matches!(
        client
            .submit_signed_entry(owner.signing_key(), root, &oversize)
            .await,
        Err(CommitError::Limit)
    ));
    assert!(
        db.get_entry(oversize.id())
            .await
            .unwrap_err()
            .is_not_found()
    );

    drop(client);
    drop(stop);
    timeout(Duration::from_secs(5), service).await???;
    Ok(())
}
