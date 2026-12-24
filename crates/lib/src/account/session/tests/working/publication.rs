use super::*;

async fn until(condition: impl Fn() -> bool) {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while !condition() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("publication did not advance");
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn cancelling_after_sql_commit_and_account_promotion_keeps_publication() -> Result<()> {
    use crate::backend::{BackendImpl, VerificationStatus, database::Sqlite};
    let temp = tempfile::tempdir()?;
    let (instance, initial) = Instance::create_backend(
        Box::new(Sqlite::open(temp.path().join("publication.db")).await?)
            .activate_managed_local_account_state()
            .await?,
        NewAccount::passwordless("owner"),
    )
    .await?;
    drop(initial);
    let observer = instance.login_account("owner", "").await?;
    let mut writer = instance.login_account("owner", "").await?;
    let view = &observer.working.as_ref().unwrap().state;
    let revision = || observer.key_view.read().unwrap().revision;
    let key = writer.get_default_key()?;
    let target = ID::from_bytes("target");
    let root = working_root(&instance, writer.account().id()).await?;
    let engine = instance.require_local_engine()?;
    let before = engine.verified_snapshot(&root).await?;
    let previous = revision();
    let pause = view.sampling.lock().await;
    // The revision changes under the tree lock, after durable commit. Hold
    // only the observer's reader slot so the writer cannot acknowledge yet.
    tokio::select! {
        result = writer.map_key(&key, &target, SigKey::from_pubkey(&key)) => panic!("early reply: {result:?}"),
        _ = until(|| revision() > previous) => {}
    }
    assert_ne!(engine.verified_snapshot(&root).await?, before);
    assert_eq!(observer.find_key(&target)?, None);
    drop(pause);
    until(|| observer.find_key(&target).ok().flatten().is_some()).await;

    let account = writer.account().database();
    writer.set_reference("app", "target", &target).await?;
    let tip = account.snapshot().await?.tips()[0].clone();
    instance
        .demote_to_unverified(account.root_id(), &tip)
        .await?;
    assert_eq!(
        engine.get_verification_status(&tip).await?,
        VerificationStatus::Unverified
    );
    let previous = revision();
    let pause = view.sampling.lock().await;
    tokio::select! {
        result = account.verify() => panic!("early verification: {result:?}"),
        _ = until(|| revision() > previous) => {}
    }
    assert_eq!(
        engine.get_verification_status(&tip).await?,
        VerificationStatus::Verified
    );
    assert!(observer.find_key(&target).is_err());
    drop(pause);
    until(|| observer.find_key(&target).ok().flatten().is_some()).await;
    assert_eq!(observer.find_key(&target)?, Some(key));
    Ok(())
}

#[tokio::test]
async fn overlapping_writes_resample_before_acknowledgement() -> Result<()> {
    let (instance, observer) = working_session().await?;
    let mut first = instance.login_account("owner", "").await?;
    let mut second = instance.login_account("owner", "").await?;
    let view = &observer.working.as_ref().unwrap().state;
    let pause = Arc::new(tokio::sync::Barrier::new(2));
    *view.after_sample.lock().await = Some(pause.clone());
    let key = observer.get_default_key()?;
    let a = ID::from_bytes("first");
    let b = ID::from_bytes("second");
    let (ack, acknowledged) = tokio::sync::oneshot::channel();
    let write = async {
        first.map_key(&key, &a, SigKey::from_pubkey(&key)).await?;
        assert_eq!(observer.find_key(&a)?, Some(key.clone()));
        assert_eq!(
            observer.key_mapping(&key, &a)?,
            Some(SigKey::from_pubkey(&key))
        );
        assert_eq!(observer.find_key(&b)?, Some(key.clone()));
        ack.send(()).unwrap();
        Ok::<_, Error>(())
    };
    let overlap = async {
        pause.wait().await;
        let before = observer.key_view.read().unwrap().revision;
        // Queue ahead of the second refresh on the FIFO reader lock. Only
        // the first writer can fill the observer's view before its reply.
        let mut delay_second = std::pin::pin!(view.sampling.lock());
        assert!(futures_util::poll!(&mut delay_second).is_pending());
        let write = second.map_key(&key, &b, SigKey::from_pubkey(&key));
        let release = async {
            until(|| observer.key_view.read().unwrap().revision > before).await;
            pause.wait().await;
            let _guard = delay_second.await;
            acknowledged.await.unwrap();
        };
        tokio::join!(write, release).0.map(|_| ())
    };
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::try_join!(write, overlap)
    })
    .await
    .expect("overlapping writers stalled")?;
    Ok(())
}

#[tokio::test]
async fn temporary_proof_contention_retries_inventory_and_open() -> Result<()> {
    let (instance, mut owner) = working_session().await?;
    let key = owner.get_default_key()?;
    let target = owner.create_database(Doc::new(), &key).await?;
    let id = target.root_id();
    let proof = instance.tree_lock(owner.account().id());
    let busy = proof.lock().await;
    let mut read = std::pin::pin!(owner.tracked_database(id));
    assert!(futures_util::poll!(&mut read).is_pending());
    drop(busy);
    assert!(read.await?.is_some());
    let busy = proof.lock().await;
    let mut open = std::pin::pin!(owner.open_database(id));
    assert!(futures_util::poll!(&mut open).is_pending());
    drop(busy);
    assert_eq!(open.await?.root_id(), id);
    let _busy = proof.lock().await;
    assert!(
        owner
            .open_database(id)
            .await
            .is_err_and(|e| e.is_conflict())
    );
    assert!(
        owner
            .tracked_database(id)
            .await
            .is_err_and(|e| e.is_conflict())
    );
    assert!(owner.find_key(id).is_err());
    Ok(())
}

#[tokio::test]
async fn transient_proof_contention_retries_without_stale_fill() -> Result<()> {
    let (instance, observer) = working_session().await?;
    let mut writer = instance.login_account("owner", "").await?;
    let view = &observer.working.as_ref().unwrap().state;
    let key = writer.get_default_key()?;
    let target = ID::from_bytes("target");
    let earlier = observer.read_local_state().await?;
    let before = observer.key_view.read().unwrap().revision;
    let pause = view.sampling.lock().await;
    let write = writer.map_key(&key, &target, SigKey::from_pubkey(&key));
    let contend = async {
        until(|| observer.key_view.read().unwrap().revision > before).await;
        let busy = instance
            .tree_lock(observer.account().id())
            .lock_owned()
            .await;
        drop(pause);
        busy
    };
    let (result, busy) = tokio::join!(write, contend);
    result?;
    assert!(
        observer.find_key(&target).is_err(),
        "an unknown read must retire mappings"
    );
    drop(busy);
    until(|| observer.find_key(&target).ok().flatten().is_some()).await;
    assert_eq!(observer.find_key(&target)?, Some(key.clone()));
    assert!(
        view.finish_sample(before, earlier)
            .is_err_and(|error| error.is_conflict())
    );
    assert_eq!(observer.find_key(&target)?, Some(key.clone()));
    // A full inventory, including a negative point lookup, repairs a view.
    observer.key_view.write().unwrap().keys = None;
    assert!(observer.tracked_database(&target).await?.is_none());
    assert_eq!(observer.find_key(&target)?, Some(key));
    Ok(())
}
