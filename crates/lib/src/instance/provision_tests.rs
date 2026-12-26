//! Embedded provisioning tests using the public admin and login paths.

use std::{
    collections::BTreeSet,
    future,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use tokio::{
    sync::{Notify, mpsc},
    time::timeout,
};

use super::{Instance, NewAccount, WriteCallback, WriteSource};
use crate::{
    Database, Error, Result, Snapshot,
    account::{AccountError, local_logins},
    backend::{VerificationStatus, database::InMemory},
};

const WAIT: Duration = Duration::from_secs(30);
const USER: &str = "alice";
const RECORD: &str = "login:alice";

async fn watch(db: &Database) -> Result<(WriteCallback, mpsc::UnboundedReceiver<Snapshot>)> {
    let (tx, rx) = mpsc::unbounded_channel();
    let root = db.root_id().clone();
    let unverified = db.includes_unverified();
    let callback = db
        .on_write(move |snapshot, db| {
            assert_eq!(db.root_id(), &root);
            assert_eq!(db.includes_unverified(), unverified);
            let _ = tx.send(snapshot.clone());
            future::ready(Ok(()))
        })
        .await?;
    Ok((callback, rx))
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // Password hashing is too slow under Miri.
async fn provision_prepare_and_cancel_embedded_install_after_publication() -> Result<()> {
    timeout(WAIT, async {
        let (instance, admin) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
                .await?;
        let engine = instance.require_local_engine()?;
        let roots: BTreeSet<_> = engine.all_roots().await?.into_iter().collect();
        let names = engine.local_account_names().await?;
        let (published, mut publication) = mpsc::unbounded_channel();
        let finished = Arc::new(AtomicBool::new(false));
        let resume = Arc::new(Notify::new());
        instance.register_global_write_callback({
            let finished = finished.clone();
            let resume = resume.clone();
            move |source, db| {
                let db = db.clone();
                let published = published.clone();
                let resume = resume.clone();
                let finished = finished.clone();
                async move {
                    let observed = async {
                        let instance = db.instance()?;
                        let engine = instance.require_local_engine()?;
                        let root = db.root_id().clone();
                        let status = engine.get_verification_status(&root).await?;
                        let selected = engine.verified_snapshot(&root).await?;
                        let (login_id, info) = local_logins::lookup(&instance, USER).await?;
                        Ok::<_, Error>((source, root, status, selected, login_id, info))
                    }
                    .await;
                    let _ = published.send(observed);
                    resume.notified().await;
                    finished.store(true, Ordering::Relaxed);
                    Ok(())
                }
            }
        });

        let prepared = admin
            .admin()
            .await?
            .prepare_account(NewAccount::with_password(USER, "alice password"))
            .await?;
        let intent = prepared.intent().clone();
        assert!(engine.get(&intent.root).await.unwrap_err().is_not_found());
        assert!(engine.local_account_record(RECORD).await?.is_none());
        assert_eq!(
            engine
                .all_roots()
                .await?
                .into_iter()
                .collect::<BTreeSet<_>>(),
            roots
        );
        assert_eq!(engine.local_account_names().await?, names);
        assert!(
            publication.try_recv().is_err(),
            "prepare fired a write hook"
        );

        // The CID is known before installation, but there is nothing to open yet.
        let db = Database::from_parts(
            intent.root.clone(),
            instance.downgrade(),
            instance.backend().clone(),
        );
        let (verified_watch, mut verified) = watch(&db).await?;
        let (unverified_watch, mut unverified) = watch(&db.allow_unverified()).await?;
        assert_eq!(verified.recv().await, Some(Snapshot::EMPTY));
        assert_eq!(unverified.recv().await, Some(Snapshot::EMPTY));

        let caller =
            tokio::spawn(async move { admin.admin().await?.install_prepared(prepared).await });
        let (source, root, status, selected, login_id, info) =
            publication.recv().await.expect("global hook did not run")?;
        let committed = Snapshot::new(vec![intent.root.clone()]);
        assert_eq!(source, WriteSource::Local);
        assert_eq!(root, intent.root);
        assert_eq!(status, VerificationStatus::Verified);
        assert_eq!(selected, committed);
        assert_eq!(login_id, intent.login_id);
        assert_eq!(info.account_id, intent.root);
        assert_eq!(info.credentials.root_key_id, intent.key);
        assert_eq!(verified.recv().await, Some(committed.clone()));
        assert_eq!(unverified.recv().await, Some(committed));

        // Cancel the caller only after the hook sees the commit, while its
        // return is still gated. The owner must keep draining publication.
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        {
            let mut drain = std::pin::pin!(instance.drain_login_installations());
            tokio::select! {
                biased;
                _ = &mut drain => panic!("owner drained while the hook was paused"),
                _ = future::ready(()) => {}
            }
            resume.notify_one();
            drain.await?;
        }
        assert!(
            finished.load(Ordering::Relaxed),
            "owner drained before the hook finished"
        );
        assert!(publication.try_recv().is_err(), "duplicate global hook");
        assert!(verified.try_recv().is_err());
        assert!(unverified.try_recv().is_err());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("provision.json");
        instance.snapshot_to_path(&path)?;
        drop((verified_watch, unverified_watch, engine, instance));
        let backend = InMemory::load_from_file(&path).await?;
        let reopened = Instance::open_backend(Box::new(backend)).await?;
        let session = intent.login(&reopened, "alice password").await?;
        assert_eq!(session.username(), USER);
        assert_eq!(session.login_id(), intent.login_id);
        assert_eq!(session.account().id(), &intent.root);
        session.set_reference("test", "self", &intent.root).await?;
        assert_eq!(session.reference("test", "self").await?, Some(intent.root));
        Ok(())
    })
    .await
    .expect("embedded provisioning did not finish within the test deadline")
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // Password hashing is too slow under Miri.
async fn provision_repeated_same_name_install_refuses_without_hooks_or_lock_leak() -> Result<()> {
    timeout(WAIT, async {
        let (instance, admin) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
                .await?;
        let admin = admin.admin().await?;
        let original = admin
            .prepare_account(NewAccount::passwordless(USER))
            .await?;
        let original = admin.install_prepared(original).await?;
        let engine = instance.require_local_engine()?;
        let record = engine
            .local_account_record(RECORD)
            .await?
            .expect("original login");
        let names = engine.local_account_names().await?;
        let roots: BTreeSet<_> = engine.all_roots().await?.into_iter().collect();
        let lock_count = instance.inner.tree_locks.lock().unwrap().len();
        let (published, mut publication) = mpsc::unbounded_channel();
        instance.register_global_write_callback(move |_, db| {
            let _ = published.send(db.root_id().clone());
            future::ready(Ok(()))
        });

        for _ in 0..4 {
            let prepared = admin
                .prepare_account(NewAccount::passwordless(USER))
                .await?;
            let refused = prepared.intent().root.clone();
            assert_ne!(refused, original.root);
            let error = admin.install_prepared(prepared).await.unwrap_err();
            assert!(
                matches!(&error, Error::Account(error)
                    if matches!(error.as_ref(), AccountError::LoginNameAlreadyExists { username }
                        if username == USER)),
                "expected same-name refusal, got {error:?}"
            );
            instance.drain_login_installations().await?;
            assert!(engine.get(&refused).await.unwrap_err().is_not_found());
            let locks = instance.inner.tree_locks.lock().unwrap();
            assert!(
                !locks.contains_key(&refused),
                "refused CID leaked a tree lock"
            );
            assert_eq!(locks.len(), lock_count);
        }
        assert!(
            publication.try_recv().is_err(),
            "refused install fired a write hook"
        );
        assert!(engine.local_account_record(RECORD).await? == Some(record));
        assert_eq!(engine.local_account_names().await?, names);
        assert_eq!(
            engine
                .all_roots()
                .await?
                .into_iter()
                .collect::<BTreeSet<_>>(),
            roots
        );
        Ok(())
    })
    .await
    .expect("same-name refusals did not finish within the test deadline")
}
