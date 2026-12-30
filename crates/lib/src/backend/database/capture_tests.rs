use super::{CaptureFrontiers, InMemory};
use crate::{
    Entry, Error, ID, Result,
    backend::{BackendError, BackendImpl, VerificationStatus},
    constants::SETTINGS,
};

async fn promote(backend: &impl BackendImpl, id: &ID) -> Result<()> {
    backend
        .update_verification_status(id, VerificationStatus::Verified)
        .await
}

async fn check(backend: &impl CaptureFrontiers, root: &ID, widths: (usize, usize)) -> Result<()> {
    let main = backend.verified_snapshot(root).await?;
    let settings = backend.store_snapshot_at(root, SETTINGS, &main).await?;
    assert_eq!((main.len(), settings.len()), widths);
    let observed = backend.capture_frontiers(root, 64).await;
    if main.len() > 64 || settings.len() > 64 {
        assert!(
            matches!(observed, Err(Error::Backend(err)) if matches!(*err, BackendError::VerifiedFrontierTooLarge { max_tips: 64 }))
        );
    } else {
        assert_eq!(observed?, Some((main, settings)));
    }
    Ok(())
}

async fn exercise(backend: impl CaptureFrontiers) -> Result<()> {
    let genesis = Entry::root_builder()
        .set_subtree_data(SETTINGS, b"root")
        .build()?;
    let root = genesis.id();
    backend.put(genesis).await?;
    assert_eq!(backend.capture_frontiers(&root, 64).await?, None);
    promote(&backend, &root).await?;

    let mut merge = Entry::builder(root.clone());
    let mut forks = Vec::new();
    for i in 0..65u8 {
        let fork = Entry::builder(root.clone())
            .add_parent(root.clone())
            .set_subtree_data(SETTINGS, [i])
            .add_subtree_parent(SETTINGS, root.clone())
            .build()?;
        let id = fork.id();
        backend.put(fork).await?;
        if i == 0 || i == 64 {
            // Raw Settings already moved, but Verified must not change.
            let n = forks.len().max(1);
            check(&backend, &root, (n, n)).await?;
        }
        promote(&backend, &id).await?;
        merge.add_parent_mut(id.clone());
        forks.push(id);
        if i >= 63 {
            check(&backend, &root, (forks.len(), forks.len())).await?;
        }
    }
    // Collapse main only: Settings alone must still overflow.
    let join = merge.build()?;
    let joined = join.id();
    backend.put(join).await?;
    promote(&backend, &joined).await?;
    check(&backend, &root, (1, 65)).await?;
    let mut settings = Entry::builder(root.clone())
        .add_parent(joined)
        .set_subtree_data(SETTINGS, b"merge");
    for id in forks {
        settings = settings.add_subtree_parent(SETTINGS, id);
    }
    let merged = settings.build()?;
    let base = merged.id();
    backend.put(merged).await?;
    promote(&backend, &base).await?;
    check(&backend, &root, (1, 1)).await?;

    for i in 0..65u8 {
        let child = Entry::builder(root.clone())
            .add_parent(base.clone())
            .set_subtree_data("noise", [i])
            .build()?;
        let id = child.id();
        backend.put(child).await?;
        if i == 0 {
            check(&backend, &root, (1, 1)).await?;
        }
        promote(&backend, &id).await?;
        if i >= 63 {
            check(&backend, &root, (usize::from(i) + 1, 1)).await?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn capture_frontiers_memory() -> Result<()> {
    exercise(InMemory::new()).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capture_frontiers_memory_during_promotion() -> Result<()> {
    use std::sync::Arc;

    let memory = Arc::new(InMemory::new());
    let genesis = Entry::root_builder()
        .set_subtree_data(SETTINGS, b"root")
        .build()?;
    let root = genesis.id();
    memory.put(genesis).await?;
    promote(&*memory, &root).await?;
    let mut tip = root.clone();
    for i in 0..32u8 {
        let previous = tip;
        let child = Entry::builder(root.clone())
            .add_parent(previous.clone())
            .set_subtree_data(SETTINGS, [i])
            .add_subtree_parent(SETTINGS, previous.clone())
            .build()?;
        tip = child.id();
        memory.put(child).await?;
        let writer = Arc::clone(&memory);
        let next = tip.clone();
        let start = Arc::new(tokio::sync::Barrier::new(2));
        let ready = Arc::clone(&start);
        let task = tokio::spawn(async move {
            ready.wait().await;
            promote(&*writer, &next).await
        });
        start.wait().await;
        let (main, settings) = memory.capture_frontiers(&root, 1).await?.unwrap();
        task.await.unwrap()?;
        assert_eq!(main, settings);
        assert!(main.tips() == [previous] || main.tips() == std::slice::from_ref(&tip));
    }
    let end = crate::Snapshot::from([tip]);
    assert_eq!(
        memory.capture_frontiers(&root, 1).await?,
        Some((end.clone(), end))
    );
    Ok(())
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn capture_frontiers_sqlite() -> Result<()> {
    exercise(super::Sqlite::in_memory().await?).await
}
