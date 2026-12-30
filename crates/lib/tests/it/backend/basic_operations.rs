use eidetica::{
    Error,
    backend::{BackendError, BackendImpl, SplitBackend, database::InMemory},
    entry::{Entry, ID},
};

use super::helpers::{create_test_backend_with_root, test_backend};

#[tokio::test]
async fn test_backend_entry_storage_bytes() -> eidetica::Result<()> {
    use eidetica::backend::VerificationStatus;

    let backend = SplitBackend::new(test_backend().await, Box::new(InMemory::new()));
    assert!(backend.entry_storage_bytes().await?.is_empty());

    let root = Entry::root_builder()
        .set_subtree_data("data", b"root")
        .build()?;
    let tree = root.id();
    let partial_tree = Entry::root_builder()
        .set_subtree_data("data", b"missing root")
        .build()?
        .id();
    let pending = Entry::builder(tree.clone())
        .add_parent(tree.clone())
        .build()?;
    let failed = Entry::builder(tree.clone())
        .add_parent(tree.clone())
        .set_subtree_data("data", vec![42; 4096])
        .build()?;
    let partial = Entry::builder(partial_tree.clone())
        .add_parent(partial_tree.clone())
        .build()?;
    let size = |entry: &Entry| u64::try_from(entry.canonical_bytes().unwrap().len()).unwrap();

    backend.primary().put_verified(root.clone()).await?;
    assert_eq!(
        backend.entry_storage_bytes().await?,
        [(tree.clone(), size(&root))].into()
    );
    backend.put(pending.clone()).await?;
    backend.put(failed.clone()).await?;
    backend
        .update_verification_status(&failed.id(), VerificationStatus::Failed)
        .await?;
    backend.put(partial.clone()).await?;
    let expected = [
        (tree, size(&root) + size(&pending) + size(&failed)),
        (partial_tree, size(&partial)),
    ]
    .into();
    for engine in [&backend as &dyn BackendImpl, backend.primary()] {
        assert_eq!(engine.entry_storage_bytes().await?, expected);
        engine.put(failed.clone()).await?;
        assert_eq!(engine.entry_storage_bytes().await?, expected);
    }
    Ok(())
}

#[tokio::test]
async fn test_backend_basic_operations() {
    let (backend, root_id) = create_test_backend_with_root().await;

    // Get the entry back
    let get_result = backend.get(&root_id).await;
    assert!(get_result.is_ok());
    let retrieved_entry = get_result.unwrap();
    assert_eq!(retrieved_entry.id(), root_id);

    // Check all_roots contains our root
    let roots = backend.all_roots().await.unwrap();
    assert!(
        roots.contains(&root_id),
        "all_roots should contain the root we added"
    );
}

#[tokio::test]
async fn test_backend_bounded_entry_read() {
    let primary = test_backend().await;
    let entry = Entry::root_builder()
        .set_subtree_data("payload", vec![42; 8192])
        .build()
        .unwrap();
    let id = entry.id();
    let bytes = entry.canonical_bytes().unwrap();
    let len = bytes.len();
    primary.put(entry).await.unwrap();
    let split = SplitBackend::new(primary, Box::new(InMemory::new()));
    let missing = ID::from_bytes("missing entry");
    for backend in [split.primary(), &split as &dyn BackendImpl] {
        for cap in [len, len + 1, usize::MAX] {
            let (read, measured) = backend.get_bounded(&id, cap).await.unwrap();
            assert_eq!(measured, len);
            assert_eq!(read.id(), id);
            assert_eq!(read.canonical_bytes().unwrap(), bytes);
        }
        for cap in [0, len - 1] {
            assert!(matches!(
                backend.get_bounded(&id, cap).await,
                Err(Error::Backend(err))
                    if matches!(*err, BackendError::EntryTooLarge { max_bytes } if max_bytes == cap)
            ));
        }
        assert!(matches!(
            backend.get_bounded(&missing, 0).await,
            Err(Error::Backend(err))
                if matches!(err.as_ref(), BackendError::EntryNotFound { id } if id == &missing)
        ));
    }
}

#[tokio::test]
async fn test_backend_error_handling() {
    let backend = test_backend().await;

    // Test retrieving a non-existent entry
    let non_existent_id: ID = ID::from_bytes("non_existent_id");
    let get_result = backend.get(&non_existent_id).await;
    assert!(get_result.is_err());

    // snapshot for non-existent tree returns an empty vector
    let tips_result = backend.snapshot(&non_existent_id).await;
    assert!(
        tips_result.is_ok(),
        "snapshot should succeed for non-existent tree"
    );
    assert!(
        tips_result.unwrap().is_empty(),
        "snapshot should return empty vector for non-existent tree"
    );

    // get_store for non-existent tree returns an empty vector
    let subtree_result = backend
        .get_store(&non_existent_id, "non_existent_subtree")
        .await;
    assert!(
        subtree_result.is_ok(),
        "get_store should succeed for non-existent tree"
    );
    assert!(
        subtree_result.unwrap().is_empty(),
        "get_store should return empty vector for non-existent tree"
    );

    // store_snapshot for non-existent tree returns an empty vector
    let subtree_tips_result = backend
        .store_snapshot(&non_existent_id, "non_existent_subtree")
        .await;
    assert!(
        subtree_tips_result.is_ok(),
        "store_snapshot should succeed for non-existent tree"
    );
    assert!(
        subtree_tips_result.unwrap().is_empty(),
        "store_snapshot should return empty vector for non-existent tree"
    );
}

#[tokio::test]
async fn test_all_roots() {
    let backend = test_backend().await;

    // Record initial root count (may be non-zero for backends with pre-seeded data)
    let initial_roots = backend.all_roots().await.unwrap();
    let initial_count = initial_roots.len();

    // Add a simple top-level entry (a root)
    let root1 = Entry::root_builder()
        .build()
        .expect("Root entry should build successfully");
    let root1_id = root1.id();
    backend.put_verified(root1).await.unwrap();

    let root2 = Entry::root_builder()
        .build()
        .expect("Root entry should build successfully");
    let root2_id = root2.id();
    backend.put_verified(root2).await.unwrap();

    // Should have two more roots than initially
    let roots = backend.all_roots().await.unwrap();
    assert_eq!(roots.len(), initial_count + 2);
    assert!(roots.contains(&root1_id));
    assert!(roots.contains(&root2_id));

    // Add a child under root1
    let child = Entry::builder(root1_id.clone())
        .add_parent(root1_id.clone())
        .build()
        .expect("Child entry should build successfully");
    backend.put_verified(child).await.unwrap();

    // Adding a child should not change the root count
    let roots = backend.all_roots().await.unwrap();
    assert_eq!(roots.len(), initial_count + 2);
    assert!(roots.contains(&root1_id));
    assert!(roots.contains(&root2_id));
}

// Test-only: store-and-promote helper (production `put` is Unverified-only).
use crate::helpers::TestVerify;
