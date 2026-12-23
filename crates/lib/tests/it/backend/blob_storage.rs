//! Tests for content-addressed blob storage on the backend
//! (`put_blob`/`get_blob`/`has_blob`).
//!
//! These run against whichever backend `TEST_BACKEND` selects (InMemory by
//! default, SQLite/Postgres under their features), so the same invariants are
//! exercised across every storage engine.

use eidetica::{
    backend::{
        BackendImpl, DEFAULT_MAX_BLOB_BYTES, SplitBackend, database::InMemory, errors::BackendError,
    },
    entry::{Entry, ID},
};

use super::helpers::test_backend;

async fn assert_blob_put_cap(backend: &dyn BackendImpl) {
    let cap = DEFAULT_MAX_BLOB_BYTES;
    let mut data = vec![0; cap + 1];
    let oversized_cid = ID::from_bytes(&data);
    let rejected = backend.put_blob(&oversized_cid, data.clone()).await;
    assert!(
        matches!(rejected, Err(eidetica::Error::Backend(err)) if matches!(*err,
            BackendError::BlobTooLarge { size, max } if size == cap + 1 && max == cap)),
        "a correctly addressed oversized put must fail with BlobTooLarge"
    );
    assert!(!backend.has_blob(&oversized_cid).await.unwrap());
    assert!(backend.all_blob_meta().await.unwrap().is_empty());

    data.pop();
    let cid = ID::from_bytes(&data);
    backend.put_blob(&cid, data.clone()).await.unwrap();
    backend.pin_blob("owner", "db", &cid).await.unwrap();
    backend.touch_blob_accessed(&cid, 1234).await.unwrap();
    let metadata = backend.all_blob_meta().await.unwrap();
    assert_eq!(metadata.len(), 1);
    assert_eq!(metadata[0].size, cap as u64);

    // Size must win over CID verification; a failed re-put cannot alter the
    // existing bytes, row, recency, or pin.
    let rejected = backend.put_blob(&cid, vec![1; cap + 1]).await;
    assert!(
        matches!(rejected, Err(eidetica::Error::Backend(err)) if matches!(*err,
        BackendError::BlobTooLarge { size, max } if size == cap + 1 && max == cap))
    );
    assert_eq!(backend.all_blob_meta().await.unwrap(), metadata);
    assert!(backend.pinned_cids().await.unwrap().contains(&cid));
    assert!(backend.get_blob(&cid).await.unwrap() == Some(data));
}

#[tokio::test]
async fn test_blob_backend_put_cap() {
    assert_blob_put_cap(&*test_backend().await).await;
}

#[tokio::test]
async fn test_blob_split_put_cap() {
    let split = SplitBackend::new(test_backend().await, Box::new(InMemory::new()));
    assert_blob_put_cap(&split).await;
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn test_blob_disk_put_cap_leaves_no_file() {
    let dir = tempfile::tempdir().unwrap();
    let backend = eidetica::backend::database::Sqlite::open(dir.path().join("db"))
        .await
        .unwrap();
    let blobs = dir.path().join("db.blobs");
    let data = vec![0; DEFAULT_MAX_BLOB_BYTES + 1];
    let cid = ID::from_bytes(&data);
    let rejected = backend.put_blob(&cid, data).await;
    assert!(
        matches!(rejected, Err(eidetica::Error::Backend(err)) if matches!(*err,
        BackendError::BlobTooLarge { size, max } if size == DEFAULT_MAX_BLOB_BYTES + 1 && max == DEFAULT_MAX_BLOB_BYTES))
    );
    assert!(!backend.has_blob(&cid).await.unwrap());
    match std::fs::read_dir(blobs) {
        Ok(mut files) => assert!(files.next().is_none()),
        Err(err) => assert_eq!(err.kind(), std::io::ErrorKind::NotFound),
    }
}

#[tokio::test]
async fn test_blob_snapshot_restore_cap() {
    use std::io::{BufReader, BufWriter, Write};

    let cap = DEFAULT_MAX_BLOB_BYTES;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("snapshot.json");
    let backend = InMemory::new();
    let data = vec![0; cap];
    let cid = ID::from_bytes(&data);
    backend.put_blob(&cid, data).await.unwrap();
    backend.touch_blob_accessed(&cid, 1234).await.unwrap();
    backend.pin_blob("owner", "db", &cid).await.unwrap();
    backend.save_to_file(&path).unwrap();
    // The compact v5 array for a cap-sized zero blob is two bytes per byte,
    // plus a small amount for the rest of the document.
    assert!(path.metadata().unwrap().len() < (2 * cap + 1024) as u64);
    drop(backend);

    let restored = InMemory::load_from_file(&path).await.unwrap();
    assert_eq!(
        restored.all_blob_meta().await.unwrap()[0].last_accessed,
        1234
    );
    assert!(restored.pinned_cids().await.unwrap().contains(&cid));
    let data = restored.get_blob(&cid).await.unwrap().unwrap();
    assert_eq!(data.len(), cap); // get_blob verifies the CID
    drop(restored);

    let mut oversized = data;
    oversized.push(1);
    let oversized_cid = ID::from_bytes(&oversized);
    let file = std::fs::File::create(&path).unwrap();
    let mut writer = BufWriter::new(file);
    write!(
        writer,
        "{{\"_v\":5,\"entries\":{{}},\"blobs\":{{\"{oversized_cid}\":"
    )
    .unwrap();
    serde_json::to_writer(&mut writer, &oversized).unwrap();
    // A duplicate key would hide the oversized value from post-load validation.
    write!(
        writer,
        ",\"{oversized_cid}\":[]}},\"blob_accessed\":{{}},\"blob_pins\":[]}}"
    )
    .unwrap();
    writer.flush().unwrap();
    drop(writer);
    drop(oversized);

    let digest = || {
        let mut hasher = blake3::Hasher::new();
        std::io::copy(
            &mut BufReader::new(std::fs::File::open(&path).unwrap()),
            &mut hasher,
        )
        .unwrap();
        hasher.finalize()
    };
    let before = digest();
    let Err(err) = InMemory::load_from_file(&path).await else {
        panic!("oversized snapshot blob must fail to load");
    };
    assert!(
        matches!(err, eidetica::Error::Backend(err) if matches!(&*err,
        BackendError::DeserializationFailed { source } if source.to_string().contains("Blob size 67108865 bytes exceeds maximum 67108864 bytes")))
    );
    assert_eq!(digest(), before);
}

#[test]
fn test_blob_snapshot_field_rules() {
    let current = serde_json::to_value(InMemory::new()).unwrap();
    for field in ["blobs", "blob_accessed", "blob_pins"] {
        let mut invalid = current.clone();
        invalid[field] = serde_json::Value::Null;
        assert!(serde_json::from_value::<InMemory>(invalid.clone()).is_err());
        invalid.as_object_mut().unwrap().remove(field);
        assert!(serde_json::from_value::<InMemory>(invalid).is_err());
    }
    let mut legacy = current;
    legacy["_v"] = 4.into();
    assert!(serde_json::from_value::<InMemory>(legacy.clone()).is_err());
    for field in ["blobs", "blob_accessed", "blob_pins"] {
        legacy.as_object_mut().unwrap().remove(field);
    }
    assert!(serde_json::from_value::<InMemory>(legacy).is_ok());
}

#[tokio::test]
async fn test_blob_put_get_roundtrip() {
    let backend = test_backend().await;

    let data = b"hello blob world".to_vec();
    let cid = ID::from_bytes(&data);

    assert!(!backend.has_blob(&cid).await.unwrap(), "absent before put");
    assert!(
        backend.get_blob(&cid).await.unwrap().is_none(),
        "get_blob returns None before put"
    );

    backend.put_blob(&cid, data.clone()).await.unwrap();

    assert!(backend.has_blob(&cid).await.unwrap(), "present after put");
    assert_eq!(
        backend.get_blob(&cid).await.unwrap().as_deref(),
        Some(data.as_slice()),
        "round-tripped bytes match"
    );
}

#[tokio::test]
async fn test_blob_range_and_header_windowed_read() {
    let backend = test_backend().await;

    // A multi-block blob (>16 KiB) so windowed reads cross bao block groups and
    // the persisted outboard is non-trivial.
    let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    let cid = ID::from_bytes(&data);
    backend.put_blob(&cid, data.clone()).await.unwrap();

    // A ranged read returns exactly the clamped slice without whole-loading.
    assert_eq!(
        backend
            .get_blob_range(&cid, 40_000..40_123)
            .await
            .unwrap()
            .as_deref(),
        Some(&data[40_000..40_123])
    );
    // Over-long end clamps to the tail; the full range returns everything.
    assert_eq!(
        backend
            .get_blob_range(&cid, 99_990..1_000_000)
            .await
            .unwrap()
            .as_deref(),
        Some(&data[99_990..])
    );
    assert_eq!(
        backend
            .get_blob_range(&cid, 0..data.len() as u64)
            .await
            .unwrap()
            .as_deref(),
        Some(data.as_slice())
    );
    // An empty/past-the-end range on a present blob is empty bytes, not None.
    assert_eq!(
        backend
            .get_blob_range(&cid, 500_000..500_001)
            .await
            .unwrap(),
        Some(Vec::new())
    );

    // The header reports the true size and a non-empty outboard for serving.
    let (size, outboard) = backend.get_blob_header(&cid).await.unwrap().unwrap();
    assert_eq!(size, data.len() as u64);
    assert!(
        !outboard.is_empty(),
        "a multi-block blob has interior nodes"
    );

    // Both are None for an absent blob.
    let absent = ID::from_bytes(b"never stored");
    assert!(
        backend
            .get_blob_range(&absent, 0..4)
            .await
            .unwrap()
            .is_none()
    );
    assert!(backend.get_blob_header(&absent).await.unwrap().is_none());
}

#[tokio::test]
async fn test_blob_dedup_idempotent() {
    let backend = test_backend().await;

    let data = b"deduplicate me".to_vec();
    let cid = ID::from_bytes(&data);

    // Storing the same bytes twice is a no-op and does not error.
    backend.put_blob(&cid, data.clone()).await.unwrap();
    backend.put_blob(&cid, data.clone()).await.unwrap();

    assert_eq!(backend.get_blob(&cid).await.unwrap(), Some(data));
}

#[tokio::test]
async fn test_blob_hash_mismatch_rejected() {
    let backend = test_backend().await;

    // A CID that does not match the bytes must be rejected — this is the
    // self-verifying guarantee that lets `get_blob` callers trust the bytes.
    let wrong_cid = ID::from_bytes(b"some other content");
    let data = b"the actual bytes".to_vec();

    let err = backend
        .put_blob(&wrong_cid, data)
        .await
        .expect_err("mismatched cid must be rejected");
    match err {
        eidetica::Error::Backend(b) => {
            assert!(
                matches!(*b, BackendError::BlobHashMismatch { .. }),
                "expected BlobHashMismatch, got {b:?}"
            );
        }
        other => panic!("expected Backend error, got {other:?}"),
    }

    // Nothing should have been persisted under the wrong CID.
    assert!(!backend.has_blob(&wrong_cid).await.unwrap());
}

#[tokio::test]
async fn test_blob_empty_bytes() {
    let backend = test_backend().await;

    let data: Vec<u8> = Vec::new();
    let cid = ID::from_bytes(&data);

    backend.put_blob(&cid, data.clone()).await.unwrap();
    assert!(backend.has_blob(&cid).await.unwrap());
    assert_eq!(backend.get_blob(&cid).await.unwrap(), Some(data));
}

#[tokio::test]
async fn test_blob_address_is_raw_codec() {
    // A blob CID is raw-codec (0x55); an entry ID is dag-cbor (0x71). The two
    // address spaces are distinguishable, which is what the codec branch relies
    // on (and what keeps a blob CID from colliding with an entry ID).
    let blob_cid = ID::from_bytes(b"i am a blob");
    assert!(blob_cid.is_raw(), "blob CID should be raw codec");

    let entry = Entry::root_builder()
        .build()
        .expect("root entry should build");
    assert!(!entry.id().is_raw(), "entry ID should be dag-cbor, not raw");
}

#[tokio::test]
async fn test_blobs_are_independent_keys() {
    let backend = test_backend().await;

    let a = b"first blob".to_vec();
    let b = b"second blob".to_vec();
    let cid_a = ID::from_bytes(&a);
    let cid_b = ID::from_bytes(&b);
    assert_ne!(cid_a, cid_b);

    backend.put_blob(&cid_a, a.clone()).await.unwrap();
    assert!(backend.has_blob(&cid_a).await.unwrap());
    assert!(
        !backend.has_blob(&cid_b).await.unwrap(),
        "storing one blob must not imply another is present"
    );

    backend.put_blob(&cid_b, b.clone()).await.unwrap();
    assert_eq!(backend.get_blob(&cid_a).await.unwrap(), Some(a));
    assert_eq!(backend.get_blob(&cid_b).await.unwrap(), Some(b));
}

/// Hybrid inline/disk tier: on a file-based SQLite backend, blobs larger
/// than the 16 KiB threshold are stored as content-addressed files on disk
/// (`file_id` set, `data` NULL) while small blobs stay inline — and both tiers
/// round-trip, range-read, and delete through the same `BackendImpl` surface.
///
/// Constructs a file-backed SQLite database to check the actual disk tier,
/// rather than the inline-only backend returned by `test_backend()`.
#[cfg(feature = "sqlite")]
#[tokio::test]
async fn test_blob_hybrid_disk_tier() {
    use eidetica::backend::BackendImpl;
    use eidetica::backend::database::Sqlite;

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("test.db");
    let backend = Sqlite::open(&db_path).await.expect("open file sqlite");

    // The on-disk tier lives in a sibling "<db>.blobs" directory.
    let blob_dir = dir.path().join("test.db.blobs");

    // --- Large blob (>16 KiB) → on disk ---
    let big: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    let big_cid = ID::from_bytes(&big);
    backend.put_blob(&big_cid, big.clone()).await.unwrap();

    // The bytes live in a row-owned file, not inline in SQL.
    let big_file = crate::helpers::only_blob_file(&blob_dir);
    assert!(
        big_file.exists(),
        "a >16 KiB blob is written to the on-disk tier"
    );
    assert_eq!(
        std::fs::metadata(&big_file).unwrap().len(),
        big.len() as u64,
        "the on-disk file holds exactly the blob bytes"
    );

    // Whole-read, windowed read, and header all work against the on-disk tier.
    assert_eq!(backend.get_blob(&big_cid).await.unwrap(), Some(big.clone()));
    assert_eq!(
        backend
            .get_blob_range(&big_cid, 40_000..40_123)
            .await
            .unwrap()
            .as_deref(),
        Some(&big[40_000..40_123]),
        "pread window from disk matches"
    );
    assert_eq!(
        backend
            .get_blob_range(&big_cid, 99_990..1_000_000)
            .await
            .unwrap()
            .as_deref(),
        Some(&big[99_990..]),
        "over-long end clamps to the file tail"
    );
    let (size, outboard) = backend.get_blob_header(&big_cid).await.unwrap().unwrap();
    assert_eq!(size, big.len() as u64);
    assert!(
        !outboard.is_empty(),
        "outboard persists in SQL for disk blobs"
    );

    // --- Small blob (≤16 KiB) → inline, no file ---
    let small = vec![7u8; 4096];
    let small_cid = ID::from_bytes(&small);
    backend.put_blob(&small_cid, small.clone()).await.unwrap();
    assert_eq!(crate::helpers::only_blob_file(&blob_dir), big_file);
    assert_eq!(backend.get_blob(&small_cid).await.unwrap(), Some(small));

    // Re-storing keeps the CID but publishes a new file generation.
    backend.put_blob(&big_cid, big.clone()).await.unwrap();
    let replacement = crate::helpers::only_blob_file(&blob_dir);
    assert_ne!(replacement, big_file);
    assert!(!big_file.exists());
    assert_eq!(backend.get_blob(&big_cid).await.unwrap(), Some(big.clone()));

    // An existing file is not proof of a completed durable publication. A put
    // must publish its verified input even if the prior file was damaged.
    std::fs::write(&replacement, b"damaged earlier publication").unwrap();
    backend.put_blob(&big_cid, big.clone()).await.unwrap();
    assert!(!replacement.exists());
    let repaired = crate::helpers::only_blob_file(&blob_dir);
    assert_eq!(backend.get_blob(&big_cid).await.unwrap(), Some(big));

    // --- Delete unlinks the on-disk file ---
    assert!(backend.delete_blob(&big_cid).await.unwrap());
    assert!(
        !repaired.exists(),
        "deleting an on-disk blob removes its file"
    );
    assert!(backend.get_blob(&big_cid).await.unwrap().is_none());
    assert!(!backend.has_blob(&big_cid).await.unwrap());
}

/// Regression: a blob recorded on the disk tier whose backing
/// file has vanished — a lost rename after a crash, an external deletion, or
/// bit-rot — must surface as an error, not read back as `None`/absent. The row
/// still claims the backend holds the bytes, so reporting "not held" would let a
/// vanished (possibly pinned) blob masquerade as one that was never stored.
#[cfg(feature = "sqlite")]
#[tokio::test]
async fn test_disk_blob_missing_file_is_error_not_none() {
    use eidetica::backend::BackendImpl;
    use eidetica::backend::database::Sqlite;

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("test.db");
    let backend = Sqlite::open(&db_path).await.expect("open file sqlite");
    let blob_dir = dir.path().join("test.db.blobs");

    // A >16 KiB blob lands on disk; the row records its file ID.
    let big: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    let cid = ID::from_bytes(&big);
    backend.put_blob(&cid, big).await.unwrap();
    let file = crate::helpers::only_blob_file(&blob_dir);
    assert!(file.exists());

    // Remove the file behind the backend's back; the SQL row is untouched.
    std::fs::remove_file(&file).unwrap();

    // Both the whole-read and the windowed read surface the inconsistency
    // instead of silently reporting the blob as absent.
    let err = backend
        .get_blob(&cid)
        .await
        .expect_err("a recorded-but-missing disk blob must error, not return None");
    match err {
        eidetica::Error::Backend(b) => assert!(
            matches!(*b, BackendError::BlobFileMissing { .. }),
            "expected BlobFileMissing, got {b:?}"
        ),
        other => panic!("expected Backend error, got {other:?}"),
    }
    assert!(
        backend.get_blob_range(&cid, 0..10).await.is_err(),
        "a windowed read of a missing disk file must also error"
    );
}

/// The same hybrid disk tier on **Postgres**: the storage logic is
/// db-agnostic (it branches only on `blob_dir()`), so attaching a blob dir via
/// `with_blob_dir` puts large blobs on the instance's local disk while Postgres
/// holds the metadata — clients reach blobs through the instance, not Postgres.
///
/// Needs a live server, so it self-skips unless `TEST_POSTGRES_URL` is set
/// (the PostgreSQL Nix runner supplies one).
#[cfg(feature = "postgres")]
#[tokio::test]
async fn test_blob_hybrid_disk_tier_postgres() {
    use eidetica::backend::BackendImpl;
    use eidetica::backend::database::Postgres;

    let Ok(url) = std::env::var("TEST_POSTGRES_URL") else {
        eprintln!("skipping: TEST_POSTGRES_URL not set");
        return;
    };

    let dir = tempfile::tempdir().expect("tempdir");
    let backend = Postgres::connect_isolated(&url)
        .await
        .expect("connect postgres")
        .with_blob_dir(dir.path());

    // Large blob → on disk (BYTEA NULL).
    let big: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    let big_cid = ID::from_bytes(&big);
    backend.put_blob(&big_cid, big.clone()).await.unwrap();

    let big_file = crate::helpers::only_blob_file(dir.path());
    assert!(big_file.exists(), "large blob on disk, not in BYTEA");
    assert_eq!(backend.get_blob(&big_cid).await.unwrap(), Some(big.clone()));
    assert_eq!(
        backend
            .get_blob_range(&big_cid, 40_000..40_123)
            .await
            .unwrap()
            .as_deref(),
        Some(&big[40_000..40_123]),
        "pread window from disk matches"
    );
    let (size, outboard) = backend.get_blob_header(&big_cid).await.unwrap().unwrap();
    assert_eq!(size, big.len() as u64);
    assert!(!outboard.is_empty());

    // Small blob → inline in BYTEA, no file.
    let small = vec![7u8; 4096];
    let small_cid = ID::from_bytes(&small);
    backend.put_blob(&small_cid, small.clone()).await.unwrap();
    assert_eq!(crate::helpers::only_blob_file(dir.path()), big_file);
    assert_eq!(backend.get_blob(&small_cid).await.unwrap(), Some(small));

    // Delete unlinks the file.
    assert!(backend.delete_blob(&big_cid).await.unwrap());
    assert!(!big_file.exists());
    assert!(backend.get_blob(&big_cid).await.unwrap().is_none());
}

/// Stored bytes can change after a verified put (disk corruption or a damaged
/// snapshot). Reads must not trust the earlier write's hash check.
#[tokio::test]
async fn test_blob_corrupted_snapshot_is_rejected() {
    use eidetica::backend::{BackendImpl, database::InMemory};

    let backend = InMemory::new();
    let data = b"snapshot blob".to_vec();
    let cid = ID::from_bytes(&data);
    backend.put_blob(&cid, data.clone()).await.unwrap();
    let mut snapshot = serde_json::to_value(&backend).unwrap();
    snapshot["blobs"][cid.to_string()][0] = serde_json::json!(data[0] ^ 0xff);
    let restored: InMemory = serde_json::from_value(snapshot).unwrap();

    let err = restored
        .get_blob(&cid)
        .await
        .expect_err("corrupt bytes must not escape");
    assert!(matches!(err, eidetica::Error::Backend(ref b)
        if matches!(**b, BackendError::BlobHashMismatch { .. })));
}

#[tokio::test]
async fn test_blob_truncated_snapshot_range_rejected_without_refreshing_recency() {
    use std::sync::Arc;

    use eidetica::{
        FixedClock, GcOptions, Instance, NewAccount,
        backend::{BackendImpl, database::InMemory},
    };

    let backend = InMemory::new();
    let bytes = b"snapshot blob".to_vec();
    let cid = ID::from_bytes(&bytes);
    backend.put_blob(&cid, bytes).await.unwrap();
    backend.touch_blob_accessed(&cid, 1_000).await.unwrap();
    let mut snapshot = serde_json::to_value(&backend).unwrap();
    snapshot["blobs"][cid.to_string()] = serde_json::json!([]);
    let restored: InMemory = serde_json::from_value(snapshot).unwrap();
    let (instance, _admin) = Instance::create_backend_with_clock(
        Box::new(restored),
        Arc::new(FixedClock::new(2_000)),
        NewAccount::passwordless("admin"),
    )
    .await
    .unwrap();

    let read = instance.get_blob_range(&cid, 0..u64::MAX).await;
    let report = instance
        .gc_blobs(GcOptions {
            min_age_ms: 500,
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(matches!(read, Err(eidetica::Error::Backend(ref b))
        if matches!(**b, BackendError::BlobStreamInvalid { .. })));
    assert_eq!(
        report.evicted_count, 1,
        "failed read must not refresh recency"
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn test_blob_corrupted_disk_is_rejected() {
    use eidetica::backend::{BackendImpl, database::Sqlite};

    let dir = tempfile::tempdir().unwrap();
    let backend = Sqlite::open(dir.path().join("test.db")).await.unwrap();
    let mut data = vec![7u8; 100_000];
    let cid = ID::from_bytes(&data);
    backend.put_blob(&cid, data.clone()).await.unwrap();
    data[40_000] ^= 0xff;
    let file = crate::helpers::only_blob_file(&dir.path().join("test.db.blobs"));
    std::fs::write(file, data).unwrap();

    let err = backend
        .get_blob(&cid)
        .await
        .expect_err("corrupt bytes must not escape");
    assert!(matches!(err, eidetica::Error::Backend(ref b)
        if matches!(**b, BackendError::BlobHashMismatch { .. })));
}

#[tokio::test]
async fn test_blob_pins_are_a_union_of_trusted_engine_roots() {
    let backend = test_backend().await;
    let bytes = b"one physical blob".to_vec();
    let cid = ID::from_bytes(&bytes);
    backend.put_blob(&cid, bytes.clone()).await.unwrap();
    backend.pin_blob("a", "db1", &cid).await.unwrap();
    backend.pin_blob("a", "db2", &cid).await.unwrap();
    backend.pin_blob("b", "db3", &cid).await.unwrap();
    assert_eq!(
        backend.pinned_size_by_user("a").await.unwrap(),
        bytes.len() as u64
    );
    assert_eq!(
        backend.pinned_size_by_user("b").await.unwrap(),
        bytes.len() as u64
    );
    backend.unpin_blob("a", "db1", &cid).await.unwrap();
    backend.unpin_blob("a", "db2", &cid).await.unwrap();
    assert_eq!(backend.pinned_size_by_user("a").await.unwrap(), 0);
    assert!(backend.pinned_cids().await.unwrap().contains(&cid));
    backend.unpin_blob("b", "db3", &cid).await.unwrap();
    assert!(backend.pinned_cids().await.unwrap().is_empty());
    assert_eq!(backend.get_blob(&cid).await.unwrap(), Some(bytes));
}

#[cfg(all(feature = "sqlite", target_os = "linux"))]
#[tokio::test]
async fn test_blob_disk_deferred_write_failure_does_not_publish() {
    use eidetica::{
        Error,
        backend::{BackendImpl, database::Sqlite},
    };

    const CHILD_DB: &str = "EIDETICA_TEST_BLOB_FILE_LIMIT_DB";
    const CHILD_DONE: &str = "blob file-limit child checked both puts";
    const FILE_LIMIT: u64 = 1024 * 1024;
    // One Tokio file write (less than its 2 MiB default buffer), but too large
    // to finish on disk. The SQLite rows and WAL still fit under FILE_LIMIT.
    let existing = vec![31; 1536 * 1024];
    let fresh = vec![37; existing.len()];
    let existing_cid = ID::from_bytes(&existing);
    let fresh_cid = ID::from_bytes(&fresh);

    if let Some(path) = std::env::var_os(CHILD_DB) {
        use rustix::process::{Resource, getrlimit, setrlimit};

        let backend = Sqlite::open(std::path::PathBuf::from(path)).await.unwrap();
        // SAFETY: SIG_IGN is a valid disposition. This is the isolated test
        // child; no other tests run here or inherit its signal/limit changes.
        assert_ne!(
            unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) },
            libc::SIG_ERR
        );
        let mut limit = getrlimit(Resource::Fsize);
        limit.current = Some(FILE_LIMIT);
        setrlimit(Resource::Fsize, limit).unwrap();

        let fresh_result = backend.put_blob(&fresh_cid, fresh).await;
        let retry_result = backend.put_blob(&existing_cid, existing).await;
        for (attempt, result) in [("new put", fresh_result), ("re-put", retry_result)] {
            assert!(
                matches!(&result, Err(Error::Backend(error))
                    if matches!(error.as_ref(), BackendError::FileIo { source }
                        if source.raw_os_error() == Some(libc::EFBIG))),
                "{attempt}: expected file write EFBIG, got {result:?}"
            );
        }
        println!("{CHILD_DONE}");
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("deferred-write.db");
    let backend = Sqlite::open(&path).await.unwrap();
    backend
        .put_blob(&existing_cid, existing.clone())
        .await
        .unwrap();
    backend
        .pin_blob("owner", "db", &existing_cid)
        .await
        .unwrap();
    let header = backend
        .get_blob_header(&existing_cid)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(header.0, existing.len() as u64);
    assert!(!header.1.is_empty());
    let file = crate::helpers::only_blob_file(&dir.path().join("deferred-write.db.blobs"));
    assert_eq!(file.metadata().unwrap().len(), existing.len() as u64);
    drop(backend);

    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "backend::blob_storage::test_blob_disk_deferred_write_failure_does_not_publish",
            "--nocapture",
        ])
        .env(CHILD_DB, &path)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.lines().any(|line| line == CHILD_DONE),
        "file-limit child did not finish: {}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );

    let backend = Sqlite::open(&path).await.unwrap();
    assert!(!backend.has_blob(&fresh_cid).await.unwrap());
    assert_eq!(
        backend.get_blob(&existing_cid).await.unwrap(),
        Some(existing)
    );
    assert_eq!(
        backend.get_blob_header(&existing_cid).await.unwrap(),
        Some(header)
    );
    assert!(backend.pinned_cids().await.unwrap().contains(&existing_cid));
    assert_eq!(
        backend.pinned_size_by_user("owner").await.unwrap(),
        1536 * 1024
    );
    let entries: Vec<_> = std::fs::read_dir(file.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(
        entries,
        [file],
        "failed puts must remove their staging files"
    );
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn test_blob_disk_reopen_keeps_bytes_outboard_and_roots() {
    use eidetica::{
        Instance, NewAccount,
        backend::{BackendImpl, database::Sqlite},
    };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("restart.db");
    let backend = Sqlite::open(&path).await.unwrap();
    let (instance, admin) =
        Instance::create_backend(Box::new(backend), NewAccount::passwordless("admin"))
            .await
            .unwrap();
    let bytes: Vec<_> = (0..100_000).map(|n| (n % 251) as u8).collect();
    let cid = instance.put_blob(bytes.clone()).await.unwrap();
    drop(admin);
    drop(instance);
    let backend = Sqlite::open(&path).await.unwrap();
    let (size, outboard) = backend.get_blob_header(&cid).await.unwrap().unwrap();
    assert_eq!(size, bytes.len() as u64);
    assert!(!outboard.is_empty());
    backend.pin_blob("a", "db", &cid).await.unwrap();
    drop(backend);
    let backend = Sqlite::open(&path).await.unwrap();
    assert_eq!(
        backend.get_blob_header(&cid).await.unwrap(),
        Some((size, outboard))
    );
    assert!(backend.pinned_cids().await.unwrap().contains(&cid));
    let instance = Instance::open_backend(Box::new(backend)).await.unwrap();
    assert_eq!(instance.get_blob(&cid).await.unwrap(), Some(bytes.clone()));
    assert_eq!(
        instance.get_blob_range(&cid, 40_000..40_123).await.unwrap(),
        Some(bytes[40_000..40_123].to_vec())
    );
    assert_eq!(
        instance
            .gc_blobs(eidetica::GcOptions {
                min_age_ms: 0,
                ..Default::default()
            })
            .await
            .unwrap()
            .evicted_count,
        0
    );
}

#[tokio::test]
async fn test_blob_eviction_rechecks_pins_after_selection() {
    let backend = test_backend().await;
    let bytes = b"pin after candidate selection".to_vec();
    let cid = ID::from_bytes(&bytes);
    backend.put_blob(&cid, bytes.clone()).await.unwrap();

    let snapshot = backend.pinned_cids().await.unwrap();
    assert!(!snapshot.contains(&cid));
    let observed = backend.all_blob_meta().await.unwrap().pop().unwrap();
    assert_eq!(observed.cid, cid);
    backend.pin_blob("owner", "db", &cid).await.unwrap();
    assert!(!backend.evict_blob(&observed).await.unwrap());
    assert_eq!(backend.get_blob(&cid).await.unwrap(), Some(bytes));

    assert!(backend.unpin_blob("owner", "db", &cid).await.unwrap());
    assert!(backend.evict_blob(&observed).await.unwrap());
    assert_eq!(backend.get_blob(&cid).await.unwrap(), None);
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn test_disk_blob_reopen_without_tier_refuses_reput_and_gc() {
    use eidetica::{
        GcOptions, Instance, NewAccount,
        backend::{BackendImpl, database::Sqlite},
    };

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("restart.db");
    let backend = Sqlite::open(&path).await.unwrap();
    let (instance, admin) =
        Instance::create_backend(Box::new(backend), NewAccount::passwordless("admin"))
            .await
            .unwrap();
    let bytes = vec![31u8; 40_000];
    let cid = instance.put_blob(bytes.clone()).await.unwrap();
    drop(admin);
    drop(instance);

    let url = format!("sqlite:{}", path.display());
    let backend = Sqlite::connect(&url).await.unwrap();
    assert!(backend.get_blob(&cid).await.is_err());
    assert!(backend.put_blob(&cid, bytes.clone()).await.is_err());
    let instance = Instance::open_backend(Box::new(backend)).await.unwrap();
    let collect = GcOptions {
        min_age_ms: 0,
        ..Default::default()
    };
    assert!(instance.gc_blobs(collect.clone()).await.is_err());
    drop(instance);

    let backend = Sqlite::open(&path).await.unwrap();
    let instance = Instance::open_backend(Box::new(backend)).await.unwrap();
    assert_eq!(instance.get_blob(&cid).await.unwrap(), Some(bytes));
    let file = crate::helpers::only_blob_file(&dir.path().join("restart.db.blobs"));
    let report = instance.gc_blobs(collect).await.unwrap();
    assert_eq!((report.evicted_count, report.reclaimed_bytes), (1, 40_000));
    assert_eq!(instance.get_blob(&cid).await.unwrap(), None);
    assert!(!file.exists());
}

#[tokio::test]
async fn test_blob_split_backend_keeps_bytes_and_roots_in_primary() {
    use eidetica::backend::{BackendImpl, SplitBackend, database::InMemory};
    let backend = SplitBackend::new(test_backend().await, Box::new(InMemory::new()));
    let data = vec![37u8; 40_000];
    let cid = ID::from_bytes(&data);
    backend.put_blob(&cid, data.clone()).await.unwrap();
    backend.touch_blob_accessed(&cid, 4567).await.unwrap();
    backend.pin_blob("owner-a", "db", &cid).await.unwrap();
    backend.pin_blob("owner-b", "db", &cid).await.unwrap();
    backend.clear_derived_store_state().await.unwrap();
    assert!(backend.has_blob(&cid).await.unwrap());
    assert_eq!(backend.all_blob_pins().await.unwrap().len(), 2);

    backend.reset_local_verification().await.unwrap();
    assert!(backend.has_blob(&cid).await.unwrap());
    assert_eq!(backend.get_blob(&cid).await.unwrap(), Some(data.clone()));
    assert_eq!(
        backend.get_blob_range(&cid, 101..117).await.unwrap(),
        Some(data[101..117].to_vec())
    );
    assert_eq!(
        backend.get_blob_header(&cid).await.unwrap().unwrap().0,
        data.len() as u64
    );
    assert_eq!(
        backend.all_blob_meta().await.unwrap()[0].last_accessed,
        4567
    );
    assert_eq!(
        backend.pinned_size_by_user("owner-a").await.unwrap(),
        data.len() as u64
    );
    assert_eq!(backend.all_blob_pins().await.unwrap().len(), 2);
    assert!(backend.unpin_blob("owner-a", "db", &cid).await.unwrap());
    assert!(backend.pinned_cids().await.unwrap().contains(&cid));
    assert!(
        backend
            .primary()
            .pinned_cids()
            .await
            .unwrap()
            .contains(&cid)
    );
    assert!(backend.delete_blob(&cid).await.unwrap());
    assert!(!backend.has_blob(&cid).await.unwrap());
}
