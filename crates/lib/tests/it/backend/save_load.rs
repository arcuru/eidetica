use std::{fs, io::Write, path::Path, sync::Arc};

use tempfile::TempDir;

use eidetica::{
    Entry, ID, Result,
    backend::{BackendImpl, database::InMemory},
};

fn save_backend(backend: &InMemory, path: &Path) -> Result<()> {
    backend.save_to_file(path)
}

async fn load_backend(path: &Path) -> Result<InMemory> {
    InMemory::load_from_file(path).await
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // file I/O not available with Miri isolation enabled
async fn test_in_memory_backend_save_and_load() {
    // Create a temporary file path
    let temp_dir = TempDir::new().unwrap();
    let file_path = temp_dir.path().join("test_backend_save.json");

    // Setup: Create a backend with some data
    {
        let backend = Arc::new(InMemory::new());
        let entry = Entry::root_builder()
            .build()
            .expect("Root entry should build successfully");
        backend.put_verified(entry).await.unwrap();

        // Save to file
        let save_result = save_backend(&backend, &file_path);
        assert!(save_result.is_ok());
    }

    // Verify file exists
    assert!(file_path.exists());

    // Load from file
    let load_result = load_backend(&file_path).await;
    assert!(load_result.is_ok());
    let loaded_backend = load_result.unwrap();

    // Verify data was loaded correctly
    let roots = loaded_backend.all_roots().await.unwrap();
    assert_eq!(roots.len(), 1);
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // file I/O not available with Miri isolation enabled
async fn test_load_non_existent_file() {
    let temp_dir = TempDir::new().unwrap();
    let path = temp_dir.path().join("non_existent_file.json");
    // File doesn't exist by default in a new temp dir

    // Load
    let backend = load_backend(&path).await;

    // Verify it's empty
    assert_eq!(backend.unwrap().all_roots().await.unwrap().len(), 0);
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // file I/O not available with Miri isolation enabled
async fn test_load_invalid_file() {
    let temp_dir = TempDir::new().unwrap();
    let path = temp_dir.path().join("invalid_file.json");

    // Create an invalid JSON file
    {
        let mut file = fs::File::create(&path).unwrap();
        writeln!(file, "{{invalid json").unwrap();
    }

    // Attempt to load
    let result = load_backend(&path).await;

    // Verify it's an error
    assert!(result.is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), "{invalid json\n");
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // file I/O not available with Miri isolation enabled
async fn test_save_load_with_various_entries() {
    let temp_dir = TempDir::new().unwrap();
    let file_path = temp_dir.path().join("test_various_entries.json");

    // Setup a tree with multiple entries
    let backend = Arc::new(InMemory::new());

    // Top-level root
    let root_entry = Entry::root_builder()
        .build()
        .expect("Root entry should build successfully");
    let root_id = root_entry.id();
    backend.put_verified(root_entry).await.unwrap();

    // Child 1
    let child1 = Entry::builder(root_id.clone())
        .add_parent(root_id.clone())
        .set_subtree_data("child", b"1")
        .build()
        .expect("Child entry should build successfully");
    let child1_id = child1.id();
    backend.put_verified(child1).await.unwrap();

    // Child 2
    let child2 = Entry::builder(root_id.clone())
        .add_parent(root_id.clone())
        .set_subtree_data("child", b"2")
        .build()
        .expect("Child entry should build successfully");
    let child2_id = child2.id();
    backend.put_verified(child2).await.unwrap();

    // Grandchild (child of child1)
    let grandchild = Entry::builder(root_id.clone())
        .add_parent(child1_id.clone())
        .build()
        .expect("Grandchild entry should build successfully");
    let grandchild_id = grandchild.id();
    backend.put_verified(grandchild).await.unwrap();

    // Entry with subtree
    let entry_with_subtree = Entry::builder(root_id.clone())
        .add_parent(root_id.clone())
        .set_subtree_data("subtree1", b"subtree_data")
        .build()
        .expect("Entry with subtree should build successfully");
    let entry_with_subtree_id = entry_with_subtree.id();
    backend.put_verified(entry_with_subtree).await.unwrap();

    // Save to file
    save_backend(&backend, &file_path).unwrap();

    // Load back into a new backend
    let loaded_backend = load_backend(&file_path).await.unwrap();

    // Verify loaded data

    // Check we have the correct root
    let loaded_roots = loaded_backend.all_roots().await.unwrap();
    assert_eq!(loaded_roots.len(), 1);
    assert_eq!(loaded_roots[0], root_id);

    // Check we can retrieve all entries
    let loaded_tree = loaded_backend.get_tree(&root_id).await.unwrap();
    assert_eq!(loaded_tree.len(), 5); // root + 2 children + grandchild + entry_with_subtree

    // Check specific entries can be retrieved
    let _loaded_root = loaded_backend.get(&root_id).await.unwrap();
    // Entry is a pure data structure - it shouldn't know about settings
    // Settings logic is handled by Transaction

    let _loaded_grandchild = loaded_backend.get(&grandchild_id).await.unwrap();
    // Entry is a pure data structure - it shouldn't know about settings
    // Settings logic is handled by Transaction

    let loaded_entry_with_subtree = loaded_backend.get(&entry_with_subtree_id).await.unwrap();
    assert_eq!(
        loaded_entry_with_subtree.data("subtree1").unwrap(),
        b"subtree_data"
    );

    // Check tips match
    let orig_tips = backend.snapshot(&root_id).await.unwrap().into_tips();
    let loaded_tips = loaded_backend.snapshot(&root_id).await.unwrap().into_tips();
    assert_eq!(orig_tips.len(), loaded_tips.len());

    // Should have 3 tips (grandchild, entry_with_subtree, and child2)
    assert_eq!(loaded_tips.len(), 3);
    assert!(loaded_tips.contains(&grandchild_id));
    assert!(loaded_tips.contains(&entry_with_subtree_id));
    assert!(loaded_tips.contains(&child2_id));
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // file I/O not available with Miri isolation enabled
async fn test_load_wrong_version_fails() {
    let temp_dir = TempDir::new().unwrap();
    let path = temp_dir.path().join("wrong_version.json");
    let backend = InMemory::new();
    backend
        .put_verified(Entry::root_builder().build().unwrap())
        .await
        .unwrap();
    let mut value = serde_json::to_value(&backend).unwrap();
    let next_version = value["_v"].as_u64().unwrap() + 1;
    for version in [1, next_version, 99] {
        value["_v"] = version.into();
        let original = serde_json::to_vec(&value).unwrap();
        fs::write(&path, &original).unwrap();
        let error = load_backend(&path).await.unwrap_err();
        let eidetica::Error::Backend(error) = error else {
            panic!("expected a backend deserialization error");
        };
        let eidetica::backend::BackendError::DeserializationFailed { source } = *error else {
            panic!("expected a persistence deserialization error");
        };
        assert!(
            source
                .to_string()
                .contains(&format!("unsupported persistence version {version}"))
        );
        assert_eq!(fs::read(&path).unwrap(), original);
    }
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // file I/O not available with Miri isolation enabled
async fn test_v0_migration_preserves_entries_and_instance_state_across_save() {
    use eidetica::{
        auth::crypto::PrivateKey,
        backend::{InstanceMetadata, VerificationStatus},
    };
    let backend = InMemory::new();
    let root = Entry::root_builder().build().unwrap();
    let parent = Entry::builder(root.id())
        .add_parent(root.id())
        .build()
        .unwrap();
    let child = Entry::builder(root.id())
        .add_parent(parent.id())
        .build()
        .unwrap();
    let failed = Entry::builder(root.id())
        .add_parent(root.id())
        .set_subtree_data("data", b"rejected")
        .build()
        .unwrap();
    backend.put_verified(root.clone()).await.unwrap();
    for entry in [&parent, &child, &failed] {
        backend.put(entry.clone()).await.unwrap();
    }
    backend
        .update_verification_status(&failed.id(), VerificationStatus::Failed)
        .await
        .unwrap();
    let signing_key = PrivateKey::generate();
    backend
        .set_instance_metadata(&InstanceMetadata {
            id: signing_key.public_key(),
            users_db: root.id(),
            databases_db: root.id(),
            sync_db: Some(root.id()),
        })
        .await
        .unwrap();

    let raw = backend.snapshot(&root.id()).await.unwrap();
    let mut legacy = serde_json::to_value(&backend).unwrap();
    legacy["instance_secrets"] = serde_json::json!({"signing_key": signing_key});
    legacy.as_object_mut().unwrap().remove("verified");
    for field in [
        "blobs",
        "blob_accessed",
        "blob_pins",
        "local_accounts",
        "non_failed",
    ] {
        legacy.as_object_mut().unwrap().remove(field);
    }
    legacy["verification_status"][child.id().to_string()] = "Verified".into();
    legacy["cache"] = serde_json::json!({"legacy": "disposable"});
    let directory = TempDir::new().unwrap();
    let path = directory.path().join("mainline.json");
    // Mainline files omitted _v; explicit 0 has the same compatibility path.
    for explicit_version in [false, true] {
        if explicit_version {
            legacy["_v"] = 0.into();
        } else {
            legacy.as_object_mut().unwrap().remove("_v");
        }
        let original = serde_json::to_vec(&legacy).unwrap();
        fs::write(&path, &original).unwrap();
        let loaded = load_backend(&path).await.unwrap();
        assert_eq!(
            fs::read(&path).unwrap(),
            original,
            "load must not rewrite the source"
        );
        assert_eq!(loaded.snapshot(&root.id()).await.unwrap(), raw);
        assert_eq!(
            loaded.verified_snapshot(&root.id()).await.unwrap().tips(),
            &[root.id()]
        );
        assert_eq!(
            loaded.get_verification_status(&child.id()).await.unwrap(),
            VerificationStatus::Unverified
        );
        assert_eq!(
            loaded.get_verification_status(&failed.id()).await.unwrap(),
            VerificationStatus::Failed
        );
        for entry in [&root, &parent, &child, &failed] {
            assert_eq!(
                loaded.get(&entry.id()).await.unwrap().to_dagcbor().unwrap(),
                entry.to_dagcbor().unwrap()
            );
        }
        save_backend(&loaded, &path).unwrap();
        let current: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(current["_v"], 5);
        for field in ["entries", "instance_metadata", "instance_secrets"] {
            assert_eq!(current[field], legacy[field], "preserve {field}");
        }
        assert!(current.get("cache").is_none());
        let reopened = load_backend(&path).await.unwrap();
        let reopened_value = serde_json::to_value(&reopened).unwrap();
        for field in [
            "_v",
            "entries",
            "verification_status",
            "instance_metadata",
            "instance_secrets",
        ] {
            assert_eq!(
                reopened_value[field], current[field],
                "reopen preserves {field}"
            );
        }
        // Tip caches contain HashSets: compare their canonical API snapshots,
        // not the incidental array ordering in serialized JSON.
        assert_eq!(reopened.snapshot(&root.id()).await.unwrap(), raw);
        for store in ["_root", "data"] {
            let expected = backend.store_snapshot(&root.id(), store).await.unwrap();
            assert_eq!(
                loaded.store_snapshot(&root.id(), store).await.unwrap(),
                expected
            );
            assert_eq!(
                reopened.store_snapshot(&root.id(), store).await.unwrap(),
                expected
            );
        }
        assert_eq!(
            reopened.verified_snapshot(&root.id()).await.unwrap().tips(),
            &[root.id()]
        );
    }
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // file I/O not available with Miri isolation enabled
async fn test_load_missing_version_defaults_to_v0() {
    let temp_dir = TempDir::new().unwrap();
    let path = temp_dir.path().join("missing_version.json");

    // Write JSON without version field - should default to v0
    {
        let mut file = fs::File::create(&path).unwrap();
        writeln!(
            file,
            r#"{{"entries":{{}},"verification_status":{{}},"tips":{{}}}}"#
        )
        .unwrap();
    }

    let result = load_backend(&path).await;
    assert!(
        result.is_ok(),
        "Should load file without version (defaults to v0): {:?}",
        result.err()
    );
}

// Test-only: store-and-promote helper (production `put` is Unverified-only).
use crate::helpers::TestVerify;

#[tokio::test]
async fn persisted_trust_reset_survives_restart_and_keeps_entries() {
    use eidetica::backend::VerificationStatus;
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("eidetica.json");
    let backend = InMemory::new();
    let root = Entry::root_builder().build().unwrap();
    let id = root.id();
    backend.put_verified(root.clone()).await.unwrap();
    backend.save_to_file(&path).unwrap();
    let loaded = InMemory::try_load_from_file(&path).await.unwrap().unwrap();
    loaded.reset_local_verification().await.unwrap();
    loaded.save_to_file(&path).unwrap();
    let reopened = InMemory::try_load_from_file(&path).await.unwrap().unwrap();
    assert_eq!(
        reopened.get_verification_status(&id).await.unwrap(),
        VerificationStatus::Unverified
    );
    assert_eq!(reopened.get(&id).await.unwrap(), root);
}

#[tokio::test]
async fn failed_persisted_reset_write_leaves_old_snapshot_retryable() {
    use eidetica::backend::VerificationStatus;
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("eidetica.json");
    let backend = InMemory::new();
    let entry = Entry::root_builder().build().unwrap();
    let id = entry.id();
    backend.put(entry.clone()).await.unwrap();
    backend
        .update_verification_status(&id, VerificationStatus::Failed)
        .await
        .unwrap();
    backend.save_to_file(&path).unwrap();
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp_path = std::path::PathBuf::from(tmp);
    fs::create_dir(&tmp_path).unwrap(); // force the atomic replacement to fail before rename
    let loaded = InMemory::try_load_from_file(&path).await.unwrap().unwrap();
    loaded.reset_local_verification().await.unwrap();
    assert!(loaded.save_to_file(&path).is_err());
    let old = InMemory::try_load_from_file(&path).await.unwrap().unwrap();
    assert_eq!(
        old.get_verification_status(&id).await.unwrap(),
        VerificationStatus::Failed
    );
    fs::remove_dir(&tmp_path).unwrap();
    old.reset_local_verification().await.unwrap();
    old.save_to_file(&path).unwrap();
    let reopened = InMemory::try_load_from_file(&path).await.unwrap().unwrap();
    assert_eq!(
        reopened.get_verification_status(&id).await.unwrap(),
        VerificationStatus::Unverified
    );
    assert_eq!(reopened.get(&id).await.unwrap(), entry);
}

#[cfg(all(unix, not(miri)))]
#[tokio::test]
async fn test_blob_snapshot_failed_flush_preserves_previous_file() {
    use eidetica::{Error, backend::BackendError};
    use rustix::process::{Resource, getrlimit, setrlimit};

    const CHILD_PATH: &str = "EIDETICA_TEST_SNAPSHOT_FILE_LIMIT_PATH";
    const CHILD_DONE: &str = "snapshot file-limit child observed EFBIG";
    if let Some(path) = std::env::var_os(CHILD_PATH) {
        let path = std::path::PathBuf::from(path);
        let backend = load_backend(&path).await.unwrap();
        let data = vec![31; 1024]; // Keep JSON below the buffer size but above the file limit.
        backend
            .put_blob(&ID::from_bytes(&data), data)
            .await
            .unwrap();
        // SAFETY: SIG_IGN is a valid disposition and only this test child changes it.
        assert_ne!(
            unsafe { libc::signal(libc::SIGXFSZ, libc::SIG_IGN) },
            libc::SIG_ERR
        );
        let mut limit = getrlimit(Resource::Fsize);
        limit.current = Some(1024);
        setrlimit(Resource::Fsize, limit).unwrap();
        let result = backend.save_to_file(&path);
        assert!(
            matches!(&result, Err(Error::Backend(error))
            if matches!(error.as_ref(), BackendError::FileIo { source }
                if source.raw_os_error() == Some(libc::EFBIG))),
            "{result:?}"
        );
        println!("{CHILD_DONE}");
        return;
    }

    let dir = TempDir::new().unwrap();
    let path = dir.path().join("snapshot.json");
    let backend = InMemory::new();
    let root = Entry::root_builder().build().unwrap();
    backend.put_verified(root.clone()).await.unwrap();
    backend.save_to_file(&path).unwrap();
    let original = fs::read(&path).unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "backend::save_load::test_blob_snapshot_failed_flush_preserves_previous_file",
            "--nocapture",
        ])
        .env(CHILD_PATH, &path)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.lines().any(|line| line == CHILD_DONE),
        "snapshot child did not observe the write failure: {}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(
        load_backend(&path)
            .await
            .unwrap()
            .all_roots()
            .await
            .unwrap(),
        [root.id()]
    );
    assert!(!path.with_extension("json.tmp").exists());
}

#[tokio::test]
#[cfg_attr(miri, ignore)] // file I/O not available with Miri isolation enabled
async fn test_in_memory_blobs_survive_save_and_load() {
    use eidetica::entry::ID;

    let temp_dir = TempDir::new().unwrap();
    let file_path = temp_dir.path().join("test_backend_blobs.json");

    let data = b"durable blob bytes that must persist".to_vec();
    let cid = ID::from_bytes(&data);

    // Store a blob, then snapshot the backend to disk.
    {
        let backend = Arc::new(InMemory::new());
        backend.put_blob(&cid, data.clone()).await.unwrap();
        save_backend(&backend, &file_path).unwrap();
    }

    // Reload: blobs are durable owned content, so they must round-trip
    // (unlike the recomputable CRDT cache, which is intentionally dropped).
    let loaded = load_backend(&file_path).await.unwrap();
    assert!(loaded.has_blob(&cid).await.unwrap(), "blob should persist");
    assert_eq!(
        loaded.get_blob(&cid).await.unwrap(),
        Some(data),
        "persisted blob bytes should match"
    );
}

#[tokio::test]
async fn test_blob_supported_v2_snapshot_reopen() {
    let backend = InMemory::new();
    let entry = Entry::root_builder().build().unwrap();
    backend.put_verified(entry.clone()).await.unwrap();
    let mut old = serde_json::to_value(&backend).unwrap();
    old["_v"] = 2.into();
    for field in ["blobs", "blob_accessed", "blob_pins", "non_failed"] {
        old.as_object_mut().unwrap().remove(field);
    }
    let restored: InMemory = serde_json::from_value(old).unwrap();
    assert_eq!(
        restored
            .verified_snapshot(&entry.id())
            .await
            .unwrap()
            .tips(),
        &[entry.id()]
    );
    let bytes = b"new snapshot blob".to_vec();
    let cid = ID::from_bytes(&bytes);
    restored.put_blob(&cid, bytes.clone()).await.unwrap();
    let current = serde_json::to_value(&restored).unwrap();
    assert_eq!(current["_v"], 5);
    let reopened: InMemory = serde_json::from_value(current).unwrap();
    assert_eq!(reopened.get_blob(&cid).await.unwrap(), Some(bytes));
    assert_eq!(
        reopened
            .verified_snapshot(&entry.id())
            .await
            .unwrap()
            .tips(),
        &[entry.id()]
    );
}

#[tokio::test]
async fn test_blob_mainline_v3_snapshot_preserves_native_credentials() {
    use eidetica::auth::crypto::PrivateKey;
    use eidetica::backend::{InstanceMetadata, VerificationStatus};
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("mainline-v3.json");
    let root = Entry::root_builder().build().unwrap();
    let id = root.id();
    let key = PrivateKey::generate();
    // Literal mainline JSON3 fields, independent of the new serializer. Native
    // records are opaque bytes here, just as they are to the storage layer.
    let fixture = serde_json::json!({
        "_v": 3,
        "entries": {id.to_string(): root},
        "verification_status": {id.to_string(): VerificationStatus::Verified},
        "instance_metadata": InstanceMetadata { id: key.public_key(), users_db: id.clone(), databases_db: id.clone(), sync_db: None },
        "instance_secrets": {"signing_key": key},
        "local_accounts": {"account-state:mainline": b"opaque mainline encrypted bundle".to_vec()},
        "tips": {},
        "verified": {}
    });
    let original = serde_json::to_vec(&fixture).unwrap();
    fs::write(&path, &original).unwrap();
    let loaded = InMemory::try_load_from_file(&path).await.unwrap().unwrap();
    assert_eq!(fs::read(&path).unwrap(), original);
    // No implicit repair of persisted empty retained tips in v3.
    assert!(loaded.verified_snapshot(&id).await.unwrap().is_empty());
    assert_eq!(
        loaded.get(&id).await.unwrap().to_dagcbor().unwrap(),
        root.to_dagcbor().unwrap()
    );
    loaded.clear_derived_store_state().await.unwrap();
    assert_eq!(
        loaded
            .local_account_record("account-state:mainline")
            .await
            .unwrap(),
        Some(b"opaque mainline encrypted bundle".to_vec())
    );
    let cid = ID::from_bytes(b"new blob after migration");
    loaded
        .put_blob(&cid, b"new blob after migration".to_vec())
        .await
        .unwrap();
    loaded.save_to_file(&path).unwrap();
    let current: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(current["_v"], 5);
    for field in [
        "entries",
        "verification_status",
        "instance_metadata",
        "instance_secrets",
        "local_accounts",
        "verified",
        "tips",
    ] {
        assert_eq!(
            current[field], fixture[field],
            "migration preserves {field}"
        );
    }
    let reopened = InMemory::try_load_from_file(&path).await.unwrap().unwrap();
    assert_eq!(
        reopened.get_blob(&cid).await.unwrap(),
        Some(b"new blob after migration".to_vec())
    );
    assert_eq!(
        reopened
            .local_account_record("account-state:mainline")
            .await
            .unwrap(),
        Some(b"opaque mainline encrypted bundle".to_vec())
    );
}

#[tokio::test]
async fn test_blob_experimental_v4_snapshot_refused_without_file_mutation() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("experimental-v4.json");
    let cid = ID::from_bytes(b"experimental bytes");
    let candidate = serde_json::json!({
        "_v": 4, "entries": {}, "verification_status": {},
        "instance_metadata": null, "instance_secrets": null,
        "tips": {}, "verified": {},
        "blobs": {cid.to_string(): b"experimental bytes".to_vec()},
        "blob_accessed": {cid.to_string(): 1234},
        "blob_pins": [["owner", "database", cid]]
    });
    let original = serde_json::to_vec(&candidate).unwrap();
    fs::write(&path, &original).unwrap();
    let error = InMemory::try_load_from_file(&path).await.unwrap_err();
    let eidetica::Error::Backend(error) = error else {
        panic!("expected backend error");
    };
    let eidetica::backend::BackendError::DeserializationFailed { source } = *error else {
        panic!("expected deserialization refusal");
    };
    assert!(
        source
            .to_string()
            .contains("unsupported experimental blob snapshot"),
        "{source}"
    );
    assert_eq!(fs::read(&path).unwrap(), original);
    assert!(!path.with_extension("json.tmp").exists());
    // Even an empty candidate field must not bypass the collision check; a
    // current-format file missing durable fields is corruption, not old data.
    for field in ["blobs", "blob_accessed", "blob_pins"] {
        let empty = if field == "blob_pins" {
            serde_json::json!([])
        } else {
            serde_json::json!({})
        };
        let mut value = serde_json::json!({"_v": 3, "entries": {}, "local_accounts": {}});
        value[field] = empty;
        assert!(serde_json::from_value::<InMemory>(value).is_err());
    }
    assert!(
        serde_json::from_value::<InMemory>(serde_json::json!({"_v": 5, "entries": {}})).is_err()
    );
}
