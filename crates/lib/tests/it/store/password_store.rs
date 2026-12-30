//! Password Store integration tests
//!
//! Tests for PasswordStore functionality including core operations,
//! encryption/decryption, DocStore integration, and Table integration.

use eidetica::{
    Clock, HeightStrategy, Registered, Snapshot, Store, SystemClock,
    crdt::{Doc, doc::Value},
    store::{DocStore, PasswordStore, Table},
};
use serde::{Deserialize, Serialize};

use super::helpers::*;
use crate::helpers::*;

// ============================================================================
// Phase 1: Core Functionality Tests
// ============================================================================

#[tokio::test]
async fn test_password_store_initialize() {
    let (_instance, database) = setup_tree().await;

    let tx = database.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<DocStore>>("secrets")
        .await
        .unwrap();

    assert!(!encrypted.is_initialized());
    assert!(!encrypted.is_open());

    encrypted
        .initialize("my_password", Doc::new())
        .await
        .unwrap();

    assert!(encrypted.is_initialized());
    assert!(encrypted.is_open());

    tx.commit().await.unwrap();
}

#[tokio::test]
async fn test_password_store_open_with_correct_password() {
    let (_instance, database) = setup_tree().await;
    init_password_store_docstore(&database, "secrets", "my_password").await;

    let tx = database.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<DocStore>>("secrets")
        .await
        .unwrap();

    assert!(encrypted.is_initialized());
    assert!(!encrypted.is_open());

    encrypted.open("my_password").unwrap();

    assert!(encrypted.is_open());
}

#[tokio::test]
async fn test_password_store_open_with_wrong_password() {
    let (_instance, database) = setup_tree().await;
    init_password_store_docstore(&database, "secrets", "correct_password").await;

    let tx = database.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<DocStore>>("secrets")
        .await
        .unwrap();

    let result = encrypted.open("wrong_password");

    assert!(result.is_err());
    assert!(!encrypted.is_open());
}

#[tokio::test]
async fn test_password_store_operations_on_unopened_fail() {
    let (_instance, database) = setup_tree().await;
    init_password_store_docstore(&database, "secrets", "my_password").await;

    let tx = database.new_transaction().await.unwrap();
    let encrypted = tx
        .get_store::<PasswordStore<DocStore>>("secrets")
        .await
        .unwrap();

    assert!(encrypted.inner().await.is_err());
}

#[tokio::test]
async fn test_password_store_config_serialization() {
    let (_instance, database) = setup_tree().await;
    init_password_store_docstore(&database, "secrets", "my_password").await;

    let tx = database.new_transaction().await.unwrap();
    let index = tx.get_index().await.unwrap();

    let info = index.get_entry("secrets").await.unwrap();
    assert_eq!(info.type_id, PasswordStore::<DocStore>::type_id());

    // Config should be a non-empty Doc with field-level structure
    assert!(!info.config.is_empty());
    let config: eidetica::store::PasswordStoreConfig = info.config.try_into().unwrap();
    assert_eq!(config.encryption.algorithm, "aes-256-gcm");
    assert_eq!(config.encryption.kdf, "argon2id");
}

// ============================================================================
// Phase 2: Transparent Encryption Tests
// ============================================================================

#[tokio::test]
async fn test_password_store_encrypt_decrypt_roundtrip() {
    let (_instance, database) = setup_tree().await;
    create_password_docstore_with_data(
        &database,
        "secrets",
        "my_password",
        &[("key1", "secret value"), ("key2", "another secret")],
    )
    .await;

    assert_password_docstore_data(
        &database,
        "secrets",
        "my_password",
        &[("key1", "secret value"), ("key2", "another secret")],
    )
    .await;
}

#[tokio::test]
async fn test_password_store_data_is_encrypted_in_backend() {
    let (_instance, database) = setup_tree().await;

    let tx = database.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<DocStore>>("secrets")
        .await
        .unwrap();
    encrypted
        .initialize("my_password", Doc::new())
        .await
        .unwrap();

    let docstore = encrypted.inner().await.unwrap();
    docstore.set("secret_key", "THIS_IS_SECRET").await.unwrap();

    let entry_id = tx.commit().await.unwrap();

    let backend = database.backend().unwrap();
    let entry = backend.get(&entry_id).await.unwrap();
    let stored_data = entry.data("secrets").unwrap();

    // Stored data is raw ciphertext bytes; it must not contain plaintext.
    assert!(
        !stored_data
            .windows("THIS_IS_SECRET".len())
            .any(|w| w == b"THIS_IS_SECRET")
    );
    assert!(
        !stored_data
            .windows("secret_key".len())
            .any(|w| w == b"secret_key")
    );

    // Format is `nonce || ciphertext`; nonce alone is 12 bytes.
    assert!(
        stored_data.len() >= 12,
        "Encrypted data should have at least nonce (12 bytes)"
    );
}

#[tokio::test]
async fn test_password_store_cache_is_encrypted() {
    let (_instance, database) = setup_tree().await;

    // Create initial entry with data
    let _entry_id1 =
        create_password_docstore_with_data(&database, "secrets", "password", &[("key1", "value1")])
            .await;

    // Create second entry to build history (store already initialized, so use add_data)
    let entry_id2 =
        add_data_to_password_docstore(&database, "secrets", "password", &[("key2", "value2")])
            .await;

    // Force CRDT state computation which populates cache
    let tx = database.new_transaction().await.unwrap();
    let mut store = tx
        .get_store::<PasswordStore<DocStore>>("secrets")
        .await
        .unwrap();
    store.open("password").unwrap();
    let docstore = store.inner().await.unwrap();
    let _ = docstore.get("key1").await; // triggers state computation and caching

    // Check the derived projection holds encrypted data, not plaintext
    let backend = database.backend().unwrap();
    let request = eidetica::backend::StoreStateRequest {
        database: database.root_id().clone(),
        store: "secrets".to_string(),
        lifecycle: eidetica::backend::StoreStateLifecycle::Derived,
        scope: eidetica::backend::CacheScope::Shared,
        projection: eidetica::backend::ProjectionDescriptor {
            name: "eidetica/opaque".to_string(),
            version: 0,
        },
        source_key: Snapshot::from([entry_id2]).store_cache_key_bytes(),
    };
    let view = backend
        .resolve_store_state(&request)
        .await
        .unwrap()
        .expect("reading an encrypted store must publish its derived projection");
    if let Some(cached) = backend.store_state_record_get(&view, &[0]).await.unwrap() {
        // The projection holds raw ciphertext bytes; no plaintext should leak.
        let contains_bytes = |needle: &[u8]| cached.windows(needle.len()).any(|w| w == needle);
        assert!(
            !contains_bytes(b"value1"),
            "Cache should not contain plaintext 'value1'"
        );
        assert!(
            !contains_bytes(b"value2"),
            "Cache should not contain plaintext 'value2'"
        );
        assert!(
            !contains_bytes(b"key1"),
            "Cache should not contain plaintext 'key1'"
        );

        // Ciphertext is `nonce || encrypted`; nonce alone is 12 bytes.
        assert!(
            cached.len() >= 12,
            "Cached ciphertext should have at least nonce (12 bytes)"
        );
    }
}

#[tokio::test]
async fn test_password_store_nonce_uniqueness() {
    let (_instance, database) = setup_tree().await;

    let entry_id1 = create_password_docstore_with_data(
        &database,
        "secrets1",
        "password",
        &[("key", "same_value")],
    )
    .await;
    let entry_id2 = create_password_docstore_with_data(
        &database,
        "secrets2",
        "password",
        &[("key", "same_value")],
    )
    .await;

    let backend = database.backend().unwrap();
    let entry1 = backend.get(&entry_id1).await.unwrap();
    let entry2 = backend.get(&entry_id2).await.unwrap();

    // Encrypted data is stored as raw bytes: `nonce || ciphertext`.
    let bytes1 = entry1.data("secrets1").unwrap();
    let bytes2 = entry2.data("secrets2").unwrap();

    // First 12 bytes are the nonce.
    let nonce1 = &bytes1[..12];
    let nonce2 = &bytes2[..12];
    let ciphertext1 = &bytes1[12..];
    let ciphertext2 = &bytes2[12..];

    assert_ne!(nonce1, nonce2);
    assert_ne!(ciphertext1, ciphertext2);
}

#[tokio::test]
async fn test_password_store_empty_data() {
    let (_instance, database) = setup_tree().await;
    init_password_store_docstore(&database, "empty", "password").await;

    let tx = database.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<DocStore>>("empty")
        .await
        .unwrap();
    encrypted.open("password").unwrap();

    let docstore = encrypted.inner().await.unwrap();
    let all = docstore.get_all().await.unwrap();
    assert!(all.is_empty());
}

#[tokio::test]
async fn test_password_store_multiple_operations() {
    let (_instance, database) = setup_tree().await;
    create_password_docstore_with_data(&database, "secrets", "password", &[("key1", "value1")])
        .await;
    add_data_to_password_docstore(
        &database,
        "secrets",
        "password",
        &[("key2", "value2"), ("key1", "updated")],
    )
    .await;

    assert_password_docstore_data(
        &database,
        "secrets",
        "password",
        &[("key1", "updated"), ("key2", "value2")],
    )
    .await;
}

// ============================================================================
// Phase 3: DocStore Integration Tests
// ============================================================================

#[tokio::test]
async fn test_password_store_docstore_basic_operations() {
    let (_instance, database) = setup_tree().await;

    let tx = database.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<DocStore>>("docs")
        .await
        .unwrap();
    encrypted.initialize("pass", Doc::new()).await.unwrap();

    let docstore = encrypted.inner().await.unwrap();
    docstore.set("name", "Alice").await.unwrap();
    docstore.set("age", 30).await.unwrap();
    docstore.set("active", true).await.unwrap();
    tx.commit().await.unwrap();

    let tx2 = database.new_transaction().await.unwrap();
    let encrypted2 = open_password_store(&tx2, "docs", "pass").await;
    let docstore2 = encrypted2.inner().await.unwrap();

    assert_eq!(
        docstore2.get("name").await.unwrap().as_text(),
        Some("Alice")
    );
    assert_eq!(docstore2.get("age").await.unwrap().as_int(), Some(30));
    assert_eq!(docstore2.get("active").await.unwrap().as_bool(), Some(true));
}

#[tokio::test]
async fn test_password_store_docstore_nested_values() {
    let (_instance, database) = setup_tree().await;

    let tx = database.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<DocStore>>("nested")
        .await
        .unwrap();
    encrypted.initialize("pass", Doc::new()).await.unwrap();

    let docstore = encrypted.inner().await.unwrap();

    let mut inner = Doc::new();
    inner.set("city", "Portland");
    inner.set("zip", Value::Int(97201));
    docstore.set("address", Value::Doc(inner)).await.unwrap();
    tx.commit().await.unwrap();

    let tx2 = database.new_transaction().await.unwrap();
    let encrypted2 = open_password_store(&tx2, "nested", "pass").await;
    let docstore2 = encrypted2.inner().await.unwrap();

    let address = docstore2.get("address").await.unwrap();
    let address_doc = address.as_doc().unwrap();

    assert_eq!(address_doc.get("city").unwrap().as_text(), Some("Portland"));
    assert_eq!(address_doc.get("zip").unwrap().as_int(), Some(97201));
}

#[tokio::test]
async fn test_password_store_docstore_delete() {
    let (_instance, database) = setup_tree().await;
    create_password_docstore_with_data(
        &database,
        "docs",
        "pass",
        &[("keep", "value1"), ("delete", "value2")],
    )
    .await;

    let tx = database.new_transaction().await.unwrap();
    let encrypted = open_password_store(&tx, "docs", "pass").await;
    let docstore = encrypted.inner().await.unwrap();
    docstore.delete("delete").await.unwrap();
    tx.commit().await.unwrap();

    let tx2 = database.new_transaction().await.unwrap();
    let encrypted2 = open_password_store(&tx2, "docs", "pass").await;
    let docstore2 = encrypted2.inner().await.unwrap();

    assert!(docstore2.get("keep").await.is_ok());
    assert!(docstore2.get("delete").await.is_err());
}

// ============================================================================
// Phase 4: Table Integration Tests
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct PasswordTestRecord {
    name: String,
    value: i32,
}

#[tokio::test]
async fn test_password_table_uses_lazy_encrypted_record_cache() {
    let (instance, database, _key) = setup_tree_with_user_key_local().await;
    let tx = database.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<Table<PasswordTestRecord>>>("lazy_records")
        .await
        .unwrap();
    encrypted.initialize("pass", Doc::new()).await.unwrap();
    let table = encrypted.inner().await.unwrap();
    for (key, value) in [("a", 1), ("b", 2)] {
        table
            .set(
                key,
                PasswordTestRecord {
                    name: key.to_string(),
                    value,
                },
            )
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();

    let engine = instance.backend().local_engine().unwrap();
    let memory = engine
        .as_any()
        .downcast_ref::<eidetica::backend::database::InMemory>()
        .unwrap();
    let tx = database.new_transaction().await.unwrap();
    let before_load = memory.store_state_read_counts();
    let mut encrypted = tx
        .get_store::<PasswordStore<Table<PasswordTestRecord>>>("lazy_records")
        .await
        .unwrap();
    encrypted.open("pass").unwrap();
    let table = encrypted.inner().await.unwrap();
    let after_load = memory.store_state_read_counts();
    assert_eq!(after_load.1, before_load.1);

    assert_eq!(table.get("a").await.unwrap().value, 1);
    assert_eq!(
        memory.store_state_record_count(database.root_id(), "lazy_records"),
        2
    );
    let after_get = memory.store_state_read_counts();
    assert_eq!(after_get, (after_load.0 + 1, after_load.1));

    assert_eq!(table.scan_page(None, 1).await.unwrap().rows.len(), 1);
    let after_scan = memory.store_state_read_counts();
    assert_eq!(after_scan.0, after_get.0);
    assert!(after_scan.1 > after_get.1);
    assert!(after_scan.1 <= after_get.1 + 4);

    assert_eq!(
        PasswordStore::<Table<PasswordTestRecord>>::state_model()
            .descriptor()
            .name,
        "eidetica/password/eidetica/table/rows"
    );
    let records = memory
        .store_state_records(database.root_id(), "lazy_records")
        .unwrap();
    assert_eq!(records.len(), 2);
    for (physical_key, ciphertext) in records {
        let ciphertext = ciphertext.unwrap();
        assert_eq!(physical_key.len(), 32);
        assert_ne!(physical_key.as_slice(), b"a");
        assert_ne!(physical_key.as_slice(), b"b");
        for plaintext in [b"\"name\":\"a\"".as_slice(), b"\"name\":\"b\""] {
            assert!(
                !ciphertext
                    .windows(plaintext.len())
                    .any(|bytes| bytes == plaintext)
            );
        }
    }
}

#[tokio::test]
async fn test_password_table_staged_parent_child_conflicts() {
    let (_instance, database) = setup_tree().await;
    let tx = database.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<Table<PasswordTestRecord>>>("path_records")
        .await
        .unwrap();
    encrypted.initialize("pass", Doc::new()).await.unwrap();
    let table = encrypted.inner().await.unwrap();
    table
        .set(
            "a.b",
            PasswordTestRecord {
                name: "child".to_string(),
                value: 1,
            },
        )
        .await
        .unwrap();
    table
        .set(
            "a",
            PasswordTestRecord {
                name: "parent".to_string(),
                value: 2,
            },
        )
        .await
        .unwrap();
    assert!(table.get("a.b").await.is_err());
    assert_eq!(table.get("a").await.unwrap().value, 2);
    tx.commit().await.unwrap();

    let tx = database.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<Table<PasswordTestRecord>>>("path_records")
        .await
        .unwrap();
    encrypted.open("pass").unwrap();
    let table = encrypted.inner().await.unwrap();
    assert!(table.get("a.b").await.is_err());
    assert_eq!(table.get("a").await.unwrap().value, 2);
}

#[tokio::test]
async fn test_password_table_scan_is_deterministic_in_physical_key_order() {
    let ctx = TestContext::new().with_database().await;
    let database = ctx.database();
    let tx = database.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<Table<PasswordTestRecord>>>("scan_records")
        .await
        .unwrap();
    encrypted.initialize("pass", Doc::new()).await.unwrap();
    let table = encrypted.inner().await.unwrap();
    for (key, value) in [("logical-c", 3), ("logical-a", 1), ("logical-b", 2)] {
        table
            .set(
                key,
                PasswordTestRecord {
                    name: key.to_string(),
                    value,
                },
            )
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();

    async fn scan(database: &eidetica::Database) -> Vec<String> {
        let tx = database.new_transaction().await.unwrap();
        let mut encrypted = tx
            .get_store::<PasswordStore<Table<PasswordTestRecord>>>("scan_records")
            .await
            .unwrap();
        encrypted.open("pass").unwrap();
        let table = encrypted.inner().await.unwrap();
        let mut cursor = None;
        let mut keys = Vec::new();
        loop {
            let page = table.scan_page(cursor.as_ref(), 1).await.unwrap();
            keys.extend(page.rows.into_iter().map(|(key, _)| key));
            let Some(next) = page.next else {
                return keys;
            };
            cursor = Some(next);
        }
    }

    let first = scan(database).await;
    assert_eq!(first.len(), 3);
    assert_eq!(scan(database).await, first);
}

#[tokio::test]
async fn test_password_table_scan_merges_staged_puts_and_deletes() {
    let ctx = TestContext::new().with_database().await;
    let database = ctx.database();
    let tx = database.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<Table<PasswordTestRecord>>>("overlay_records")
        .await
        .unwrap();
    encrypted.initialize("pass", Doc::new()).await.unwrap();
    let table = encrypted.inner().await.unwrap();
    for (key, value) in [("delete", 1), ("update", 2)] {
        table
            .set(
                key,
                PasswordTestRecord {
                    name: key.to_string(),
                    value,
                },
            )
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();

    let tx = database.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<Table<PasswordTestRecord>>>("overlay_records")
        .await
        .unwrap();
    encrypted.open("pass").unwrap();
    let table = encrypted.inner().await.unwrap();
    assert!(table.delete("delete").await.unwrap());
    table
        .set(
            "update",
            PasswordTestRecord {
                name: "updated".to_string(),
                value: 3,
            },
        )
        .await
        .unwrap();
    table
        .set(
            "insert",
            PasswordTestRecord {
                name: "inserted".to_string(),
                value: 4,
            },
        )
        .await
        .unwrap();

    let mut cursor = None;
    let mut rows = Vec::new();
    loop {
        let page = table.scan_page(cursor.as_ref(), 1).await.unwrap();
        rows.extend(page.rows);
        let Some(next) = page.next else {
            break;
        };
        cursor = Some(next);
    }
    rows.sort_by(|left, right| left.0.cmp(&right.0));
    assert_eq!(
        rows,
        [
            (
                "insert".to_string(),
                PasswordTestRecord {
                    name: "inserted".to_string(),
                    value: 4,
                },
            ),
            (
                "update".to_string(),
                PasswordTestRecord {
                    name: "updated".to_string(),
                    value: 3,
                },
            ),
        ]
    );
}

#[tokio::test]
async fn test_password_store_table_basic_operations() {
    let (_instance, database) = setup_tree().await;

    let tx = database.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<Table<PasswordTestRecord>>>("records")
        .await
        .unwrap();
    encrypted.initialize("pass", Doc::new()).await.unwrap();

    let table = encrypted.inner().await.unwrap();
    let id1 = table
        .insert(PasswordTestRecord {
            name: "Alice".to_string(),
            value: 42,
        })
        .await
        .unwrap();
    let id2 = table
        .insert(PasswordTestRecord {
            name: "Bob".to_string(),
            value: 99,
        })
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let tx2 = database.new_transaction().await.unwrap();
    let mut encrypted2 = tx2
        .get_store::<PasswordStore<Table<PasswordTestRecord>>>("records")
        .await
        .unwrap();
    encrypted2.open("pass").unwrap();
    let table2 = encrypted2.inner().await.unwrap();

    let record1 = table2.get(&id1).await.unwrap();
    let record2 = table2.get(&id2).await.unwrap();

    assert_eq!(record1.name, "Alice");
    assert_eq!(record1.value, 42);
    assert_eq!(record2.name, "Bob");
    assert_eq!(record2.value, 99);
}

#[tokio::test]
async fn test_password_store_table_update() {
    let (_instance, database) = setup_tree().await;

    // Create and insert
    let tx1 = database.new_transaction().await.unwrap();
    let mut encrypted1 = tx1
        .get_store::<PasswordStore<Table<PasswordTestRecord>>>("records")
        .await
        .unwrap();
    encrypted1.initialize("pass", Doc::new()).await.unwrap();
    let table1 = encrypted1.inner().await.unwrap();
    let id = table1
        .insert(PasswordTestRecord {
            name: "Alice".to_string(),
            value: 42,
        })
        .await
        .unwrap();
    tx1.commit().await.unwrap();

    // Update
    let tx2 = database.new_transaction().await.unwrap();
    let mut encrypted2 = tx2
        .get_store::<PasswordStore<Table<PasswordTestRecord>>>("records")
        .await
        .unwrap();
    encrypted2.open("pass").unwrap();
    let table2 = encrypted2.inner().await.unwrap();
    table2
        .set(
            &id,
            PasswordTestRecord {
                name: "Alice Updated".to_string(),
                value: 100,
            },
        )
        .await
        .unwrap();
    tx2.commit().await.unwrap();

    // Verify
    let tx3 = database.new_transaction().await.unwrap();
    let mut encrypted3 = tx3
        .get_store::<PasswordStore<Table<PasswordTestRecord>>>("records")
        .await
        .unwrap();
    encrypted3.open("pass").unwrap();
    let table3 = encrypted3.inner().await.unwrap();

    let record = table3.get(&id).await.unwrap();
    assert_eq!(record.name, "Alice Updated");
    assert_eq!(record.value, 100);
}

#[tokio::test]
async fn test_password_store_table_delete() {
    let (_instance, database) = setup_tree().await;

    // Create and insert
    let tx1 = database.new_transaction().await.unwrap();
    let mut encrypted1 = tx1
        .get_store::<PasswordStore<Table<PasswordTestRecord>>>("records")
        .await
        .unwrap();
    encrypted1.initialize("pass", Doc::new()).await.unwrap();
    let table1 = encrypted1.inner().await.unwrap();
    let id = table1
        .insert(PasswordTestRecord {
            name: "Delete Me".to_string(),
            value: 42,
        })
        .await
        .unwrap();
    tx1.commit().await.unwrap();

    // Delete
    let tx2 = database.new_transaction().await.unwrap();
    let mut encrypted2 = tx2
        .get_store::<PasswordStore<Table<PasswordTestRecord>>>("records")
        .await
        .unwrap();
    encrypted2.open("pass").unwrap();
    let table2 = encrypted2.inner().await.unwrap();
    assert!(table2.delete(&id).await.unwrap());
    tx2.commit().await.unwrap();

    // Verify deleted
    let tx3 = database.new_transaction().await.unwrap();
    let mut encrypted3 = tx3
        .get_store::<PasswordStore<Table<PasswordTestRecord>>>("records")
        .await
        .unwrap();
    encrypted3.open("pass").unwrap();
    let table3 = encrypted3.inner().await.unwrap();
    assert!(table3.get(&id).await.is_err());
}

// ============================================================================
// Phase 5: Error Handling and Edge Cases Tests
// ============================================================================

#[tokio::test]
async fn test_password_store_data_decryption_failure() {
    let (_instance, database) = setup_tree().await;
    create_password_docstore_with_data(
        &database,
        "secrets",
        "correct_password",
        &[("secret", "confidential")],
    )
    .await;

    // Verify correct password works
    assert_password_docstore_data(
        &database,
        "secrets",
        "correct_password",
        &[("secret", "confidential")],
    )
    .await;

    // Wrong password should fail
    let tx = database.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<DocStore>>("secrets")
        .await
        .unwrap();
    let result = encrypted.open("wrong_password");

    assert!(result.is_err());
    if let Err(e) = result {
        assert!(e.is_store_error(), "Expected store error, got: {e}");
    }
}

#[tokio::test]
async fn test_password_store_invalid_salt_config() {
    let (_instance, database) = setup_tree().await;
    set_invalid_password_store_config(&database, "bad_salt", invalid_configs::invalid_salt()).await;

    let tx = database.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<DocStore>>("bad_salt")
        .await
        .unwrap();
    let result = encrypted.open("password");

    assert!(result.is_err());
    if let Err(e) = result {
        assert!(
            e.is_store_error(),
            "Expected store error for invalid salt, got: {e}"
        );
    }
}

#[tokio::test]
async fn test_password_store_invalid_nonce_config() {
    let (_instance, database) = setup_tree().await;
    set_invalid_password_store_config(
        &database,
        "bad_nonce",
        invalid_configs::invalid_nonce_length(),
    )
    .await;

    let tx = database.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<DocStore>>("bad_nonce")
        .await
        .unwrap();
    let result = encrypted.open("password");

    assert!(result.is_err());
}

#[tokio::test]
async fn test_password_store_invalid_wrapped_config() {
    let (_instance, database) = setup_tree().await;
    set_invalid_password_store_config(
        &database,
        "bad_wrapped",
        invalid_configs::corrupted_ciphertext(),
    )
    .await;

    let tx = database.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<DocStore>>("bad_wrapped")
        .await
        .unwrap();
    let result = encrypted.open("password");

    assert!(result.is_err());
    if let Err(e) = result {
        assert!(
            e.is_store_error(),
            "Expected store error for invalid wrapped_config, got: {e}"
        );
    }
}

#[tokio::test]
async fn test_password_store_unsupported_algorithm() {
    let (_instance, database) = setup_tree().await;
    set_invalid_password_store_config(
        &database,
        "bad_algo",
        invalid_configs::unsupported_algorithm(),
    )
    .await;

    let tx = database.new_transaction().await.unwrap();
    let result = tx.get_store::<PasswordStore<DocStore>>("bad_algo").await;

    assert!(result.is_err());
    if let Err(e) = result {
        assert!(
            e.is_store_error(),
            "Expected store error for unsupported algorithm, got: {e}"
        );
    }
}

#[tokio::test]
async fn test_password_store_unsupported_kdf() {
    let (_instance, database) = setup_tree().await;
    set_invalid_password_store_config(&database, "bad_kdf", invalid_configs::unsupported_kdf())
        .await;

    let tx = database.new_transaction().await.unwrap();
    let result = tx.get_store::<PasswordStore<DocStore>>("bad_kdf").await;

    assert!(result.is_err());
    if let Err(e) = result {
        assert!(
            e.is_store_error(),
            "Expected store error for unsupported KDF, got: {e}"
        );
    }
}

#[tokio::test]
async fn test_password_store_malformed_config_json() {
    let (_instance, database) = setup_tree().await;
    set_invalid_password_store_config(&database, "bad_json", invalid_configs::malformed()).await;

    let tx = database.new_transaction().await.unwrap();
    let result = tx.get_store::<PasswordStore<DocStore>>("bad_json").await;

    assert!(result.is_err());
    if let Err(e) = result {
        assert!(
            e.is_store_serialization_error(),
            "Expected store serialization error for malformed config, got: {e}"
        );
    }
}

#[tokio::test]
async fn test_password_store_open_already_open_fails() {
    let (_instance, database) = setup_tree().await;

    let tx = database.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<DocStore>>("secrets")
        .await
        .unwrap();
    let mut wrapped_config = Doc::new();
    wrapped_config.set("title", "Test");
    encrypted
        .initialize("password123", wrapped_config)
        .await
        .unwrap();

    assert!(encrypted.is_open());

    // Re-opening should fail
    let result = encrypted.open("password123");
    assert!(result.is_err());

    // Should still be open and usable
    assert!(encrypted.is_open());
    assert!(encrypted.inner().await.is_ok());
}

#[tokio::test]
async fn test_password_store_initialize_already_initialized_fails() {
    let (_instance, database) = setup_tree().await;
    init_password_store_docstore(&database, "secrets", "password").await;

    let tx = database.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<DocStore>>("secrets")
        .await
        .unwrap();

    assert!(encrypted.is_initialized());
    assert!(!encrypted.is_open());

    let result = encrypted.initialize("new_password", Doc::new()).await;
    assert!(result.is_err());
}

#[tokio::test]
async fn test_password_store_open_uninitialized_fails() {
    let (_instance, database) = setup_tree().await;

    let tx = database.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<DocStore>>("secrets")
        .await
        .unwrap();

    assert!(!encrypted.is_initialized());

    let result = encrypted.open("password");
    assert!(result.is_err());
    assert!(encrypted.needs_rehash().is_err());
    assert!(encrypted.upgrade_kdf().await.is_err());
}

// Build the old envelope independently: v0 fed the unpadded base64 *text* to
// Argon2, and its output directly encrypted Store metadata and Entry history.
fn legacy_password_config<S: Registered>(m: Option<u32>, t: Option<u32>, p: Option<u32>) -> Doc {
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
    use argon2::{Algorithm, Argon2, Params, Version};
    use eidetica::store::EncryptedFragment;

    let salt = "MDEyMzQ1Njc4OUFCQ0RFRg";
    let mut key = [0; 32];
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(m.unwrap_or(19456), t.unwrap_or(2), p.unwrap_or(1), Some(32)).unwrap(),
    )
    .hash_password_into(b"legacy password", salt.as_bytes(), &mut key)
    .unwrap();
    let metadata = serde_json::to_vec(&serde_json::json!({
        "type": S::type_id(), "config": Doc::new()
    }))
    .unwrap();
    let nonce = [7; 12];
    let ciphertext = Aes256Gcm::new_from_slice(&key)
        .unwrap()
        .encrypt(Nonce::from_slice(&nonce), metadata.as_slice())
        .unwrap();
    let mut encryption = Doc::new();
    encryption.set("algorithm", "aes-256-gcm");
    encryption.set("kdf", "argon2id");
    encryption.set("version", "v0");
    encryption.set("salt", salt);
    for (name, value) in [
        ("argon2_m_cost", m),
        ("argon2_t_cost", t),
        ("argon2_p_cost", p),
    ] {
        if let Some(value) = value {
            encryption.set(name, value);
        }
    }
    let mut config = Doc::atomic();
    config.set("encryption", encryption);
    config.set(
        "wrapped_config",
        Doc::from(EncryptedFragment {
            ciphertext,
            nonce: nonce.to_vec(),
        }),
    );
    config
}

#[tokio::test]
async fn test_password_store_legacy_text_salt_and_missing_costs() {
    let (_instance, database) = setup_tree().await;
    for (name, costs) in [
        ("legacy_defaults", (None, None, None)),
        ("legacy_explicit", (Some(8), Some(1), Some(1))),
    ] {
        let config = legacy_password_config::<DocStore>(costs.0, costs.1, costs.2);
        install_legacy_password_config(&database, name, config).await;
        let tx = database.new_transaction().await.unwrap();
        let mut encrypted = tx.get_store::<PasswordStore<DocStore>>(name).await.unwrap();
        assert!(encrypted.open("wrong password").is_err());
        encrypted.open("legacy password").unwrap();
        encrypted
            .inner()
            .await
            .unwrap()
            .set("key", "legacy value")
            .await
            .unwrap();
        tx.commit().await.unwrap();
        assert_password_docstore_data(
            &database,
            name,
            "legacy password",
            &[("key", "legacy value")],
        )
        .await;
    }
}

#[tokio::test]
async fn test_password_store_rejects_excessive_kdf_iterations() {
    let (_instance, database) = setup_tree().await;
    // Tiny memory makes the unbounded old path cheap to exercise, but its valid
    // ciphertext proves rejection is the work ceiling, not a wrong password.
    let config = legacy_password_config::<DocStore>(Some(8), Some(11), Some(1));
    install_legacy_password_config(&database, "expensive", config).await;
    let tx = database.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<DocStore>>("expensive")
        .await
        .unwrap();
    let error = encrypted.open("legacy password").unwrap_err();
    assert!(error.to_string().contains("work ceiling"), "{error}");
    assert!(!encrypted.is_open());
}

async fn install_legacy_password_config(database: &eidetica::Database, name: &str, config: Doc) {
    let tx = database.new_transaction().await.unwrap();
    tx.get_index()
        .await
        .unwrap()
        .set_entry(name, "encrypted:password:v0", config)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn test_password_store_kdf_upgrade_preserves_history() {
    // Use the system clock on every backend and own the service-side cache.
    let (fixture, database) = super::structured::setup_tree().await;
    let legacy = legacy_password_config::<DocStore>(None, None, None);
    install_legacy_password_config(&database, "upgrade", legacy.clone()).await;
    let tx = database.new_transaction().await.unwrap();
    let mut store = tx
        .get_store::<PasswordStore<DocStore>>("upgrade")
        .await
        .unwrap();
    assert!(store.needs_rehash().is_err());
    assert!(store.upgrade_kdf().await.is_err());
    assert!(store.open("wrong password").is_err());
    assert!(store.needs_rehash().is_err());
    store.open("legacy password").unwrap();
    assert!(store.needs_rehash().unwrap());
    // Authentication and ordinary writes do not silently change the envelope.
    assert_eq!(store.get_config().await.unwrap(), legacy);
    store
        .inner()
        .await
        .unwrap()
        .set("before", "old history")
        .await
        .unwrap();
    let old_entry_id = tx.commit().await.unwrap();
    let old_entry = database
        .backend()
        .unwrap()
        .get(&old_entry_id)
        .await
        .unwrap();
    let snapshot = database.snapshot().await.unwrap();

    // An uncommitted upgrade must leave the persisted legacy envelope alone.
    {
        let tx = database.new_transaction().await.unwrap();
        let mut store = tx
            .get_store::<PasswordStore<DocStore>>("upgrade")
            .await
            .unwrap();
        store.open("legacy password").unwrap();
        assert!(store.upgrade_kdf().await.unwrap());
        assert!(!store.needs_rehash().unwrap());
    }
    let tx = database.new_transaction().await.unwrap();
    let mut store = tx
        .get_store::<PasswordStore<DocStore>>("upgrade")
        .await
        .unwrap();
    assert_eq!(store.get_config().await.unwrap(), legacy);
    store.open("legacy password").unwrap();
    let inner = store.inner().await.unwrap();
    assert_eq!(
        inner.get("before").await.unwrap().as_text(),
        Some("old history")
    );
    inner.set("staged", "before upgrade").await.unwrap();
    let mut stale = tx
        .get_store::<PasswordStore<DocStore>>("upgrade")
        .await
        .unwrap();
    stale.open("legacy password").unwrap();
    let strategy = Some(HeightStrategy::Timestamp);
    store.set_height_strategy(strategy).await.unwrap();
    assert_eq!(store.get_height_strategy().await.unwrap(), strategy);
    assert!(store.upgrade_kdf().await.unwrap());
    assert!(!store.needs_rehash().unwrap());
    let config_after = store.get_config().await.unwrap();
    let parsed: eidetica::store::PasswordStoreConfig = config_after.clone().try_into().unwrap();
    assert_eq!(parsed.encryption.version, "v1");
    assert_eq!(parsed.encryption.salt_encoding.as_deref(), Some("raw"));
    assert!(parsed.wrapped_key.is_some());
    let old_config: eidetica::store::PasswordStoreConfig = legacy.try_into().unwrap();
    assert_eq!(parsed.wrapped_config, old_config.wrapped_config);
    assert!(!store.upgrade_kdf().await.unwrap());
    assert_eq!(store.get_config().await.unwrap(), config_after);
    assert!(stale.needs_rehash().unwrap());
    let error = stale.upgrade_kdf().await.unwrap_err();
    assert!(error.to_string().contains("reopen"), "{error}");
    assert_eq!(store.get_config().await.unwrap(), config_after);
    assert_eq!(store.get_height_strategy().await.unwrap(), strategy);
    inner.set("after", "new history").await.unwrap();
    let before = SystemClock.now_millis();
    let upgraded = tx.commit().await.unwrap();
    let after = SystemClock.now_millis();
    let entry = database.get_entry(&upgraded).await.unwrap();
    assert_eq!(entry.height(), old_entry.height() + 1);
    assert!((before..=after).contains(&entry.subtree_height("upgrade").unwrap()));
    assert_eq!(
        database
            .backend()
            .unwrap()
            .get(&old_entry_id)
            .await
            .unwrap(),
        old_entry
    );

    fixture
        .source
        .backend()
        .clear_derived_store_state()
        .await
        .unwrap();
    assert_password_docstore_data(
        &database,
        "upgrade",
        "legacy password",
        &[
            ("before", "old history"),
            ("staged", "before upgrade"),
            ("after", "new history"),
        ],
    )
    .await;
    let tx = database.new_transaction().await.unwrap();
    let mut store = tx
        .get_store::<PasswordStore<DocStore>>("upgrade")
        .await
        .unwrap();
    assert!(store.open("wrong password").is_err());
    store.open("legacy password").unwrap();
    assert!(!store.needs_rehash().unwrap());
    assert_eq!(store.get_config().await.unwrap(), config_after);
    assert_eq!(store.get_height_strategy().await.unwrap(), strategy);
    assert_eq!(
        tx.get_index()
            .await
            .unwrap()
            .get_entry("upgrade")
            .await
            .unwrap()
            .type_id,
        "encrypted:password:v1"
    );

    // Historical snapshots still use the old text-salt envelope.
    let tx = database.new_transaction_at(&snapshot).await.unwrap();
    let mut old = tx
        .get_store::<PasswordStore<DocStore>>("upgrade")
        .await
        .unwrap();
    old.open("legacy password").unwrap();
    assert!(old.needs_rehash().unwrap());
    assert_eq!(
        old.inner()
            .await
            .unwrap()
            .get("before")
            .await
            .unwrap()
            .as_text(),
        Some("old history")
    );
}

#[tokio::test]
async fn test_password_store_new_envelope_uses_raw_salt() {
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce, aead::Aead};
    use argon2::{Algorithm, Argon2, Params, Version, password_hash::SaltString};
    use eidetica::store::PasswordStoreConfig;

    // Independent of the Store's derivation and unwrap code, so a matching
    // writer and reader bug cannot make this test pass.
    fn unwrap_data_key(config: &PasswordStoreConfig, raw_salt: &[u8]) -> Vec<u8> {
        let e = &config.encryption;
        assert_eq!(e.version, "v1");
        assert_eq!(e.salt_encoding.as_deref(), Some("raw"));
        assert_eq!(raw_salt.len(), 16);
        let mut wrapping_key = [0; 32];
        Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(
                e.argon2_m_cost.unwrap(),
                e.argon2_t_cost.unwrap(),
                e.argon2_p_cost.unwrap(),
                Some(32),
            )
            .unwrap(),
        )
        .hash_password_into(b"password", raw_salt, &mut wrapping_key)
        .unwrap();
        let wrapped_key = config.wrapped_key.as_ref().unwrap();
        let data_key = Aes256Gcm::new_from_slice(&wrapping_key)
            .unwrap()
            .decrypt(
                Nonce::from_slice(&wrapped_key.nonce),
                wrapped_key.ciphertext.as_slice(),
            )
            .unwrap();
        assert_eq!(data_key.len(), 32);
        assert!(
            data_key != wrapping_key,
            "data key must differ from wrapping key"
        );
        data_key
    }

    let (_instance, database) = setup_tree().await;
    let tx = database.new_transaction().await.unwrap();
    let mut store = tx
        .get_store::<PasswordStore<DocStore>>("new")
        .await
        .unwrap();
    store.initialize("password", Doc::new()).await.unwrap();
    assert!(!store.needs_rehash().unwrap());
    assert!(!store.upgrade_kdf().await.unwrap());
    let config: PasswordStoreConfig = store.get_config().await.unwrap().try_into().unwrap();
    let salt = SaltString::from_b64(&config.encryption.salt).unwrap();
    let mut buffer = [0; 64];
    let salt = salt.decode_b64(&mut buffer).unwrap();
    let data_key = unwrap_data_key(&config, salt);
    let wrapped_key = config.wrapped_key.as_ref().unwrap();
    let metadata = Aes256Gcm::new_from_slice(&data_key)
        .unwrap()
        .decrypt(
            Nonce::from_slice(&config.wrapped_config.nonce),
            config.wrapped_config.ciphertext.as_slice(),
        )
        .unwrap();
    let metadata: serde_json::Value = serde_json::from_slice(&metadata).unwrap();
    assert_eq!(metadata["type"], DocStore::type_id());
    let json = serde_json::to_string(&config).unwrap();
    let from_json: PasswordStoreConfig = serde_json::from_str(&json).unwrap();
    assert_eq!(Doc::from(from_json), Doc::from(config.clone()));
    let mut weak = config.clone();
    weak.encryption.argon2_m_cost = Some(8);
    weak.encryption.argon2_t_cost = Some(1);
    let mut weak_wrapping_key = [0; 32];
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(8, 1, 1, Some(32)).unwrap(),
    )
    .hash_password_into(b"password", salt, &mut weak_wrapping_key)
    .unwrap();
    weak.wrapped_key.as_mut().unwrap().ciphertext = Aes256Gcm::new_from_slice(&weak_wrapping_key)
        .unwrap()
        .encrypt(Nonce::from_slice(&wrapped_key.nonce), data_key.as_slice())
        .unwrap();
    store.set_config(weak.into()).await.unwrap();
    tx.commit().await.unwrap();
    let tx = database.new_transaction().await.unwrap();
    let mut store = tx
        .get_store::<PasswordStore<DocStore>>("new")
        .await
        .unwrap();
    store.open("password").unwrap();
    assert!(store.needs_rehash().unwrap());
    assert!(store.upgrade_kdf().await.unwrap());
    assert!(!store.needs_rehash().unwrap());
    tx.commit().await.unwrap();
    let tx = database.new_transaction().await.unwrap();
    let mut store = tx
        .get_store::<PasswordStore<DocStore>>("new")
        .await
        .unwrap();
    store.open("password").unwrap();
    assert!(!store.needs_rehash().unwrap());
    let upgraded: PasswordStoreConfig = store.get_config().await.unwrap().try_into().unwrap();
    let upgraded_salt = SaltString::from_b64(&upgraded.encryption.salt).unwrap();
    let mut upgraded_buffer = [0; 64];
    let upgraded_salt = upgraded_salt.decode_b64(&mut upgraded_buffer).unwrap();
    assert!(upgraded_salt != salt, "upgrade must use a fresh salt");
    assert!(
        unwrap_data_key(&upgraded, upgraded_salt) == data_key,
        "upgrade must preserve the data key"
    );
}

#[tokio::test]
async fn test_password_table_kdf_upgrade_keeps_cached_rows() {
    let (_instance, database, _key) = setup_tree_with_user_key_local().await;
    let legacy = legacy_password_config::<Table<PasswordTestRecord>>(Some(8), Some(1), Some(1));
    install_legacy_password_config(&database, "rows", legacy).await;
    let tx = database.new_transaction().await.unwrap();
    let mut store = tx
        .get_store::<PasswordStore<Table<PasswordTestRecord>>>("rows")
        .await
        .unwrap();
    store.open("legacy password").unwrap();
    store
        .inner()
        .await
        .unwrap()
        .set(
            "row",
            PasswordTestRecord {
                name: "old".into(),
                value: 1,
            },
        )
        .await
        .unwrap();
    let entry_id = tx.commit().await.unwrap();
    let backend = database.backend().unwrap();
    let tx = database.new_transaction().await.unwrap();
    let mut store = tx
        .get_store::<PasswordStore<Table<PasswordTestRecord>>>("rows")
        .await
        .unwrap();
    store.open("legacy password").unwrap();
    let table = store.inner().await.unwrap();
    assert_eq!(table.get("row").await.unwrap().value, 1);
    let request = eidetica::backend::StoreStateRequest {
        database: database.root_id().clone(),
        store: "rows".into(),
        lifecycle: eidetica::backend::StoreStateLifecycle::Derived,
        scope: eidetica::backend::CacheScope::Shared,
        projection: PasswordStore::<Table<PasswordTestRecord>>::state_model().descriptor(),
        source_key: Snapshot::from([entry_id]).store_cache_key_bytes(),
    };
    let view = backend
        .resolve_store_state(&request)
        .await
        .unwrap()
        .unwrap();
    let before = backend
        .store_state_record_scan(&view, &Default::default(), None, 10)
        .await
        .unwrap();
    assert_eq!(before.records.len(), 1);
    // The old view stays readable and unchanged; a read at the upgraded tips
    // may resolve a different generation. This is not a warm-hit test.
    assert!(store.upgrade_kdf().await.unwrap());
    assert_eq!(table.get("row").await.unwrap().value, 1);
    tx.commit().await.unwrap();
    let tx = database.new_transaction().await.unwrap();
    let mut store = tx
        .get_store::<PasswordStore<Table<PasswordTestRecord>>>("rows")
        .await
        .unwrap();
    store.open("legacy password").unwrap();
    assert_eq!(
        store.inner().await.unwrap().get("row").await.unwrap().value,
        1
    );
    assert_eq!(
        backend
            .store_state_record_scan(&view, &Default::default(), None, 10)
            .await
            .unwrap(),
        before
    );
    database
        .backend()
        .unwrap()
        .clear_derived_store_state()
        .await
        .unwrap();
    let tx = database.new_transaction().await.unwrap();
    let mut store = tx
        .get_store::<PasswordStore<Table<PasswordTestRecord>>>("rows")
        .await
        .unwrap();
    store.open("legacy password").unwrap();
    assert_eq!(
        store.inner().await.unwrap().get("row").await.unwrap().value,
        1
    );
}

#[tokio::test]
async fn test_password_store_kdf_upgrade_does_not_lower_costs() {
    use eidetica::store::{DEFAULT_ARGON2_M_COST, DEFAULT_ARGON2_T_COST, PasswordStoreConfig};
    let (_instance, database) = setup_tree().await;
    let costs = (DEFAULT_ARGON2_M_COST + 8, DEFAULT_ARGON2_T_COST + 1, 2);
    let legacy = legacy_password_config::<DocStore>(Some(costs.0), Some(costs.1), Some(costs.2));
    install_legacy_password_config(&database, "stronger", legacy).await;
    let tx = database.new_transaction().await.unwrap();
    let mut store = tx
        .get_store::<PasswordStore<DocStore>>("stronger")
        .await
        .unwrap();
    store.open("legacy password").unwrap();
    assert!(store.upgrade_kdf().await.unwrap());
    let upgraded: PasswordStoreConfig = store.get_config().await.unwrap().try_into().unwrap();
    assert_eq!(upgraded.encryption.argon2_m_cost, Some(costs.0));
    assert_eq!(upgraded.encryption.argon2_t_cost, Some(costs.1));
    assert_eq!(upgraded.encryption.argon2_p_cost, Some(costs.2));
    assert!(!store.needs_rehash().unwrap());
    tx.commit().await.unwrap();
    let tx = database.new_transaction().await.unwrap();
    let mut store = tx
        .get_store::<PasswordStore<DocStore>>("stronger")
        .await
        .unwrap();
    store.open("legacy password").unwrap();
    assert!(!store.needs_rehash().unwrap());
}
