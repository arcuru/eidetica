//! Tests for the transaction module.

use super::*;

use crate::{
    Instance,
    auth::crypto::generate_keypair,
    backend::database::InMemory,
    backend::{
        BackendError, CacheScope, ProjectionDescriptor, StoreStateLifecycle, StoreStateRequest,
    },
    crdt::{CRDT, Codec},
    snapshot::Snapshot,
    store::{DocStore, Registered},
};

#[derive(Default, Debug, PartialEq, Eq)]
struct MaxCounter(u64);

impl Codec for MaxCounter {
    fn encode(&self) -> Result<Vec<u8>> {
        Ok(self.0.to_le_bytes().to_vec())
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let bytes =
            bytes
                .try_into()
                .map_err(|_| crate::crdt::CRDTError::DeserializationFailed {
                    reason: "expected exactly eight counter bytes".into(),
                })?;
        Ok(Self(u64::from_le_bytes(bytes)))
    }
}

impl CRDT for MaxCounter {
    fn merge(&self, other: &Self) -> Result<Self> {
        Ok(Self(self.0.max(other.0)))
    }
}

struct CounterStore {
    name: String,
    txn: Transaction,
}

impl Registered for CounterStore {
    fn type_id() -> &'static str {
        "test:max-counter"
    }
}

#[async_trait::async_trait]
impl Store for CounterStore {
    type Data = MaxCounter;

    async fn load(txn: &Transaction, name: String) -> Result<Self> {
        Ok(Self {
            name,
            txn: txn.clone(),
        })
    }

    fn name(&self) -> &str {
        &self.name
    }

    fn transaction(&self) -> &Transaction {
        &self.txn
    }
}

async fn test_database() -> (Instance, Database) {
    let (instance, _admin) = Instance::create_backend(
        Box::new(InMemory::new()),
        crate::NewAccount::passwordless("admin"),
    )
    .await
    .unwrap();
    let (private_key, _) = generate_keypair();
    let database = Database::create(&instance, private_key, Doc::new())
        .await
        .unwrap();
    (instance, database)
}

#[cfg(feature = "testing")]
#[tokio::test]
async fn pending_child_keeps_verified_store_selection_off_history() -> Result<()> {
    let (instance, db) = test_database().await;
    let mut chain = Vec::new();
    for value in 0..32_i64 {
        let tx = db.new_transaction().await?;
        tx.get_store::<DocStore>("data")
            .await?
            .set("v", value)
            .await?;
        chain.push(tx.commit().await?);
    }
    let tip = chain.last().unwrap();
    let engine = instance.require_local_engine()?;
    let memory = engine.as_any().downcast_ref::<InMemory>().unwrap();
    // A missing co-parent keeps this raw consumer pending even during auto-verification.
    let pending = Entry::builder(db.root_id().clone())
        .set_height(engine.get(tip).await?.height() + 1)
        .add_parent(tip.clone())
        .add_parent(ID::from_bytes("missing"))
        .add_subtree_parent("data", tip.clone())
        .build()?;
    let child = pending.id();
    engine.put(pending).await?;
    let before = memory.main_history_read_counts();
    let current = db.new_transaction().await?;
    let opened = memory.main_history_read_counts();
    assert_eq!(
        engine.get_verification_status(&child).await?,
        crate::backend::VerificationStatus::Unverified
    );
    current.init_subtree_parents("data").await?;
    let selected = memory.main_history_read_counts();
    let historical = db
        .new_transaction_at(&Snapshot::new(vec![chain[15].clone()]))
        .await?;
    historical.init_subtree_parents("data").await?;
    let old = memory.main_history_read_counts();
    for (tx, expected) in [(current, tip), (historical, &chain[15])] {
        let guard = tx.entry_builder.lock().unwrap();
        assert_eq!(
            guard.as_ref().unwrap().subtree_parents("data")?,
            vec![expected.clone()]
        );
    }
    println!(
        "(point loads, main walks): before={before:?} opened={opened:?} selected={selected:?} historical={old:?}"
    );
    assert!(old.1 > selected.1);
    assert_eq!(opened, selected);
    Ok(())
}

#[derive(Debug, Default)]
struct DropOwnerClock {
    clock: crate::FixedClock,
    owner: Mutex<Option<Instance>>,
}

impl crate::Clock for DropOwnerClock {
    fn now_millis(&self) -> u64 {
        drop(self.owner.lock().unwrap().take());
        self.clock.now_millis()
    }

    fn now_rfc3339(&self) -> String {
        self.clock.now_rfc3339()
    }
}

#[tokio::test]
async fn test_commit_retains_instance_acquired_during_construction() {
    let clock = Arc::new(DropOwnerClock::default());
    let (instance, _) = Instance::create_backend_with_clock(
        Box::new(InMemory::new()),
        clock.clone(),
        crate::NewAccount::passwordless("admin"),
    )
    .await
    .unwrap();
    let (key, _) = generate_keypair();
    let db = Database::create(&instance, key, Doc::new()).await.unwrap();
    let tx = db.new_transaction().await.unwrap();
    tx.get_settings()
        .unwrap()
        .set_entry_timestamps(true)
        .await
        .unwrap();
    // Timestamping reads the clock after build_entry has upgraded the weak
    // handle. Surrender the only external owner at that exact point.
    *clock.owner.lock().unwrap() = Some(instance);
    let result = tx.commit().await;
    assert!(clock.owner.lock().unwrap().is_none());
    let id = result.unwrap();
    assert_eq!(db.ops().get(&id).await.unwrap().id(), id);
    assert!(db.instance().is_err());
}

#[tokio::test]
async fn test_prepare_entry_does_not_persist() {
    let (_instance, db) = test_database().await;
    let before = db.snapshot().await.unwrap();
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<DocStore>("notes")
        .await
        .unwrap()
        .set("key", "value")
        .await
        .unwrap();
    let entry = tx.prepare_entry().await.unwrap();
    assert!(entry.auth().signature.is_some());
    assert!(
        db.ops()
            .get(entry.id_ref())
            .await
            .unwrap_err()
            .is_not_found()
    );
    assert_eq!(db.snapshot().await.unwrap(), before);
}

/// Test that corrupted auth configuration prevents commit
///
/// Validates that transactions reject changes that would corrupt the auth configuration,
/// preventing corrupted entries from entering the Merkle DAG.
#[tokio::test]
async fn test_prevent_auth_corruption() {
    let backend = InMemory::new();
    let (instance, _admin) =
        Instance::create_backend(Box::new(backend), crate::NewAccount::passwordless("admin"))
            .await
            .unwrap();
    let (private_key, _) = generate_keypair();

    // Create database with the test key
    let database = Database::create(&instance, private_key, Doc::new())
        .await
        .unwrap();

    // Initial operation should work
    let tx = database.new_transaction().await.unwrap();
    let store = tx.get_store::<DocStore>("data").await.unwrap();
    store.set("initial", "value").await.unwrap();
    tx.commit().await.expect("Initial operation should succeed");

    // Test corruption path 1: Set auth to wrong type (String instead of Doc)
    let tx = database.new_transaction().await.unwrap();
    let settings = tx.get_store::<DocStore>("_settings").await.unwrap();
    settings.set("auth", "corrupted_string").await.unwrap();

    let result = tx.commit().await;
    assert!(
        result.is_err(),
        "Corruption commit (wrong type) should fail immediately"
    );
    assert!(
        result.unwrap_err().is_authentication_error(),
        "Should be authentication error"
    );

    // Test corruption path 2: Delete auth (creates CRDT tombstone)
    let tx = database.new_transaction().await.unwrap();
    let settings = tx.get_store::<DocStore>("_settings").await.unwrap();
    settings.delete("auth").await.unwrap();

    let result = tx.commit().await;
    assert!(
        result.is_err(),
        "Deletion commit (tombstone) should fail immediately"
    );
    assert!(
        result.unwrap_err().is_authentication_error(),
        "Should be authentication error"
    );

    // Verify database is still functional after preventing corruption
    let tx = database.new_transaction().await.unwrap();
    let store = tx.get_store::<DocStore>("data").await.unwrap();
    store
        .set("after_prevented_corruption", "value")
        .await
        .unwrap();
    tx.commit()
        .await
        .expect("Normal operations should still work");
}

#[tokio::test]
async fn test_docstore_set_preserves_malformed_staged_data() {
    let (instance, _admin) = Instance::create_backend(
        Box::new(InMemory::new()),
        crate::NewAccount::passwordless("admin"),
    )
    .await
    .unwrap();
    let (private_key, _) = generate_keypair();
    let database = Database::create(&instance, private_key, Doc::new())
        .await
        .unwrap();
    let tx = database.new_transaction().await.unwrap();
    let store = tx.get_store::<DocStore>("data").await.unwrap();

    // Malformed staged bytes require the transaction's internal injection seam.
    let malformed = b"not JSON".to_vec();
    tx.update_subtree("data", malformed.clone()).await.unwrap();
    let set_error = store.set("name", "Alice").await.unwrap_err();
    assert!(matches!(
        set_error,
        crate::Error::Transaction(err)
            if matches!(err.as_ref(), TransactionError::StoreDeserializationFailed { store, .. } if store == "data")
    ));
    assert_eq!(
        tx.entry_builder
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .data("data")
            .unwrap(),
        &malformed
    );
}

#[tokio::test]
async fn opaque_non_doc_state_materializes_cold_warm_and_after_clear() {
    let (_instance, database) = test_database().await;

    let tx = database.new_transaction().await.unwrap();
    tx.update_subtree("counter", MaxCounter(7).encode().unwrap())
        .await
        .unwrap();
    assert_eq!(
        tx.get_local_data::<MaxCounter>("counter").unwrap(),
        Some(MaxCounter(7))
    );
    let id = tx.commit().await.unwrap();
    assert_eq!(
        database
            .get_entry(id)
            .await
            .unwrap()
            .data("counter")
            .unwrap(),
        &7u64.to_le_bytes()
    );

    let tx = database.new_transaction().await.unwrap();
    let cold = tx.get_full_state::<MaxCounter>("counter").await.unwrap();
    let warm = tx.get_full_state::<MaxCounter>("counter").await.unwrap();
    assert_eq!(cold, MaxCounter(7));
    assert_eq!(warm, cold);

    let backend = database.backend().unwrap();
    let entry_id = backend
        .store_snapshot(database.root_id(), "counter")
        .await
        .unwrap()
        .into_tips()
        .pop()
        .unwrap();
    let request = StoreStateRequest {
        database: database.root_id().clone(),
        store: "counter".to_string(),
        lifecycle: StoreStateLifecycle::Derived,
        scope: CacheScope::Shared,
        projection: ProjectionDescriptor {
            name: "eidetica/opaque".to_string(),
            version: 0,
        },
        source_key: Snapshot::from([entry_id]).store_cache_key_bytes(),
    };
    let view = backend
        .resolve_store_state(&request)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        backend
            .store_state_record_get(&view, crate::store::OPAQUE_STATE_KEY)
            .await
            .unwrap(),
        Some(7u64.to_le_bytes().to_vec())
    );
    backend.clear_derived_store_state().await.unwrap();
    assert!(
        backend
            .resolve_store_state(&request)
            .await
            .unwrap()
            .is_none()
    );

    let rebuilt = tx.get_full_state::<MaxCounter>("counter").await.unwrap();
    assert_eq!(rebuilt, cold);
    assert!(
        backend
            .resolve_store_state(&request)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        CounterStore::state_model().descriptor().name,
        "eidetica/opaque"
    );
}

#[tokio::test]
async fn fixed_parent_subtree_read_ignores_concurrent_live_write() {
    let (_instance, database) = test_database().await;

    let reader = database.new_transaction().await.unwrap();
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
    *reader.snapshot_pause.lock().unwrap() = Some((entered_tx, resume_rx));
    let read_task =
        tokio::spawn(async move { reader.get_full_state::<MaxCounter>("counter").await });

    entered_rx.await.unwrap();
    let writer = database.new_transaction().await.unwrap();
    writer
        .update_subtree("counter", MaxCounter(7).encode().unwrap())
        .await
        .unwrap();
    writer.commit().await.unwrap();
    resume_tx.send(()).unwrap();

    assert_eq!(read_task.await.unwrap().unwrap(), MaxCounter(0));
}

#[tokio::test]
async fn fixed_parent_auth_settings_read_ignores_concurrent_grant() {
    let (instance, _admin) = Instance::create_backend(
        Box::new(InMemory::new()),
        crate::NewAccount::passwordless("admin"),
    )
    .await
    .unwrap();
    let (private_key, _) = generate_keypair();
    let database = Database::create(&instance, private_key, Doc::new())
        .await
        .unwrap();

    let baseline = database
        .new_transaction()
        .await
        .unwrap()
        .get_full_state::<Doc>(SETTINGS)
        .await
        .unwrap();
    let reader = database.new_transaction().await.unwrap();
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
    *reader.snapshot_pause.lock().unwrap() = Some((entered_tx, resume_rx));
    let read_task = tokio::spawn(async move { reader.get_full_state::<Doc>(SETTINGS).await });

    entered_rx.await.unwrap();
    let (_, new_key) = generate_keypair();
    let writer = database.new_transaction().await.unwrap();
    writer
        .get_settings()
        .unwrap()
        .set_auth_key(
            &new_key,
            crate::auth::types::AuthKey::active(
                Some("new-key"),
                crate::auth::types::Permission::Write(1),
            ),
        )
        .await
        .unwrap();
    writer.commit().await.unwrap();
    resume_tx.send(()).unwrap();

    assert_eq!(read_task.await.unwrap().unwrap(), baseline);
}

#[tokio::test]
async fn test_codec_non_clone_counter_multi_tip_cold_and_warm() {
    let (_instance, database) = test_database().await;
    let tx = database.new_transaction().await.unwrap();
    tx.update_subtree("counter", MaxCounter(1).encode().unwrap())
        .await
        .unwrap();
    let base = tx.commit().await.unwrap();
    let mut tips = Vec::new();
    for value in [7, 9] {
        let tx = database
            .new_transaction_at(&Snapshot::from([base.clone()]))
            .await
            .unwrap();
        tx.update_subtree("counter", MaxCounter(value).encode().unwrap())
            .await
            .unwrap();
        tips.push(tx.commit().await.unwrap());
    }
    let tx = database
        .new_transaction_at(&Snapshot::from(tips))
        .await
        .unwrap();
    assert_eq!(
        tx.get_full_state::<MaxCounter>("counter").await.unwrap(),
        MaxCounter(9)
    );
    assert_eq!(
        tx.get_full_state::<MaxCounter>("counter").await.unwrap(),
        MaxCounter(9)
    );
    database
        .backend()
        .unwrap()
        .clear_derived_store_state()
        .await
        .unwrap();
    assert_eq!(
        tx.get_full_state::<MaxCounter>("counter").await.unwrap(),
        MaxCounter(9)
    );
}

#[derive(Default, Debug, PartialEq, Eq)]
struct AppendTrace(Vec<u8>);

impl Codec for AppendTrace {
    fn encode(&self) -> Result<Vec<u8>> {
        Ok(self.0.clone())
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        Ok(Self(bytes.to_vec()))
    }
}

impl CRDT for AppendTrace {
    fn merge(&self, other: &Self) -> Result<Self> {
        Ok(Self([self.0.as_slice(), other.0.as_slice()].concat()))
    }
}

#[tokio::test]
async fn test_opaque_replay_order_and_multiplicity_at_fork_and_bypass_cuts() -> Result<()> {
    const STORE: &str = "trace";

    async fn append(tx: Transaction, marker: u8) -> Result<ID> {
        tx.update_subtree(STORE, AppendTrace(vec![marker]).encode()?)
            .await?;
        tx.commit().await
    }

    let (_instance, database) = test_database().await;
    let r = append(database.new_transaction().await?, 1).await?;
    let root = Snapshot::from([r]);
    let a = append(database.new_transaction_at(&root).await?, 7).await?;
    let x = append(database.new_transaction_at(&root).await?, 9).await?;
    let fork = Snapshot::from([a.clone(), x.clone()]);
    let a_only = Snapshot::from([a.clone()]);
    let b = append(database.new_transaction_at(&a_only).await?, 3).await?;
    let c = append(database.new_transaction_at(&fork).await?, 4).await?;

    // The Store layers are R, then A/X, then B/C. Only IDs break ties
    // within a layer; neither replay implementation supplies the oracle.
    let ordered_markers = |mut layer: [(&ID, u8); 2]| {
        layer.sort_unstable_by_key(|(id, _)| *id);
        layer.map(|(_, marker)| marker)
    };
    let mut fork_trace = vec![1];
    fork_trace.extend(ordered_markers([(&a, 7), (&x, 9)]));
    let mut bypass_trace = fork_trace.clone();
    bypass_trace.extend(ordered_markers([(&b, 3), (&c, 4)]));
    let bypass = Snapshot::from([b, c]);

    let backend = database.ops();
    for (cut, tips, expected) in [("fork", fork, fork_trace), ("bypass", bypass, bypass_trace)] {
        let tx = database.new_transaction_at(&tips).await?;
        let entries = backend.store_at(database.root_id(), STORE, &tips).await?;
        let full = tx.fold_store_entries::<AppendTrace>(STORE, &entries)?;
        assert_eq!(full.0, expected, "{cut}: full replay");

        for (phase, clear) in [("cold", true), ("repeated", false), ("cleared", true)] {
            if clear {
                backend.clear_derived_store_state().await?;
            }
            let state = tx.get_full_state::<AppendTrace>(STORE).await?;
            assert_eq!(state, full, "{cut}: {phase} replay");
        }
    }
    Ok(())
}

// This encoding-only witness needs neither Clone, Serde, Default nor merging.
struct CodecOnly(u8);
impl Codec for CodecOnly {
    fn encode(&self) -> Result<Vec<u8>> {
        Ok(vec![self.0])
    }
    fn decode(bytes: &[u8]) -> Result<Self> {
        match bytes {
            [byte] => Ok(Self(*byte)),
            _ => Err(crate::crdt::CRDTError::DeserializationFailed {
                reason: "expected one byte".into(),
            }
            .into()),
        }
    }
}

#[tokio::test]
async fn test_codec_only_staged_reads() {
    let (_instance, database) = test_database().await;
    let tx = database.new_transaction().await.unwrap();
    assert!(tx.get_local_data::<CodecOnly>("bytes").unwrap().is_none());
    tx.update_subtree("bytes", CodecOnly(255).encode().unwrap())
        .await
        .unwrap();
    assert_eq!(
        tx.get_local_data::<CodecOnly>("bytes").unwrap().unwrap().0,
        255
    );
    tx.update_subtree("bytes", vec![]).await.unwrap();
    assert!(tx.get_local_data::<CodecOnly>("bytes").unwrap().is_none());
    tx.update_subtree("bytes", vec![1, 2]).await.unwrap();
    assert!(
        matches!(tx.get_local_data::<CodecOnly>("bytes"), Err(crate::Error::Transaction(error))
        if matches!(error.as_ref(), TransactionError::StoreDeserializationFailed { store, .. } if store == "bytes"))
    );
}

#[tokio::test]
async fn test_codec_staged_json_errors_unchanged() {
    let (_instance, database) = test_database().await;
    let tx = database.new_transaction().await.unwrap();
    for bytes in [b" ".as_slice(), b"not JSON", b"{\"children\":{}} trailing"] {
        tx.update_subtree("malformed", bytes.to_vec())
            .await
            .unwrap();
        let legacy = serde_json::from_slice::<Doc>(bytes)
            .unwrap_err()
            .to_string();
        match tx.get_local_data::<Doc>("malformed").unwrap_err() {
            crate::Error::Transaction(error) => match error.as_ref() {
                TransactionError::StoreDeserializationFailed { store, reason } => {
                    assert_eq!(store, "malformed");
                    assert_eq!(reason, &legacy);
                }
                error => panic!("changed transaction error: {error}"),
            },
            error => panic!("changed error variant: {error}"),
        }
    }
}

#[tokio::test]
async fn subtree_update_without_handle_uses_transaction_parents() {
    let (instance, _admin) = Instance::create_backend(
        Box::new(InMemory::new()),
        crate::NewAccount::passwordless("admin"),
    )
    .await
    .unwrap();
    let (private_key, _) = generate_keypair();
    let database = Database::create(&instance, private_key, Doc::new())
        .await
        .unwrap();
    let base = database.new_transaction().await.unwrap();
    base.update_subtree("counter", MaxCounter(7).encode().unwrap())
        .await
        .unwrap();
    let base_id = base.commit().await.unwrap();
    let old = database.new_transaction().await.unwrap();
    let writer = database.new_transaction().await.unwrap();
    writer
        .update_subtree("counter", MaxCounter(20).encode().unwrap())
        .await
        .unwrap();
    writer.commit().await.unwrap();

    // Neither the lazy historical read nor the first write may attach current tips.
    assert_eq!(
        old.get_full_state::<MaxCounter>("counter").await.unwrap(),
        MaxCounter(7)
    );
    let direct = database
        .new_transaction_at(&Snapshot::from([base_id.clone()]))
        .await
        .unwrap();
    direct
        .update_subtree("counter", MaxCounter(9).encode().unwrap())
        .await
        .unwrap();
    let id = direct.commit().await.unwrap();
    let entry = database.ops().get(&id).await.unwrap();
    assert_eq!(entry.subtree_parents("counter").unwrap(), vec![base_id]);
}

#[tokio::test]
async fn get_store_propagates_registry_read_not_found() {
    // Inject a read failure through the existing decryption seam rather than
    // implementing an entire backend just to return one not-found error.
    struct FailedRead(ID);
    impl Encryptor for FailedRead {
        fn decrypt(&self, _data: &[u8]) -> Result<Vec<u8>> {
            Err(BackendError::EntryNotFound { id: self.0.clone() }.into())
        }

        fn encrypt(&self, data: &[u8]) -> Result<Vec<u8>> {
            Ok(data.to_vec())
        }
    }

    let (instance, _admin) = Instance::create_backend(
        Box::new(InMemory::new()),
        crate::NewAccount::passwordless("admin"),
    )
    .await
    .unwrap();
    let (private_key, _) = generate_keypair();
    let database = Database::create(&instance, private_key, Doc::new())
        .await
        .unwrap();
    let base = database.new_transaction().await.unwrap();
    base.get_store::<DocStore>("data").await.unwrap();
    base.commit().await.unwrap();

    let tx = database.new_transaction().await.unwrap();
    let missing = ID::from_bytes(b"missing registry read dependency");
    tx.register_encryptor(INDEX, Box::new(FailedRead(missing.clone())))
        .unwrap();
    let registry = tx.get_index().await.unwrap();
    let err = registry.get_entry("data").await.unwrap_err();
    assert!(matches!(
        err,
        Error::Backend(ref err)
            if matches!(err.as_ref(), BackendError::EntryNotFound { id } if id == &missing)
    ));
    let err = tx.get_store::<DocStore>("data").await.err().unwrap();
    assert!(matches!(
        err,
        Error::Backend(ref err)
            if matches!(err.as_ref(), BackendError::EntryNotFound { id } if id == &missing)
    ));
    assert!(tx.get_local_data::<Doc>(INDEX).unwrap().is_none());
}

#[tokio::test]
async fn test_docstore_optional_preserves_decode_and_transaction_errors() {
    let (_instance, database) = test_database().await;
    let tx = database.new_transaction().await.unwrap();
    let store = tx.get_store::<DocStore>("data").await.unwrap();
    store.set("key", "value").await.unwrap();
    // Doc payloads remain JSON inside DAG-CBOR Entries. Neither malformed JSON
    // nor a well-formed but unsupported Value representation means absence.
    for bytes in [
        b"not JSON".as_slice(),
        br#"{"children":{"key":{"Unknown":1}}}"#,
    ] {
        tx.update_subtree("data", bytes.to_vec()).await.unwrap();
        for result in [
            store.try_get("key").await,
            store.try_get_path(crate::crdt::doc::path!("key")).await,
        ] {
            assert!(
                matches!(result, Err(Error::Transaction(ref e)) if matches!(e.as_ref(),
                TransactionError::StoreDeserializationFailed { store, .. } if store == "data"))
            );
        }
        assert!(store.get_option("key").await.is_none());
        assert!(
            store
                .get_path_option(crate::crdt::doc::path!("key"))
                .await
                .is_none()
        );
    }
    // A malformed historical payload must also fail, not become an empty Doc.
    tx.commit().await.unwrap();
    let viewer = database.get_store_viewer::<DocStore>("data").await.unwrap();
    for result in [
        viewer.try_get("key").await,
        viewer.try_get_path(crate::crdt::doc::path!("key")).await,
    ] {
        assert!(matches!(result, Err(Error::Serialize(_))), "{result:?}");
    }
    // Explicitly exercise an unavailable builder. commit currently clones its
    // builder; retaining a Store handle alone does not invalidate that clone.
    *store.txn.entry_builder.lock().unwrap() = None;
    for result in [
        store.try_get("key").await,
        store.try_get_path(crate::crdt::doc::path!("key")).await,
    ] {
        assert!(
            matches!(result, Err(Error::Transaction(ref e)) if matches!(e.as_ref(),
            TransactionError::TransactionAlreadyCommitted)),
            "{result:?}"
        );
    }
    // No successful read or default write was fabricated by the failing lookups.
    assert!(viewer.get("key").await.is_err());
}

/// A Store parent outside the transaction's main cut must fail before storage,
/// even though the height authoring path can calculate plausible heights for it.
#[tokio::test]
async fn local_commit_rejects_injected_store_frontier() {
    let (instance, database) = test_database().await;
    let root = database.root_id().clone();
    let mut branches = Vec::new();
    for value in ["first", "sibling"] {
        let tx = database
            .new_transaction_at(&Snapshot::from([root.clone()]))
            .await
            .unwrap();
        tx.get_store::<DocStore>("data")
            .await
            .unwrap()
            .set("key", value)
            .await
            .unwrap();
        branches.push(tx.commit().await.unwrap());
    }
    let backend = instance.require_local_engine().unwrap();
    let before = backend.get_tree(&root).await.unwrap().len();
    let tx = database
        .new_transaction_at(&Snapshot::from([branches[0].clone()]))
        .await
        .unwrap();
    tx.get_store::<DocStore>("data")
        .await
        .unwrap()
        .set("key", "invalid")
        .await
        .unwrap();
    tx.entry_builder
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .set_subtree_parents_mut("data", vec![branches[1].clone()]);
    assert!(
        matches!(tx.commit().await, Err(Error::Transaction(e)) if matches!(*e, TransactionError::EntryValidationFailed))
    );
    assert_eq!(backend.get_tree(&root).await.unwrap().len(), before);
}

/// Local authoring and subsequent received verification share the branching
/// contract; parent discovery is a default, not a validation restriction.
#[tokio::test]
async fn local_commit_preserves_independent_store_branch() {
    let (instance, db) = test_database().await;
    let mut ids: Vec<ID> = Vec::new();
    for name in ["a", "b", "c"] {
        let tx = db.new_transaction().await.unwrap();
        tx.get_store::<DocStore>("data")
            .await
            .unwrap()
            .set(name, name)
            .await
            .unwrap();
        if name == "c" {
            tx.entry_builder
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .set_subtree_parents_mut("data", vec![ids[0].clone()]);
        }
        ids.push(tx.commit().await.unwrap());
    }
    let backend = instance.require_local_engine().unwrap();
    assert_eq!(
        backend.get(&ids[2]).await.unwrap().parents().unwrap(),
        vec![ids[1].clone()]
    );
    let expected = Snapshot::from([ids[1].clone(), ids[2].clone()]);
    assert_eq!(
        backend
            .store_snapshot_at(db.root_id(), "data", &db.snapshot().await.unwrap())
            .await
            .unwrap(),
        expected
    );
    let view = db.get_store_viewer::<DocStore>("data").await.unwrap();
    assert_eq!(view.get("b").await.unwrap(), Value::Text("b".into()));
    assert_eq!(view.get("c").await.unwrap(), Value::Text("c".into()));
    instance
        .demote_to_unverified(db.root_id(), &ids[2])
        .await
        .unwrap();
    db.verify().await.unwrap();
    assert_eq!(
        backend.get_verification_status(&ids[2]).await.unwrap(),
        VerificationStatus::Verified
    );
    for parents in [vec![], vec![ids[0].clone(), ids[1].clone()]] {
        let tx = db
            .new_transaction_at(&Snapshot::from([ids[1].clone()]))
            .await
            .unwrap();
        tx.get_store::<DocStore>("data")
            .await
            .unwrap()
            .set("branch", "present")
            .await
            .unwrap();
        tx.entry_builder
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .set_subtree_parents_mut("data", parents.clone());
        let id = tx.commit().await.unwrap();
        assert_eq!(
            Snapshot::from(
                backend
                    .get(&id)
                    .await
                    .unwrap()
                    .subtree_parents("data")
                    .unwrap()
            ),
            Snapshot::from(parents)
        );
        assert_eq!(
            backend.get_verification_status(&id).await.unwrap(),
            VerificationStatus::Verified
        );
    }
}
