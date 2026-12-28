//! A backend written before the record-based Store-state substrate keeps
//! working: its default record methods report "unsupported", and transaction
//! reads fall back to folding history instead of failing.
//!
//! `Recordless` wraps a real engine and forwards every entry-addressed method,
//! defaulting to unsupported record methods — the shape of an old custom
//! [`BackendImpl`](eidetica::backend::BackendImpl). With test state it forwards
//! record methods too, allowing faults to be injected at the record boundary.

use std::{
    any::Any,
    collections::{BTreeSet, HashSet},
    ops::Range,
    sync::{
        Arc,
        atomic::{AtomicU8, AtomicUsize, Ordering},
    },
};

use eidetica::{
    Database, DatabaseKey, Error, Instance, NewAccount, Result, Snapshot,
    auth::crypto::generate_keypair,
    backend::database::InMemory,
    backend::{
        BackendError, BackendImpl, BlobMeta, InstanceMetadata, InstanceSecrets, RecordMutations,
        RecordPage, RecordRange, RecordView, StagingToken, StoreStateRequest, VerificationStatus,
    },
    crdt::Doc,
    entry::{Entry, ID},
    state::{ReadScope, StateError, StateReader},
    store::{DocStore, PasswordStore, Table},
};

static ENCRYPTED_FALLBACK_TEST: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const MISSING_INDEXED_TIP: &str = "missing_indexed_tip";
const MISSING_PINNED_ENTRY: &str = "missing_pinned_entry";
const BYTE_TRIMMED_SCAN: u8 = 9;

/// Full entry storage, with record support only when test state is supplied.
struct Recordless<B>(B, Option<Arc<StaleThenUnsupported>>);

#[derive(Default)]
struct StaleThenUnsupported {
    phase: AtomicU8,
    get: AtomicU8,
    scan: AtomicU8,
    fetched_rows: AtomicUsize,
}

#[async_trait::async_trait]
impl<B: BackendImpl> BackendImpl for Recordless<B> {
    async fn local_account_record(&self, name: &str) -> Result<Option<Vec<u8>>> {
        self.0.local_account_record(name).await
    }
    async fn local_account_names(&self) -> Result<Vec<String>> {
        self.0.local_account_names().await
    }
    async fn compare_exchange_local_account_record(
        &self,
        name: &str,
        expected: Option<&[u8]>,
        replacement: &[u8],
    ) -> Result<bool> {
        self.0
            .compare_exchange_local_account_record(name, expected, replacement)
            .await
    }

    async fn get(&self, id: &ID) -> Result<Entry> {
        self.0.get(id).await
    }

    async fn get_verification_status(&self, id: &ID) -> Result<VerificationStatus> {
        self.0.get_verification_status(id).await
    }

    async fn put(&self, entry: Entry) -> Result<()> {
        self.0.put(entry).await
    }

    async fn update_verification_status(
        &self,
        id: &ID,
        verification_status: VerificationStatus,
    ) -> Result<()> {
        self.0
            .update_verification_status(id, verification_status)
            .await
    }

    async fn get_entries_by_verification_status(
        &self,
        status: VerificationStatus,
    ) -> Result<Vec<ID>> {
        self.0.get_entries_by_verification_status(status).await
    }

    async fn snapshot(&self, tree: &ID) -> Result<Snapshot> {
        self.0.snapshot(tree).await
    }

    async fn non_failed_snapshot(&self, tree: &ID) -> Result<Snapshot> {
        self.0.non_failed_snapshot(tree).await
    }

    async fn verified_snapshot(&self, tree: &ID) -> Result<Snapshot> {
        self.0.verified_snapshot(tree).await
    }

    async fn repair_verification(
        &self,
        tree: &ID,
    ) -> Result<eidetica::backend::VerificationRepair> {
        self.0.repair_verification(tree).await
    }

    async fn store_snapshot(&self, tree: &ID, store: &str) -> Result<Snapshot> {
        self.0.store_snapshot(tree, store).await
    }

    async fn try_verified_store_snapshot(
        &self,
        tree: &ID,
        store: &str,
    ) -> Result<Option<Snapshot>> {
        if store == MISSING_INDEXED_TIP {
            // Only corrupt an existing index result (which requires raw == Verified).
            return Ok(self
                .0
                .try_verified_store_snapshot(tree, store)
                .await?
                .map(|_| Snapshot::new(vec![ID::from_bytes(b"missing indexed Store tip")])));
        }
        Ok(None)
    }

    async fn store_snapshot_at(
        &self,
        tree: &ID,
        store: &str,
        main_snapshot: &Snapshot,
    ) -> Result<Snapshot> {
        self.0.store_snapshot_at(tree, store, main_snapshot).await
    }

    async fn all_roots(&self) -> Result<Vec<ID>> {
        self.0.all_roots().await
    }

    async fn find_merge_base(
        &self,
        tree: &ID,
        store: &str,
        entry_ids: &[ID],
    ) -> Result<Option<ID>> {
        self.0.find_merge_base(tree, store, entry_ids).await
    }

    fn as_any(&self) -> &dyn Any {
        self.0.as_any()
    }

    async fn put_blob(&self, cid: &ID, data: Vec<u8>) -> Result<()> {
        self.0.put_blob(cid, data).await
    }

    async fn get_blob(&self, cid: &ID) -> Result<Option<Vec<u8>>> {
        self.0.get_blob(cid).await
    }

    async fn get_blob_range(&self, cid: &ID, range: Range<u64>) -> Result<Option<Vec<u8>>> {
        self.0.get_blob_range(cid, range).await
    }

    async fn get_blob_header(&self, cid: &ID) -> Result<Option<(u64, Vec<u8>)>> {
        self.0.get_blob_header(cid).await
    }

    async fn has_blob(&self, cid: &ID) -> Result<bool> {
        self.0.has_blob(cid).await
    }

    async fn stamp_blob_accessed(&self, cid: &ID, now_ms: i64) -> Result<bool> {
        self.0.stamp_blob_accessed(cid, now_ms).await
    }

    async fn delete_blob(&self, cid: &ID) -> Result<bool> {
        self.0.delete_blob(cid).await
    }

    async fn evict_blob(&self, observed: &BlobMeta) -> Result<bool> {
        self.0.evict_blob(observed).await
    }

    async fn all_blob_meta(&self) -> Result<Vec<BlobMeta>> {
        self.0.all_blob_meta().await
    }

    async fn pin_blob(&self, user_id: &str, database_id: &str, blob_cid: &ID) -> Result<()> {
        self.0.pin_blob(user_id, database_id, blob_cid).await
    }

    async fn unpin_blob(&self, user_id: &str, database_id: &str, blob_cid: &ID) -> Result<bool> {
        self.0.unpin_blob(user_id, database_id, blob_cid).await
    }

    async fn replace_blob_pins(
        &self,
        user_id: &str,
        database_id: &str,
        wanted: &BTreeSet<ID>,
    ) -> Result<()> {
        self.0.replace_blob_pins(user_id, database_id, wanted).await
    }

    async fn blob_pins_for(&self, user_id: &str, database_id: &str) -> Result<BTreeSet<ID>> {
        self.0.blob_pins_for(user_id, database_id).await
    }

    async fn pinned_cids(&self) -> Result<HashSet<ID>> {
        self.0.pinned_cids().await
    }

    async fn all_blob_pins(&self) -> Result<Vec<(String, String, ID)>> {
        self.0.all_blob_pins().await
    }

    async fn pinned_size_by_user(&self, user_id: &str) -> Result<u64> {
        self.0.pinned_size_by_user(user_id).await
    }

    async fn get_tree(&self, tree: &ID) -> Result<Vec<Entry>> {
        self.0.get_tree(tree).await
    }

    async fn get_store(&self, tree: &ID, store: &str) -> Result<Vec<Entry>> {
        self.0.get_store(tree, store).await
    }

    async fn get_tree_from_tips(&self, tree: &ID, tips: &[ID]) -> Result<Vec<Entry>> {
        self.0.get_tree_from_tips(tree, tips).await
    }

    async fn store_at(&self, tree: &ID, store: &str, snapshot: &Snapshot) -> Result<Vec<Entry>> {
        if store == MISSING_PINNED_ENTRY
            && let Some(id) = snapshot.tips().first()
        {
            return Err(BackendError::EntryNotFound { id: id.clone() }.into());
        }
        self.0.store_at(tree, store, snapshot).await
    }

    async fn get_sorted_store_parents(
        &self,
        tree_id: &ID,
        entry_id: &ID,
        store: &str,
    ) -> Result<Vec<ID>> {
        self.0
            .get_sorted_store_parents(tree_id, entry_id, store)
            .await
    }

    async fn get_path_from_to(
        &self,
        tree_id: &ID,
        store: &str,
        from_id: Option<&ID>,
        to_ids: &[ID],
    ) -> Result<Vec<ID>> {
        self.0
            .get_path_from_to(tree_id, store, from_id, to_ids)
            .await
    }

    async fn get_instance_metadata(&self) -> Result<Option<InstanceMetadata>> {
        self.0.get_instance_metadata().await
    }

    async fn set_instance_metadata(&self, metadata: &InstanceMetadata) -> Result<()> {
        self.0.set_instance_metadata(metadata).await
    }

    async fn get_instance_secrets(&self) -> Result<Option<InstanceSecrets>> {
        self.0.get_instance_secrets().await
    }

    async fn set_instance_secrets(&self, secrets: &InstanceSecrets) -> Result<()> {
        self.0.set_instance_secrets(secrets).await
    }

    async fn resolve_store_state(&self, request: &StoreStateRequest) -> Result<Option<RecordView>> {
        match self.1.as_ref() {
            Some(_) => self.0.resolve_store_state(request).await,
            None => Err(BackendError::StoreStateStorageUnsupported.into()),
        }
    }

    async fn begin_store_state_staging(&self, request: StoreStateRequest) -> Result<StagingToken> {
        match self.1.as_ref() {
            Some(_) => self.0.begin_store_state_staging(request).await,
            None => Err(BackendError::StoreStateStorageUnsupported.into()),
        }
    }

    async fn stage_store_state_records(
        &self,
        token: &StagingToken,
        records: RecordMutations,
    ) -> Result<()> {
        match self.1.as_ref() {
            Some(_) => self.0.stage_store_state_records(token, records).await,
            None => Err(BackendError::StoreStateStorageUnsupported.into()),
        }
    }

    async fn publish_store_state(&self, token: StagingToken) -> Result<RecordView> {
        match self.1.as_ref() {
            Some(_) => self.0.publish_store_state(token).await,
            None => Err(BackendError::StoreStateStorageUnsupported.into()),
        }
    }

    async fn store_state_record_get(
        &self,
        view: &RecordView,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        let Some(stale) = self.1.as_ref() else {
            return Err(BackendError::StoreStateStorageUnsupported.into());
        };
        if stale.phase.load(Ordering::SeqCst) == 0 {
            return self.0.store_state_record_get(view, key).await;
        }
        match stale.phase.load(Ordering::SeqCst) {
            4 => {
                stale.get.fetch_add(1, Ordering::SeqCst);
                return Err(BackendError::InvalidStoreStateView.into());
            }
            6 => {
                return Err(BackendError::StateInconsistency {
                    reason: "injected real read failure".into(),
                }
                .into());
            }
            8 => return Err(BackendError::EntryNotFound { id: ID::default() }.into()),
            7 => {
                let mut value = self.0.store_state_record_get(view, key).await?;
                if let Some(bytes) = &mut value {
                    bytes[0] ^= 1;
                }
                return Ok(value);
            }
            _ => {}
        }

        if stale.get.fetch_add(1, Ordering::SeqCst) == 0 {
            return Err(BackendError::InvalidStoreStateView.into());
        }
        if stale.phase.load(Ordering::SeqCst) == 1 {
            return Err(BackendError::StoreStateStorageUnsupported.into());
        }
        self.0.store_state_record_get(view, key).await
    }

    async fn store_state_record_scan(
        &self,
        view: &RecordView,
        range: &RecordRange,
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<RecordPage> {
        let Some(stale) = self.1.as_ref() else {
            return Err(BackendError::StoreStateStorageUnsupported.into());
        };
        match stale.phase.load(Ordering::SeqCst) {
            4 => {
                stale.scan.fetch_add(1, Ordering::SeqCst);
                return Err(BackendError::InvalidStoreStateView.into());
            }
            5 => {
                let n = stale.scan.fetch_add(1, Ordering::SeqCst);
                if n % 2 == 1 {
                    return Err(BackendError::InvalidStoreStateView.into());
                }
                return self
                    .0
                    .store_state_record_scan(view, range, after, limit)
                    .await;
            }
            BYTE_TRIMMED_SCAN => {
                let mut page = self
                    .0
                    .store_state_record_scan(view, range, after, limit)
                    .await?;
                // Model equal-sized rows with two per service byte budget.
                stale.scan.fetch_add(1, Ordering::SeqCst);
                stale
                    .fetched_rows
                    .fetch_add(page.records.len(), Ordering::SeqCst);
                if page.records.len() > 2 {
                    page.records.truncate(2);
                    page.next = page.records.last().map(|(key, _)| key.clone());
                }
                return Ok(page);
            }
            6 => {
                return Err(BackendError::StateInconsistency {
                    reason: "injected real read failure".into(),
                }
                .into());
            }
            _ => {}
        }
        if stale.phase.load(Ordering::SeqCst) < 2 {
            return self
                .0
                .store_state_record_scan(view, range, after, limit)
                .await;
        }
        if stale.scan.fetch_add(1, Ordering::SeqCst) == 0 {
            return Err(BackendError::InvalidStoreStateView.into());
        }
        if stale.phase.load(Ordering::SeqCst) == 2 {
            return Err(BackendError::StoreStateStorageUnsupported.into());
        }
        self.0
            .store_state_record_scan(view, range, after, limit)
            .await
    }

    // Record-based Store-state methods keep their defaults, which report
    // `StoreStateStorageUnsupported` — exactly what an old custom backend does.
}

/// Writes land and reads come back through real transactions even though the
/// backend has no record substrate: materialization folds history instead of
/// failing on the unsupported capability. A genuine storage failure must still
/// surface — this backend forwards every entry call, so only the record
/// capability is missing, and the reads below would fail if the fallback
/// swallowed real errors.
#[tokio::test]
async fn old_backend_without_record_support_reads_through_history() {
    let (instance, _admin) = Instance::create_backend(
        Box::new(Recordless(InMemory::new(), None)),
        NewAccount::passwordless("admin"),
    )
    .await
    .unwrap();
    let (private_key, _) = generate_keypair();
    let database = Database::create(&instance, private_key, Doc::new())
        .await
        .unwrap();

    for (key, value) in [("alpha", "1"), ("beta", "2")] {
        let tx = database.new_transaction().await.unwrap();
        let store = tx.get_store::<DocStore>("data").await.unwrap();
        store.set(key, value).await.unwrap();
        tx.commit().await.unwrap();
    }

    // Cold read, then a second read over the same history.
    for _ in 0..2 {
        let viewer = database.get_store_viewer::<DocStore>("data").await.unwrap();
        assert_eq!(viewer.get_string("alpha").await.unwrap(), "1");
        assert_eq!(viewer.get_string("beta").await.unwrap(), "2");
    }
}

#[tokio::test]
async fn state_reader_distinguishes_indexed_and_pinned_history_misses() -> Result<()> {
    let (instance, _) = Instance::create_backend(
        Box::new(Recordless(InMemory::new(), None)),
        NewAccount::passwordless("admin"),
    )
    .await?;
    let (owner, _) = generate_keypair();
    let key = DatabaseKey::new(owner.clone());
    let database = Database::create(&instance, owner, Doc::new()).await?;
    let tx = database.new_transaction().await?;
    for store in [MISSING_INDEXED_TIP, MISSING_PINNED_ENTRY] {
        tx.get_store::<DocStore>(store)
            .await?
            .set("key", "pinned value")
            .await?;
    }
    tx.commit().await?;

    let reader = StateReader::new(&instance, &key);
    let cut = reader
        .capture(database.root_id(), ReadScope::Verified)
        .await?;

    let computed = reader.read_doc(&cut, MISSING_INDEXED_TIP).await?;
    assert_eq!(computed.context, cut);
    assert_eq!(
        computed.value.get("key").and_then(|value| value.as_text()),
        Some("pinned value")
    );
    assert!(matches!(
        reader.read_doc(&cut, MISSING_PINNED_ENTRY).await,
        Err(Error::State(StateError::UnavailableHistory))
    ));
    Ok(())
}

#[derive(Clone, Debug, PartialEq, serde::Deserialize, serde::Serialize)]
struct TableRow {
    value: u32,
}

#[tokio::test]
async fn table_scan_limits_overfetch_after_byte_trimmed_batches() {
    const LIMIT: usize = 32;
    let state = Arc::new(StaleThenUnsupported::default());
    #[cfg(feature = "sqlite")]
    let backend = eidetica::backend::database::SqlxBackend::sqlite_in_memory()
        .await
        .unwrap();
    #[cfg(not(feature = "sqlite"))]
    let backend = InMemory::new();
    let (instance, _) = Instance::create_backend(
        Box::new(Recordless(backend, Some(state.clone()))),
        NewAccount::passwordless("admin"),
    )
    .await
    .unwrap();
    let (key, _) = generate_keypair();
    let database = Database::create(&instance, key, Doc::new()).await.unwrap();

    let tx = database.new_transaction().await.unwrap();
    let table = tx.get_store::<Table<TableRow>>("rows").await.unwrap();
    let expected = (0..=LIMIT as u32)
        .map(|value| (format!("row-{value:02}"), TableRow { value }))
        .collect::<Vec<_>>();
    for (key, row) in expected.iter().rev() {
        table.set(key, row.clone()).await.unwrap();
    }
    tx.commit().await.unwrap();

    let tx = database.new_transaction().await.unwrap();
    let table = tx.get_store::<Table<TableRow>>("rows").await.unwrap();
    state.phase.store(BYTE_TRIMMED_SCAN, Ordering::SeqCst);
    let first = table.scan_page(None, LIMIT).await.unwrap();
    let fetched = state.fetched_rows.load(Ordering::SeqCst);
    let scans = state.scan.load(Ordering::SeqCst);
    eprintln!("first page: {fetched} backend rows before trimming in {scans} scans");
    assert_eq!(scans, 17, "two rows per scan plus one lookahead");
    assert_eq!(first.rows, expected[..LIMIT]);
    let cursor = first.next.expect("first page must have a continuation");
    let second = table.scan_page(Some(&cursor), LIMIT).await.unwrap();
    assert_eq!(second.rows, expected[LIMIT..]);
    assert!(second.next.is_none());
    assert!(
        (LIMIT + 1..=4 * LIMIT).contains(&fetched),
        "first page should fetch through lookahead without repeated full-size requests: fetched {fetched} rows"
    );
}

/// Table keeps its historical behavior when a custom backend does not implement
/// cached records, including ordered paging and transaction-local changes.
#[tokio::test]
async fn table_uses_history_when_record_storage_is_unsupported() {
    let (instance, _admin) = Instance::create_backend(
        Box::new(Recordless(InMemory::new(), None)),
        NewAccount::passwordless("admin"),
    )
    .await
    .unwrap();
    let (private_key, _) = generate_keypair();
    let database = Database::create(&instance, private_key, Doc::new())
        .await
        .unwrap();

    let tx = database.new_transaction().await.unwrap();
    let table = tx.get_store::<Table<TableRow>>("rows").await.unwrap();
    table.set("b", TableRow { value: 2 }).await.unwrap();
    table.set("a", TableRow { value: 1 }).await.unwrap();
    tx.commit().await.unwrap();

    let tx = database.new_transaction().await.unwrap();
    let table = tx.get_store::<Table<TableRow>>("rows").await.unwrap();
    table.set("c", TableRow { value: 3 }).await.unwrap();
    assert!(table.delete("a").await.unwrap());
    assert_eq!(table.get("b").await.unwrap().value, 2);
    assert!(table.get("a").await.is_err());

    let first = table.scan_page(None, 1).await.unwrap();
    assert_eq!(first.rows, [("b".to_string(), TableRow { value: 2 })]);
    let second = table.scan_page(first.next.as_ref(), 1).await.unwrap();
    assert_eq!(second.rows, [("c".to_string(), TableRow { value: 3 })]);
    assert!(second.next.is_none());
}

#[tokio::test]
async fn table_dotted_json_rows_match_fresh_and_historical_projection() {
    let (instance, _admin) = Instance::create_backend(
        Box::new(Recordless(InMemory::new(), None)),
        NewAccount::passwordless("admin"),
    )
    .await
    .unwrap();
    let (private_key, _) = generate_keypair();
    let database = Database::create(&instance, private_key, Doc::new())
        .await
        .unwrap();

    let tx = database.new_transaction().await.unwrap();
    let table = tx
        .get_store::<Table<serde_json::Value>>("rows")
        .await
        .unwrap();
    table.set("a.b", serde_json::json!({})).await.unwrap();
    table.set("a.c", serde_json::json!([])).await.unwrap();
    table
        .set("a.d", serde_json::json!({"nested": {"value": 1}}))
        .await
        .unwrap();
    table.set("top", serde_json::json!({})).await.unwrap();
    table.set("z", serde_json::json!(null)).await.unwrap();
    let expected = vec![
        ("a.b".to_string(), serde_json::json!({})),
        ("a.c".to_string(), serde_json::json!([])),
        (
            "a.d".to_string(),
            serde_json::json!({"nested": {"value": 1}}),
        ),
        ("top".to_string(), serde_json::json!({})),
        ("z".to_string(), serde_json::json!(null)),
    ];
    assert_eq!(table.get("a.b").await.unwrap(), serde_json::json!({}));
    assert_eq!(table.scan_page(None, 5).await.unwrap().rows, expected);
    tx.commit().await.unwrap();

    let tx = database.new_transaction().await.unwrap();
    let table = tx
        .get_store::<Table<serde_json::Value>>("rows")
        .await
        .unwrap();
    assert_eq!(table.get("a.b").await.unwrap(), serde_json::json!({}));
    assert_eq!(table.scan_page(None, 5).await.unwrap().rows, expected);
    drop(tx);

    let tx = database.new_transaction().await.unwrap();
    let table = tx
        .get_store::<Table<serde_json::Value>>("rows")
        .await
        .unwrap();
    assert!(table.delete("a.b").await.unwrap());
    tx.commit().await.unwrap();

    let tx = database.new_transaction().await.unwrap();
    let table = tx
        .get_store::<Table<serde_json::Value>>("rows")
        .await
        .unwrap();
    assert!(table.get("a.b").await.is_err());
    assert_eq!(
        table.scan_page(None, 5).await.unwrap().rows,
        expected
            .iter()
            .filter(|(key, _)| key != "a.b")
            .cloned()
            .collect::<Vec<_>>()
    );
    table.set("a.b", serde_json::json!({})).await.unwrap();
    tx.commit().await.unwrap();

    let tx = database.new_transaction().await.unwrap();
    let table = tx
        .get_store::<Table<serde_json::Value>>("rows")
        .await
        .unwrap();
    assert_eq!(table.get("a.b").await.unwrap(), serde_json::json!({}));
    assert_eq!(table.scan_page(None, 5).await.unwrap().rows, expected);
}

/// A stale record view may discover that the refreshed backend no longer
/// supports record reads; both get and scan must take the normal history path.
#[tokio::test]
async fn stale_record_view_retries_fallback_to_history() {
    let state = Arc::new(StaleThenUnsupported::default());
    let (instance, _admin) = Instance::create_backend(
        Box::new(Recordless(InMemory::new(), Some(state.clone()))),
        NewAccount::passwordless("admin"),
    )
    .await
    .unwrap();
    let (private_key, _) = generate_keypair();
    let database = Database::create(&instance, private_key, Doc::new())
        .await
        .unwrap();

    let tx = database.new_transaction().await.unwrap();
    let table = tx.get_store::<Table<TableRow>>("rows").await.unwrap();
    table.set("a", TableRow { value: 1 }).await.unwrap();
    table.set("b", TableRow { value: 2 }).await.unwrap();
    tx.commit().await.unwrap();

    let tx = database.new_transaction().await.unwrap();
    let table = tx.get_store::<Table<TableRow>>("rows").await.unwrap();
    state.phase.store(1, Ordering::SeqCst);
    assert_eq!(table.get("a").await.unwrap().value, 1);
    state.phase.store(2, Ordering::SeqCst);
    let page = table.scan_page(None, 2).await.unwrap();
    assert_eq!(
        page.rows,
        [
            ("a".to_string(), TableRow { value: 1 }),
            ("b".to_string(), TableRow { value: 2 }),
        ]
    );
}

async fn encrypted_table_with_overlays(database: &Database) -> Table<TableRow> {
    let tx = database.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<Table<TableRow>>>("encrypted_rows")
        .await
        .unwrap();
    encrypted.open("pass").unwrap();
    let table = encrypted.inner().await.unwrap();
    assert!(table.delete("amber").await.unwrap());
    table.set("cobalt", TableRow { value: 100 }).await.unwrap();
    table.set("new-row", TableRow { value: 200 }).await.unwrap();
    table
}

async fn scan_pages(
    table: &Table<TableRow>,
    limit: usize,
) -> Vec<eidetica::store::TablePage<TableRow>> {
    scan_pages_after(table, None, limit).await
}

async fn scan_pages_after(
    table: &Table<TableRow>,
    mut cursor: Option<eidetica::store::TableCursor>,
    limit: usize,
) -> Vec<eidetica::store::TablePage<TableRow>> {
    let mut pages = Vec::new();
    loop {
        let page = table.scan_page(cursor.as_ref(), limit).await.unwrap();
        cursor = page.next.clone();
        pages.push(page);
        if cursor.is_none() {
            return pages;
        }
    }
}

/// Encrypted cursors always describe physical-key order, including when a
/// record-capable backend becomes unavailable between pages.
#[tokio::test]
async fn encrypted_table_history_fallback_preserves_physical_pagination() {
    let _guard = ENCRYPTED_FALLBACK_TEST.lock().await;
    let state = Arc::new(StaleThenUnsupported::default());
    let (instance, _admin) = Instance::create_backend(
        Box::new(Recordless(InMemory::new(), Some(state.clone()))),
        NewAccount::passwordless("admin"),
    )
    .await
    .unwrap();
    let (private_key, _) = generate_keypair();
    let database = Database::create(&instance, private_key, Doc::new())
        .await
        .unwrap();

    let tx = database.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<Table<TableRow>>>("encrypted_rows")
        .await
        .unwrap();
    encrypted.initialize("pass", Doc::new()).await.unwrap();
    let table = encrypted.inner().await.unwrap();
    for (index, key) in [
        "amber", "bronze", "cobalt", "denim", "emerald", "fuchsia", "gold", "hazel", "indigo",
        "jade", "khaki", "lilac",
    ]
    .into_iter()
    .enumerate()
    {
        table
            .set(
                key,
                TableRow {
                    value: index as u32,
                },
            )
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
    let database = Database::open(&instance, database.root_id())
        .await
        .unwrap()
        .allow_unverified();

    let cached = scan_pages(&encrypted_table_with_overlays(&database).await, 3).await;
    let cached_keys = cached
        .iter()
        .flat_map(|page| page.rows.iter().map(|(key, _)| key.clone()))
        .collect::<Vec<_>>();
    let mut logical_keys = cached_keys.clone();
    logical_keys.sort();
    assert_ne!(
        cached_keys, logical_keys,
        "fixture must distinguish physical and logical order"
    );

    state.phase.store(0, Ordering::SeqCst);
    let history_table = encrypted_table_with_overlays(&database).await;
    state.scan.store(0, Ordering::SeqCst);
    state.phase.store(2, Ordering::SeqCst);
    let historical = scan_pages(&history_table, 3).await;
    assert_eq!(
        historical, cached,
        "cache and history must return identical pages and cursors"
    );

    state.phase.store(0, Ordering::SeqCst);
    let cached_then_history = encrypted_table_with_overlays(&database).await;
    let first = cached_then_history.scan_page(None, 3).await.unwrap();
    assert_eq!(first, cached[0]);
    state.scan.store(0, Ordering::SeqCst);
    state.phase.store(2, Ordering::SeqCst);
    assert_eq!(
        scan_pages_after(&cached_then_history, first.next, 3).await,
        cached[1..],
        "a cached cursor must continue through all remaining history pages"
    );

    state.phase.store(0, Ordering::SeqCst);
    let history_after_recovery = encrypted_table_with_overlays(&database).await;
    state.scan.store(0, Ordering::SeqCst);
    state.phase.store(2, Ordering::SeqCst);
    let first = history_after_recovery.scan_page(None, 3).await.unwrap();
    assert_eq!(first, cached[0]);
    let scans_before_recovery = state.scan.load(Ordering::SeqCst);
    assert_eq!(
        scans_before_recovery, 2,
        "the first page must hit a stale view and an unsupported retry"
    );
    let cursor = first
        .next
        .expect("the first history page must have a continuation");

    // Recover the backend without clearing this transaction's history bypass.
    state.phase.store(3, Ordering::SeqCst);
    let suffix = scan_pages_after(&history_after_recovery, Some(cursor), 3).await;
    assert!(
        !suffix[0].rows.is_empty(),
        "the history suffix must contain rows"
    );
    assert_eq!(
        suffix,
        cached[1..],
        "the history cursor must preserve all remaining pages and cursors after recovery"
    );
    assert_eq!(
        state.scan.load(Ordering::SeqCst),
        scans_before_recovery,
        "the same transaction must keep reading history without scanning cached records"
    );
}

#[tokio::test]
async fn disabled_and_oversized_real_backends_read_rows_and_opaque_history() {
    use eidetica::backend::DerivedCachePolicy;
    let _guard = ENCRYPTED_FALLBACK_TEST.lock().await;
    for max_bytes in [0, 1] {
        let backend = crate::helpers::test_backend().await;
        let policy = DerivedCachePolicy {
            max_namespaces: 1024,
            max_bytes,
        };
        if let Some(memory) = backend.as_any().downcast_ref::<InMemory>() {
            memory.testing_set_derived_cache_policy(policy);
        }
        #[cfg(any(feature = "sqlite", feature = "postgres"))]
        if let Some(sql) = backend
            .as_any()
            .downcast_ref::<eidetica::backend::database::SqlxBackend>()
        {
            sql.testing_set_derived_cache_policy(policy);
        }
        // Instance bootstrap and every commit exercise auth-floor publication
        // under the same optional-cache refusal as the application Stores.
        let (instance, _) = Instance::create_backend(backend, NewAccount::passwordless("admin"))
            .await
            .unwrap();
        let (key, _) = generate_keypair();
        let database = Database::create(&instance, key, Doc::new()).await.unwrap();
        let tx = database.new_transaction().await.unwrap();
        tx.get_store::<DocStore>("doc")
            .await
            .unwrap()
            .set("key", "opaque")
            .await
            .unwrap();
        let rows = tx.get_store::<Table<TableRow>>("rows").await.unwrap();
        for (key, value) in [("a", 1), ("b", 2), ("c", 3)] {
            rows.set(key, TableRow { value }).await.unwrap();
        }
        let mut encrypted = tx
            .get_store::<PasswordStore<Table<TableRow>>>("encrypted")
            .await
            .unwrap();
        encrypted.initialize("pass", Doc::new()).await.unwrap();
        encrypted
            .inner()
            .await
            .unwrap()
            .set("secret", TableRow { value: 42 })
            .await
            .unwrap();
        let boundary = tx.commit().await.unwrap();
        let tx = database.new_transaction().await.unwrap();
        let rows = tx.get_store::<Table<TableRow>>("rows").await.unwrap();
        rows.delete("a").await.unwrap();
        rows.set("d", TableRow { value: 4 }).await.unwrap();
        assert_eq!(rows.get("b").await.unwrap().value, 2);
        let first = rows.scan_page(None, 2).await.unwrap();
        assert_eq!(
            first.rows.iter().map(|r| r.0.as_str()).collect::<Vec<_>>(),
            vec!["b", "c"]
        );
        let next = rows.scan_page(first.next.as_ref(), 2).await.unwrap();
        assert_eq!(next.rows, vec![("d".into(), TableRow { value: 4 })]);
        assert_eq!(
            tx.get_store::<DocStore>("doc")
                .await
                .unwrap()
                .get_string("key")
                .await
                .unwrap(),
            "opaque"
        );
        assert!(
            instance.backend().get(&boundary).await.is_ok(),
            "cache refusal cannot remove Entries"
        );
        let mut encrypted = tx
            .get_store::<PasswordStore<Table<TableRow>>>("encrypted")
            .await
            .unwrap();
        encrypted.open("pass").unwrap();
        assert_eq!(
            encrypted
                .inner()
                .await
                .unwrap()
                .get("secret")
                .await
                .unwrap()
                .value,
            42
        );
        let bad_tx = database.new_transaction().await.unwrap();
        let mut encrypted = bad_tx
            .get_store::<PasswordStore<Table<TableRow>>>("encrypted")
            .await
            .unwrap();
        let error = encrypted.open("wrong").unwrap_err();
        assert!(
            !error.is_optional_store_state_unavailable(),
            "wrong-key history read must remain an error"
        );
    }
}

#[tokio::test]
async fn second_invalidated_view_uses_history_and_partial_pages_restart() {
    let state = Arc::new(StaleThenUnsupported::default());
    let (instance, _) = Instance::create_backend(
        Box::new(Recordless(InMemory::new(), Some(state.clone()))),
        NewAccount::passwordless("admin"),
    )
    .await
    .unwrap();
    let (key, _) = generate_keypair();
    let database = Database::create(&instance, key, Doc::new()).await.unwrap();
    let tx = database.new_transaction().await.unwrap();
    let table = tx.get_store::<Table<TableRow>>("rows").await.unwrap();
    for (key, value) in [("a", 1), ("b", 2), ("c", 3), ("d", 4)] {
        table.set(key, TableRow { value }).await.unwrap();
    }
    tx.commit().await.unwrap();
    let tx = database.new_transaction().await.unwrap();
    let table = tx.get_store::<Table<TableRow>>("rows").await.unwrap();
    state.phase.store(4, Ordering::SeqCst);
    assert_eq!(table.get("c").await.unwrap().value, 3);
    assert_eq!(
        state.get.load(Ordering::SeqCst),
        2,
        "second stale view must terminate"
    );
    assert_eq!(table.get("d").await.unwrap().value, 4);
    assert_eq!(
        state.get.load(Ordering::SeqCst),
        2,
        "transaction bypass must persist"
    );
    state.phase.store(0, Ordering::SeqCst);
    let tx = database.new_transaction().await.unwrap();
    let table = tx.get_store::<Table<TableRow>>("rows").await.unwrap();
    table.delete("a").await.unwrap();
    table.delete("b").await.unwrap();
    state.scan.store(0, Ordering::SeqCst);
    state.phase.store(5, Ordering::SeqCst);
    let page = table.scan_page(None, 2).await.unwrap();
    assert_eq!(
        page.rows,
        vec![
            ("c".into(), TableRow { value: 3 }),
            ("d".into(), TableRow { value: 4 })
        ]
    );
    assert!(page.next.is_none());
    assert_eq!(
        state.scan.load(Ordering::SeqCst),
        4,
        "one retry must restart the whole cached page"
    );
}

#[tokio::test]
async fn cache_read_errors_are_not_optional_misses() {
    let state = Arc::new(StaleThenUnsupported::default());
    let (instance, _) = Instance::create_backend(
        Box::new(Recordless(InMemory::new(), Some(state.clone()))),
        NewAccount::passwordless("admin"),
    )
    .await
    .unwrap();
    let (key, _) = generate_keypair();
    let database = Database::create(&instance, key, Doc::new()).await.unwrap();
    let tx = database.new_transaction().await.unwrap();
    let table = tx.get_store::<Table<TableRow>>("rows").await.unwrap();
    table.set("a", TableRow { value: 1 }).await.unwrap();
    tx.commit().await.unwrap();
    let tx = database.new_transaction().await.unwrap();
    let table = tx.get_store::<Table<TableRow>>("rows").await.unwrap();
    state.phase.store(6, Ordering::SeqCst);
    let error = table.get("a").await.unwrap_err();
    assert!(
        error.to_string().contains("injected real read failure"),
        "{error}"
    );
    let error = table.scan_page(None, 1).await.unwrap_err();
    assert!(
        error.to_string().contains("injected real read failure"),
        "{error}"
    );
}

#[tokio::test]
async fn corrupt_encrypted_cached_row_is_not_a_history_miss() {
    let _guard = ENCRYPTED_FALLBACK_TEST.lock().await;
    let state = Arc::new(StaleThenUnsupported::default());
    let (instance, _) = Instance::create_backend(
        Box::new(Recordless(InMemory::new(), Some(state.clone()))),
        NewAccount::passwordless("admin"),
    )
    .await
    .unwrap();
    let (key, _) = generate_keypair();
    let database = Database::create(&instance, key, Doc::new()).await.unwrap();
    let tx = database.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<Table<TableRow>>>("encrypted")
        .await
        .unwrap();
    encrypted.initialize("pass", Doc::new()).await.unwrap();
    encrypted
        .inner()
        .await
        .unwrap()
        .set("a", TableRow { value: 1 })
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let tx = database.new_transaction().await.unwrap();
    let mut encrypted = tx
        .get_store::<PasswordStore<Table<TableRow>>>("encrypted")
        .await
        .unwrap();
    encrypted.open("pass").unwrap();
    let table = encrypted.inner().await.unwrap();
    assert_eq!(table.get("a").await.unwrap().value, 1);
    state.phase.store(7, Ordering::SeqCst);
    let error = table.get("a").await.unwrap_err();
    assert!(!error.is_optional_store_state_unavailable());
    assert!(!error.is_invalid_store_state_view());
    state.phase.store(0, Ordering::SeqCst);
    assert_eq!(table.get("a").await.unwrap().value, 1);
}

#[tokio::test]
async fn docstore_optional_preserves_backend_errors() {
    let state = Arc::new(StaleThenUnsupported::default());
    let (instance, _) = Instance::create_backend(
        Box::new(Recordless(InMemory::new(), Some(state.clone()))),
        NewAccount::passwordless("admin"),
    )
    .await
    .unwrap();
    let (key, _) = generate_keypair();
    let database = Database::create(&instance, key, Doc::new()).await.unwrap();
    let tx = database.new_transaction().await.unwrap();
    let store = tx.get_store::<DocStore>("data").await.unwrap();
    store.set("key", "value").await.unwrap();
    tx.commit().await.unwrap();
    let viewer = database.get_store_viewer::<DocStore>("data").await.unwrap();
    // Positive controls also populate the opaque cache reached by the fault.
    assert_eq!(viewer.try_get("key").await.unwrap(), Some("value".into()));
    assert_eq!(viewer.try_get("absent").await.unwrap(), None);
    for phase in [6, 8] {
        state.phase.store(phase, Ordering::SeqCst);
        for key in ["key", "absent"] {
            for result in [viewer.try_get(key).await, viewer.try_get_path(key).await] {
                let error = result.unwrap_err();
                assert!(
                    matches!(error, eidetica::Error::Backend(ref e) if match phase {
                        6 => matches!(e.as_ref(), BackendError::StateInconsistency { reason }
                            if reason == "injected real read failure"),
                        8 => matches!(e.as_ref(), BackendError::EntryNotFound { id } if id == &ID::default()),
                        _ => unreachable!(),
                    }),
                    "{error}"
                );
            }
            // Compatibility helpers still suppress errors; strict helpers must not.
            assert!(viewer.get_option(key).await.is_none());
            assert!(viewer.get_path_option(key).await.is_none());
        }
    }
    state.phase.store(0, Ordering::SeqCst);
    assert_eq!(viewer.try_get("key").await.unwrap(), Some("value".into()));
}
