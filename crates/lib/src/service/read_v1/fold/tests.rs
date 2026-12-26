use std::{
    future::pending,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use futures_util::poll;

use super::*;
use crate::{
    Database, DatabaseKey, Entry, Instance, NewAccount, Registered, Store, Transaction,
    auth::generate_keypair,
    backend::database::InMemory,
    constants::INDEX,
    crdt::CRDT,
    store::{DocStore, PasswordStore, Table},
};

fn limits() -> ReadLimits {
    ReadLimits {
        max_tips: 64,
        max_entries: 128,
        max_bytes: 1024 * 1024,
        max_discovered: 128,
        max_edges: 256,
        deadline: Instant::now() + Duration::from_secs(15),
    }
}

async fn database() -> (Instance, Database, DatabaseKey) {
    let (instance, _) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
            .await
            .unwrap();
    let (signer, _) = generate_keypair();
    let db = Database::create(&instance, signer.clone(), Doc::new())
        .await
        .unwrap();
    (instance, db, DatabaseKey::new(signer))
}

fn at(db: &Database, tip: ID) -> ReadContext {
    ReadContext::at(
        db.root_id().clone(),
        Snapshot::from([tip]),
        ReadScope::Verified,
    )
}

async fn registration(tx: &Transaction, store: &str) -> Doc {
    tx.get_index().await.unwrap();
    DocStore::load(tx, INDEX.into())
        .await
        .unwrap()
        .get(store)
        .await
        .unwrap()
        .as_doc()
        .unwrap()
        .clone()
}

#[tokio::test]
async fn dotted_doc_replay_requires_the_native_registration_form() {
    let (instance, db, key) = database().await;
    let name = "plugin.name";
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<DocStore>(name)
        .await
        .unwrap()
        .set("value", "first")
        .await
        .unwrap();
    let path_cut = at(&db, tx.commit().await.unwrap());
    let tx = db.new_transaction_at(path_cut.snapshot()).await.unwrap();
    let row = registration(&tx, name).await;
    let new_fold = || {
        StoreFold::<DocStore>::new(
            StateReader::new(&instance, &key),
            db.root_id().clone(),
            name.into(),
            row.clone(),
            None,
        )
    };
    let mut warm = new_fold();
    let first = warm.read(&path_cut, limits(), limits()).await.unwrap();
    assert_eq!(first.get("value").unwrap().as_text(), Some("first"));
    // The raw row and Store value stay identical, but a native ordinary open
    // no longer sees the path registration.
    let mut patch = Doc::new();
    patch.remove(name);
    patch.set_literal(name, row.clone());
    tx.update_subtree(INDEX, patch.encode().unwrap())
        .await
        .unwrap();
    let literal_cut = at(&db, tx.commit().await.unwrap());
    let native = db.new_transaction_at(literal_cut.snapshot()).await.unwrap();
    assert!(native.get_store::<DocStore>(name).await.is_err());
    let reader = StateReader::new(&instance, &key);
    let raw = reader
        .read_store_difference(&literal_cut, name, path_cut.snapshot(), limits())
        .await
        .unwrap();
    assert_eq!(raw.registration, row);
    assert!(raw.registration_is_literal);
    assert_eq!(&raw.base, path_cut.snapshot());
    assert_eq!(raw.entries.len(), 1);
    assert!(raw.entries[0].data(name).is_err());

    let mut cold = new_fold();
    for fold in [&mut cold, &mut warm] {
        assert!(matches!(
            fold.read(&literal_cut, limits(), limits()).await,
            Err(ReadError::InvalidData("Store difference binding mismatch"))
        ));
    }
    assert!(cold.committed.tips.is_empty());
    assert_eq!(warm.committed.state, first);
    assert_eq!(
        warm.read(&path_cut, limits(), limits()).await.unwrap(),
        first
    );
}

#[tokio::test]
async fn child_registration_does_not_invalidate_its_parent_fold() {
    let (instance, db, key) = database().await;
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<DocStore>("a")
        .await
        .unwrap()
        .set("value", "first")
        .await
        .unwrap();
    let first = at(&db, tx.commit().await.unwrap());
    let tx = db.new_transaction().await.unwrap();
    let reader = StateReader::new(&instance, &key);
    let mut fold = StoreFold::<DocStore>::new(
        StateReader::new(&instance, &key),
        db.root_id().clone(),
        "a".into(),
        registration(&tx, "a").await,
        None,
    );
    let initial = fold.read(&first, limits(), limits()).await.unwrap();
    tx.get_store::<DocStore>("a.b").await.unwrap();
    let child = at(&db, tx.commit().await.unwrap());
    let one = ReadLimits {
        max_entries: 1,
        ..limits()
    };
    // The legacy Index patch references its top-level key "a", so native
    // history has one new no-data member. The reducer binding has not changed.
    let delta = reader
        .read_store_difference(&child, "a", first.snapshot(), limits())
        .await
        .unwrap();
    assert_eq!(&delta.base, first.snapshot());
    assert_eq!(delta.entries.len(), 1);
    assert!(delta.entries[0].data("a").is_err());
    assert_eq!(fold.read(&child, limits(), one).await.unwrap(), initial);
    let unchanged = ReadLimits {
        max_entries: 0,
        max_bytes: 0,
        ..limits()
    };
    assert_eq!(
        fold.read(&child, limits(), unchanged).await.unwrap(),
        initial
    );

    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<DocStore>("a")
        .await
        .unwrap()
        .set("value", "second")
        .await
        .unwrap();
    let second = at(&db, tx.commit().await.unwrap());
    let delta = reader
        .read_store_difference(&second, "a", child.snapshot(), limits())
        .await
        .unwrap();
    assert_eq!(&delta.base, child.snapshot());
    assert_eq!(delta.entries.len(), 1);
    let updated = fold.read(&second, limits(), one).await.unwrap();
    assert_eq!(updated.get("value").unwrap().as_text(), Some("second"));

    let tx = db.new_transaction().await.unwrap();
    let mut config = Doc::new();
    config.set("mode", "new");
    tx.get_store::<DocStore>("a")
        .await
        .unwrap()
        .set_config(config)
        .await
        .unwrap();
    let changed = at(&db, tx.commit().await.unwrap());
    assert!(matches!(
        fold.read(&changed, limits(), unchanged).await,
        Err(ReadError::InvalidData("Store difference binding mismatch"))
    ));
    assert_eq!(fold.committed.state, updated);
    assert_eq!(
        &fold.committed.last.as_ref().unwrap().1,
        &second.snapshot().tips()[0]
    );
}

#[tokio::test]
async fn mixed_structured_history_never_publishes_even_with_a_shared_codec() {
    use crate::{
        crdt::Lww,
        store::{StoreError, StructuredStore, schema::StructuredType},
    };

    struct A;
    struct B;
    impl StructuredType for A {
        const TYPE_ID: &'static str = "subject:v0.1";
        type Data = Lww<u64>;
        fn grammar(_: &[Doc]) -> crate::Result<Doc> {
            Ok(Doc::new())
        }
    }
    impl StructuredType for B {
        const TYPE_ID: &'static str = "subject:v0.2";
        type Data = Lww<u64>;
        fn grammar(_: &[Doc]) -> crate::Result<Doc> {
            Ok(Doc::new())
        }
    }

    let (instance, db, key) = database().await;
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<StructuredStore<A>>("x").await.unwrap();
    let seed = Snapshot::from([tx.commit().await.unwrap()]);
    let tx = db.new_transaction_at(&seed).await.unwrap();
    let b = StructuredStore::<B>::declare(&tx, "x", Doc::new())
        .await
        .unwrap();
    b.apply(Lww::Set(2)).await.unwrap();
    let changed = tx.commit().await.unwrap();
    // An offline writer still sees A. At the join the displayed row is B.
    let tx = db.new_transaction_at(&seed).await.unwrap();
    let a = StructuredStore::<A>::load(&tx, "x".into()).await.unwrap();
    a.apply(Lww::Set(1)).await.unwrap();
    let offline = tx.commit().await.unwrap();
    let joined = ReadContext::at(
        db.root_id().clone(),
        Snapshot::from([changed, offline]),
        ReadScope::Verified,
    );
    let tx = db.new_transaction_at(joined.snapshot()).await.unwrap();
    let b = StructuredStore::<B>::load(&tx, "x".into()).await.unwrap();
    assert!(matches!(b.read().await, Err(crate::Error::Store(e))
        if matches!(&*e, StoreError::UnresolvedType { reason, .. } if reason.contains("unsupported Type"))));
    let row = registration(&tx, "x").await;
    assert_eq!(row.get("type").unwrap().as_text(), Some(B::TYPE_ID));
    let mut fold = StoreFold::<StructuredStore<B>>::new(
        StateReader::new(&instance, &key),
        db.root_id().clone(),
        "x".into(),
        row,
        None,
    );
    assert!(matches!(
        fold.read(&joined, limits(), limits()).await,
        Err(ReadError::InvalidData("unsupported Store model"))
    ));
    assert!(fold.committed.tips.is_empty());
    assert!(!fold.committed.state.has_source());
}

#[tokio::test]
async fn encrypted_one_then_zero_and_corrupt_ciphertext_is_atomic() {
    const PASSWORD: &str = "fold fixture password";
    let (instance, db, key) = database().await;
    let reader = StateReader::new(&instance, &key);
    let tx = db.new_transaction().await.unwrap();
    let mut secret = tx.get_store::<PasswordStore<DocStore>>("x").await.unwrap();
    secret.initialize(PASSWORD, Doc::new()).await.unwrap();
    secret
        .inner()
        .await
        .unwrap()
        .set("value", "first")
        .await
        .unwrap();
    let first = at(&db, tx.commit().await.unwrap());
    let tx = db.new_transaction().await.unwrap();
    let mut secret = tx.get_store::<PasswordStore<DocStore>>("x").await.unwrap();
    secret.open(PASSWORD).unwrap();
    let refuse = Arc::new(AtomicBool::new(false));
    let admission_refuse = Arc::clone(&refuse);
    let admit = move |_: &ID, _: crate::state::StateOperation<'_>| {
        !admission_refuse.load(Ordering::Relaxed)
    };
    // Table shares DocStore's data codec and outer password Type, not its inner Type.
    let mut wrong_inner = StoreFold::<Table<String>>::new(
        StateReader::new(&instance, &key),
        db.root_id().clone(),
        "x".into(),
        registration(&tx, "x").await,
        Some(secret.fold_test_encryptor()),
    );
    assert!(matches!(
        wrong_inner.read(&first, limits(), limits()).await,
        Err(ReadError::InvalidData("unsupported Store model"))
    ));
    assert!(wrong_inner.committed.tips.is_empty());
    let mut fold = StoreFold::<DocStore>::new(
        StateReader::new(&instance, &key).with_admission(Some(&admit)),
        db.root_id().clone(),
        "x".into(),
        registration(&tx, "x").await,
        Some(secret.fold_test_encryptor()),
    );
    assert_eq!(
        fold.read(&first, limits(), limits())
            .await
            .unwrap()
            .get("value")
            .unwrap()
            .as_text(),
        Some("first")
    );
    secret
        .inner()
        .await
        .unwrap()
        .set("value", "later")
        .await
        .unwrap();
    let later_id = tx.commit().await.unwrap();
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<DocStore>("noise")
        .await
        .unwrap()
        .set("value", "not transferred")
        .await
        .unwrap();
    let later = at(&db, tx.commit().await.unwrap());

    let mut delta = reader
        .read_store_difference(&later, "x", first.snapshot(), limits())
        .await
        .unwrap();
    assert_eq!(delta.base, *first.snapshot());
    assert_eq!(delta.frontier, Snapshot::from([later_id.clone()]));
    assert_eq!(delta.entries, vec![db.ops().get(&later_id).await.unwrap()]);
    let native_tx = db.new_transaction_at(later.snapshot()).await.unwrap();
    let mut native = native_tx
        .get_store::<PasswordStore<DocStore>>("x")
        .await
        .unwrap();
    native.open(PASSWORD).unwrap();
    // Native Store traversal is independent of both difference selection and the private fold.
    let parents = db
        .ops()
        .store_snapshot_at(db.root_id(), "x", later.snapshot())
        .await
        .unwrap();
    let oracle_decryptor = native.fold_test_encryptor();
    let mut oracle = Doc::new();
    for entry in db
        .ops()
        .store_at(db.root_id(), "x", &parents)
        .await
        .unwrap()
    {
        let local =
            Doc::decode(&oracle_decryptor.decrypt(entry.data("x").unwrap()).unwrap()).unwrap();
        oracle = oracle.merge(&local).unwrap();
    }
    assert_eq!(oracle.get("value").unwrap().as_text(), Some("later"));

    let entry = delta.entries.pop().unwrap();
    let mut tampered = entry.data("x").unwrap().to_vec();
    *tampered.last_mut().unwrap() ^= 1;
    let corrupt = Entry::builder(db.root_id().clone())
        .set_parents(entry.parents().unwrap())
        .set_height(entry.height())
        .set_subtree_data("x", tampered)
        .set_subtree_height("x", Some(entry.subtree_height("x").unwrap()))
        .set_subtree_parents("x", entry.subtree_parents("x").unwrap())
        .build()
        .unwrap();
    delta.frontier = Snapshot::from([corrupt.id()]);
    delta.entries = vec![corrupt];
    assert!(matches!(
        fold.finish(&later, first.snapshot(), delta, limits(), ready(Ok(())))
            .await,
        Err(ReadError::InvalidData("Store reduction failed"))
    ));
    assert_eq!(
        fold.committed.last.as_ref().unwrap().1,
        first.snapshot().tips()[0]
    );
    assert_eq!(fold.read(&later, limits(), limits()).await.unwrap(), oracle);

    let unchanged = reader
        .read_store_difference(&later, "x", &parents, limits())
        .await
        .unwrap();
    assert_eq!(unchanged.base, parents);
    assert!(unchanged.entries.is_empty());
    let mut zero = limits();
    zero.max_entries = 0;
    zero.max_bytes = 0;
    assert_eq!(fold.read(&later, limits(), zero).await.unwrap(), oracle);
    refuse.store(true, Ordering::Relaxed);
    assert!(matches!(
        fold.read(&later, limits(), zero).await,
        Err(ReadError::Refused)
    ));
}

#[derive(Default)]
struct Log(Arc<Mutex<Vec<String>>>);

impl Codec for Log {
    fn encode(&self) -> crate::Result<Vec<u8>> {
        Ok(serde_json::to_vec(&*self.0.lock().unwrap())?)
    }

    fn decode(bytes: &[u8]) -> crate::Result<Self> {
        Ok(Self(Arc::new(Mutex::new(serde_json::from_slice(bytes)?))))
    }
}

impl CRDT for Log {
    fn merge(&self, other: &Self) -> crate::Result<Self> {
        let append = other.0.lock().unwrap().clone();
        self.0.lock().unwrap().extend(append);
        Ok(Self(self.0.clone()))
    }
}

struct LogStore<const LEGACY: bool = false>(Transaction, String);

impl<const LEGACY: bool> Registered for LogStore<LEGACY> {
    fn type_id() -> &'static str {
        if LEGACY { "test-log:v0" } else { "test-log:v1" }
    }

    fn supports_type_id(id: &str) -> bool {
        id == Self::type_id() || (!LEGACY && id == LogStore::<true>::type_id())
    }
}

#[async_trait::async_trait]
impl<const LEGACY: bool> Store for LogStore<LEGACY> {
    type Data = Log;
    async fn load(txn: &Transaction, name: String) -> crate::Result<Self> {
        Ok(Self(txn.clone(), name))
    }
    fn name(&self) -> &str {
        &self.1
    }
    fn transaction(&self) -> &Transaction {
        &self.0
    }
}

async fn append(db: &Database, parent: Option<&ReadContext>, value: &str) -> ReadContext {
    let tx = match parent {
        Some(parent) => db.new_transaction_at(parent.snapshot()).await,
        None => db.new_transaction().await,
    }
    .unwrap();
    tx.get_store::<LogStore>("x").await.unwrap();
    tx.update_subtree("x", serde_json::to_vec(&[value]).unwrap())
        .await
        .unwrap();
    at(db, tx.commit().await.unwrap())
}

#[tokio::test]
async fn custom_replay_accepts_a_supported_historical_plaintext_type() {
    let (instance, db, key) = database().await;
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<LogStore<true>>("x").await.unwrap();
    tx.update_subtree("x", br#"["legacy"]"#.to_vec())
        .await
        .unwrap();
    let cut = at(&db, tx.commit().await.unwrap());
    let native = db.new_transaction_at(cut.snapshot()).await.unwrap();
    native.get_store::<LogStore>("x").await.unwrap();
    let expected = native.get_full_state::<Log>("x").await.unwrap();
    let mut fold = StoreFold::<LogStore>::new(
        StateReader::new(&instance, &key),
        db.root_id().clone(),
        "x".into(),
        registration(&native, "x").await,
        None,
    );
    let actual = fold.read(&cut, limits(), limits()).await.unwrap();
    assert_eq!(*expected.0.lock().unwrap(), ["legacy"]);
    assert_eq!(actual.encode().unwrap(), expected.encode().unwrap());
}

#[tokio::test]
async fn custom_replay_accepts_a_supported_historical_wrapped_type() {
    const PASSWORD: &str = "fold fixture password";
    let (instance, db, key) = database().await;
    let tx = db.new_transaction().await.unwrap();
    let mut old = tx
        .get_store::<PasswordStore<LogStore<true>>>("x")
        .await
        .unwrap();
    old.initialize(PASSWORD, Doc::new()).await.unwrap();
    old.inner()
        .await
        .unwrap()
        .transaction()
        .update_subtree("x", br#"["legacy"]"#.to_vec())
        .await
        .unwrap();
    let cut = at(&db, tx.commit().await.unwrap());
    let native = db.new_transaction_at(cut.snapshot()).await.unwrap();
    let mut wrapped = native
        .get_store::<PasswordStore<LogStore>>("x")
        .await
        .unwrap();
    wrapped.open(PASSWORD).unwrap();
    let expected = native.get_full_state::<Log>("x").await.unwrap();
    let mut fold = StoreFold::<LogStore>::new(
        StateReader::new(&instance, &key),
        db.root_id().clone(),
        "x".into(),
        registration(&native, "x").await,
        Some(wrapped.fold_test_encryptor()),
    );
    let actual = fold.read(&cut, limits(), limits()).await.unwrap();
    assert_eq!(*expected.0.lock().unwrap(), ["legacy"]);
    assert_eq!(actual.encode().unwrap(), expected.encode().unwrap());
}

#[tokio::test]
async fn local_replay_limits_the_live_suffix_frontier() {
    let (instance, db, key) = database().await;
    let first = append(&db, None, "first").await;
    for value in ["a", "b", "c", "d"] {
        append(&db, Some(&first), value).await;
    }
    let reader = StateReader::new(&instance, &key);
    let wide = reader
        .capture(db.root_id(), ReadScope::Verified)
        .await
        .unwrap();
    let joined = append(&db, None, "join").await;
    let tx = db.new_transaction_at(joined.snapshot()).await.unwrap();
    let mut fold = StoreFold::<LogStore>::new(
        StateReader::new(&instance, &key),
        db.root_id().clone(),
        "x".into(),
        registration(&tx, "x").await,
        None,
    );
    fold.read(&first, limits(), limits()).await.unwrap();
    // The cut, offered base and accepted base leave three live slots. The
    // singleton result fits, but cannot be reached without holding four tips.
    let read = fold
        .read(
            &joined,
            limits(),
            ReadLimits {
                max_tips: 6,
                ..limits()
            },
        )
        .await;
    assert!(matches!(read, Err(ReadError::LocalLimit)));
    assert_eq!(*fold.committed.state.0.lock().unwrap(), ["first"]);
    assert_eq!(
        fold.committed.last.as_ref().unwrap().1,
        first.snapshot().tips()[0]
    );
    // A live allowance of four works: don't count the final frontier twice.
    let result = fold
        .read(
            &joined,
            limits(),
            ReadLimits {
                max_tips: 7,
                ..limits()
            },
        )
        .await
        .unwrap();
    assert_eq!(result.0.lock().unwrap().len(), 6);
    assert_eq!(result.0.lock().unwrap().last().unwrap(), "join");

    let prior = fold.read(&wide, limits(), limits()).await.unwrap();
    assert_eq!(fold.committed.tips.len(), 4);
    // Even when the first suffix entry consumes all four tips, cloning the
    // wide base itself requires four live slots.
    let read = fold
        .read(
            &joined,
            limits(),
            ReadLimits {
                max_tips: 12,
                ..limits()
            },
        )
        .await;
    assert!(matches!(read, Err(ReadError::LocalLimit)));
    assert_eq!(fold.committed.tips.len(), 4);
    assert_eq!(
        fold.committed.state.encode().unwrap(),
        prior.encode().unwrap()
    );
}

#[tokio::test]
async fn custom_replay_cold_for_earlier_sibling_eviction_and_incompatible_base() {
    let (instance, db, key) = database().await;
    let reader = StateReader::new(&instance, &key);
    let seed = append(&db, None, "seed").await;
    let a = append(&db, Some(&seed), "a").await;
    let tail = append(&db, Some(&a), "tail").await;
    let tx = db.new_transaction_at(seed.snapshot()).await.unwrap();
    let expected = registration(&tx, "x").await;
    let new_fold = || {
        StoreFold::<LogStore>::new(
            StateReader::new(&instance, &key),
            db.root_id().clone(),
            "x".into(),
            expected.clone(),
            None,
        )
    };
    let mut fold = new_fold();
    assert_eq!(
        *fold
            .read(&tail, limits(), limits())
            .await
            .unwrap()
            .0
            .lock()
            .unwrap(),
        ["seed", "a", "tail"]
    );
    let b = append(&db, Some(&seed), "b").await;
    let joined = reader
        .capture(db.root_id(), ReadScope::Verified)
        .await
        .unwrap();
    let delta = reader
        .read_store_difference(&joined, "x", tail.snapshot(), limits())
        .await
        .unwrap();
    assert!(
        delta.base.is_empty(),
        "new sibling sorts before the committed tail"
    );
    let frontier = db
        .ops()
        .store_snapshot_at(db.root_id(), "x", joined.snapshot())
        .await
        .unwrap();
    let mut oracle = Vec::<String>::new();
    for entry in db
        .ops()
        .store_at(db.root_id(), "x", &frontier)
        .await
        .unwrap()
    {
        oracle.extend(serde_json::from_slice::<Vec<String>>(entry.data("x").unwrap()).unwrap());
    }
    assert_eq!(oracle.len(), 4);
    assert_eq!(oracle.last().unwrap(), "tail");
    let earlier_sibling = if oracle[1] == "a" { &a } else { &b };
    let delta = reader
        .read_store_difference(&joined, "x", earlier_sibling.snapshot(), limits())
        .await
        .unwrap();
    assert_eq!(&delta.base, earlier_sibling.snapshot());
    assert_eq!(delta.entries.len(), 2); // One suffix Entry consumes the interior seed.
    let mut warm = new_fold();
    warm.read(earlier_sibling, limits(), limits())
        .await
        .unwrap();
    assert_eq!(
        *warm
            .read(&joined, limits(), limits())
            .await
            .unwrap()
            .0
            .lock()
            .unwrap(),
        oracle
    );
    assert_eq!(
        *fold
            .read(&joined, limits(), limits())
            .await
            .unwrap()
            .0
            .lock()
            .unwrap(),
        oracle
    );
    assert_eq!(
        *new_fold()
            .read(&joined, limits(), limits())
            .await
            .unwrap()
            .0
            .lock()
            .unwrap(),
        oracle
    );
    // Replacing the prefix for a different branch must discard the staged history first.
    assert_eq!(
        *fold
            .read(&b, limits(), limits())
            .await
            .unwrap()
            .0
            .lock()
            .unwrap(),
        ["seed", "b"]
    );
}

#[tokio::test]
async fn staged_reduction_is_not_published_on_cancellation_or_terminal_loss() {
    let (instance, db, key) = database().await;
    let reader = StateReader::new(&instance, &key);
    let first = append(&db, None, "first").await;
    let second = append(&db, Some(&first), "second").await;
    let tx = db.new_transaction_at(second.snapshot()).await.unwrap();
    let mut fold = StoreFold::<LogStore>::new(
        StateReader::new(&instance, &key),
        db.root_id().clone(),
        "x".into(),
        registration(&tx, "x").await,
        None,
    );
    let published = fold.read(&first, limits(), limits()).await.unwrap();
    published.0.lock().unwrap().push("external mutation".into());
    let difference = || reader.read_store_difference(&second, "x", first.snapshot(), limits());
    {
        let mut read = Box::pin(fold.finish(
            &second,
            first.snapshot(),
            difference().await.unwrap(),
            limits(),
            pending(),
        ));
        assert!(poll!(&mut read).is_pending()); // Entry has reduced; terminal is still outstanding.
    }
    assert_eq!(*fold.committed.state.0.lock().unwrap(), ["first"]);
    assert!(matches!(
        fold.finish(
            &second,
            first.snapshot(),
            difference().await.unwrap(),
            limits(),
            ready(Err(ReadError::Incomplete))
        )
        .await,
        Err(ReadError::Incomplete)
    ));
    assert_eq!(*fold.committed.state.0.lock().unwrap(), ["first"]);
    assert_eq!(
        *fold
            .read(&second, limits(), limits())
            .await
            .unwrap()
            .0
            .lock()
            .unwrap(),
        ["first", "second"]
    );
}

#[tokio::test]
async fn malformed_difference_never_replaces_committed_prefix() {
    let (instance, db, key) = database().await;
    let reader = StateReader::new(&instance, &key);
    let first = append(&db, None, "first").await;
    let second = append(&db, Some(&first), "second").await;
    let third = append(&db, Some(&second), "third").await;
    let tx = db.new_transaction_at(third.snapshot()).await.unwrap();
    let mut fold = StoreFold::<LogStore>::new(
        StateReader::new(&instance, &key),
        db.root_id().clone(),
        "x".into(),
        registration(&tx, "x").await,
        None,
    );
    fold.read(&first, limits(), limits()).await.unwrap();
    let difference = || reader.read_store_difference(&third, "x", first.snapshot(), limits());
    for (corrupt, expected) in [
        (0, "missing or invalid Store parent"),
        (1, "invalid Store replay order"),
        (2, "Store difference frontier mismatch"),
        (3, "Store difference binding mismatch"),
        (4, "Store difference base mismatch"),
    ] {
        let mut delta = difference().await.unwrap();
        match corrupt {
            0 => {
                delta.entries.remove(0);
            }
            1 => delta.entries.push(delta.entries[0].clone()),
            2 => delta.frontier = second.snapshot().clone(),
            3 => {
                delta.registration.set("type", "wrong:v0");
            }
            4 => delta.base = second.snapshot().clone(),
            _ => unreachable!(),
        }
        assert!(
            matches!(fold.finish(&third, first.snapshot(), delta, limits(), ready(Ok(()))).await,
            Err(ReadError::InvalidData(reason)) if reason == expected)
        );
        assert_eq!(*fold.committed.state.0.lock().unwrap(), ["first"]);
    }
    for local in [
        ReadLimits {
            max_discovered: 2,
            ..limits()
        },
        ReadLimits {
            max_edges: 1,
            ..limits()
        },
        ReadLimits {
            max_tips: 3,
            ..limits()
        },
        ReadLimits {
            deadline: Instant::now(),
            ..limits()
        },
    ] {
        assert!(matches!(
            fold.read(&third, limits(), local).await,
            Err(ReadError::LocalLimit)
        ));
        assert_eq!(*fold.committed.state.0.lock().unwrap(), ["first"]);
    }
    // A foreign Tree's Entry would force in_tree to hash a cold Entry.
    // Refuse it on byte budget first, but still enforce membership if it fits.
    let (foreign_instance, foreign_db, foreign_key) = database().await;
    let foreign_cut = append(&foreign_db, None, "foreign").await;
    let foreign_delta = StateReader::new(&foreign_instance, &foreign_key)
        .read_store_difference(&foreign_cut, "x", &Snapshot::default(), limits())
        .await
        .unwrap();
    assert_eq!(foreign_delta.entries.len(), 1);
    let foreign_json = serde_json::to_vec(&foreign_delta.entries[0]).unwrap();
    let tips = fold.committed.tips.clone();
    let heights = fold.committed.heights.clone();
    let last = fold.committed.last.clone();
    for max_bytes in [0, limits().max_bytes] {
        let mut delta = difference().await.unwrap();
        delta.entries[0] = serde_json::from_slice(&foreign_json).unwrap();
        let error = fold
            .finish(
                &third,
                first.snapshot(),
                delta,
                ReadLimits {
                    max_bytes,
                    ..limits()
                },
                ready(Ok(())),
            )
            .await
            .err()
            .expect("foreign contribution must be refused");
        assert!(
            matches!(
                (max_bytes, &error),
                (0, ReadError::LocalLimit)
                    | (1.., ReadError::InvalidData("foreign Store contribution"))
            ),
            "byte budget {max_bytes}: {error:?}"
        );
        assert_eq!(*fold.committed.state.0.lock().unwrap(), ["first"]);
        assert_eq!(fold.committed.tips, tips);
        assert_eq!(fold.committed.heights, heights);
        assert_eq!(fold.committed.last, last);
    }

    let delta = difference().await.unwrap();
    assert_eq!(delta.entries.len(), 2);
    let bytes = delta
        .entries
        .iter()
        .map(|e| e.canonical_bytes().unwrap().len())
        .sum::<usize>();
    // Deserialization does not retain the memo shared by id_ref and the
    // length check. Both entries fit individually; the sum is the limit.
    let cold_difference = async || {
        let mut delta = difference().await.unwrap();
        delta.entries =
            serde_json::from_slice(&serde_json::to_vec(&delta.entries).unwrap()).unwrap();
        delta
    };
    assert!(matches!(
        fold.finish(
            &third,
            first.snapshot(),
            cold_difference().await,
            ReadLimits {
                max_bytes: bytes - 1,
                ..limits()
            },
            ready(Ok(())),
        )
        .await,
        Err(ReadError::LocalLimit)
    ));
    assert_eq!(*fold.committed.state.0.lock().unwrap(), ["first"]);
    let replayed = fold
        .finish(
            &third,
            first.snapshot(),
            cold_difference().await,
            ReadLimits {
                max_bytes: bytes,
                ..limits()
            },
            ready(Ok(())),
        )
        .await
        .unwrap();
    assert_eq!(*replayed.0.lock().unwrap(), ["first", "second", "third"]);
}
