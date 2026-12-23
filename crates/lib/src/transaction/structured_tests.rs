//! Private-boundary controls: verification status, staged raw bytes and encrypted
//! application failures cannot be reached through a public raw writer.
use super::*;
use crate::{
    Instance, NewAccount,
    backend::{CacheScope, StoreStateRequest, database::InMemory},
    crdt::{Lww, dag_cbor},
    store::{
        PasswordStore, StoreError, StructuredStore,
        schema::{StructuredState, StructuredType},
        state,
    },
};
use std::sync::atomic::AtomicUsize;

macro_rules! structured_type {
    ($name:ident, $id:literal, $data:ty) => {
        struct $name;
        impl StructuredType for $name {
            const TYPE_ID: &'static str = $id;
            type Data = $data;
            fn grammar(_: &[Doc]) -> Result<Doc> {
                Ok(Doc::new())
            }
        }
    };
}

structured_type!(A, "private:v0.1", Lww<u64>);
structured_type!(B, "private:v0.2", Lww<u64>);
type S<T = A> = StructuredStore<T>;

async fn database() -> (Instance, Database) {
    let (instance, _) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
            .await
            .unwrap();
    let (key, _) = crate::auth::crypto::generate_keypair();
    let db = Database::create(&instance, key, Doc::new()).await.unwrap();
    (instance, db)
}

fn request<T: StructuredType>(
    db: &Database,
    tx: &Transaction,
    store: &str,
    boundary: &Snapshot,
) -> StoreStateRequest {
    state::opaque_request(
        db.root_id(),
        store,
        tx.encrypted_projection_descriptor(store, S::<T>::state_model().descriptor()),
        boundary.store_cache_key_bytes(),
        CacheScope::Shared,
    )
}

async fn seed(db: &Database, request: StoreStateRequest, bytes: Vec<u8>) {
    let token = db.ops().begin_store_state_staging(request).await.unwrap();
    db.ops()
        .stage_store_state_records(
            &token,
            BTreeMap::from([(state::OPAQUE_STATE_KEY.to_vec(), Some(bytes))]),
        )
        .await
        .unwrap();
    db.ops().publish_store_state(token).await.unwrap();
}

fn assert_history_unavailable(error: Error) {
    assert!(
        matches!(&error, Error::Store(e) if matches!(**e, StoreError::HistoryUnavailable { .. })),
        "{error}"
    );
}

#[tokio::test]
async fn structured_present_empty_staging_is_not_absence() {
    let (_instance, db) = database().await;
    let tx = db.new_transaction().await.unwrap();
    let s = tx.get_store::<S>("subject").await.unwrap();
    tx.update_subtree("subject", Vec::new()).await.unwrap();
    assert!(s.read().await.is_err());
    assert!(s.local_data().is_err());
    assert!(s.apply(Lww::Set(1)).await.is_err());
    let before = db.snapshot().await.unwrap();
    assert!(
        tx.commit().await.is_err(),
        "the Type check must run before empty-Store cleanup"
    );
    assert_eq!(db.snapshot().await.unwrap(), before);
}

#[tokio::test]
async fn structured_replaced_staging_loses_its_encoder() {
    let (_instance, db) = database().await;
    for bytes in [dag_cbor::encode(&Lww::Set(2u64)).unwrap(), Vec::new()] {
        let tx = db.new_transaction().await.unwrap();
        let s = tx.get_store::<S>("subject").await.unwrap();
        s.apply(Lww::Set(1)).await.unwrap();
        tx.update_subtree("subject", bytes).await.unwrap();
        assert!(s.local_data().is_err());
        assert!(tx.commit().await.is_err());
    }
}

#[tokio::test]
async fn structured_commit_freezes_before_the_first_await() {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Path {
        Ordinary,
        Mixed,
        Wrapped,
    }
    for path in [Path::Ordinary, Path::Mixed, Path::Wrapped] {
        let (_instance, db) = database().await;
        let tx = db.new_transaction().await.unwrap();
        let ordinary = tx
            .get_store::<crate::store::DocStore>("ordinary")
            .await
            .unwrap();
        ordinary.set("key", "original").await.unwrap();
        let mixed = if path == Path::Mixed {
            let existing = tx.get_store::<S>("existing").await.unwrap();
            existing.apply(Lww::Set(1)).await.unwrap();
            Some(existing)
        } else {
            None
        };
        let mut secret = if path == Path::Wrapped {
            let mut secret = tx.get_store::<PasswordStore<S>>("secret").await.unwrap();
            secret.initialize("password", Doc::new()).await.unwrap();
            secret
                .inner()
                .await
                .unwrap()
                .apply(Lww::Set(1))
                .await
                .unwrap();
            Some(secret)
        } else {
            None
        };
        let mut pending = tx
            .get_store::<PasswordStore<crate::store::DocStore>>("pending")
            .await
            .unwrap();
        let writer = tx.clone();
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
        *tx.snapshot_pause.lock().unwrap() = Some((entered_tx, resume_rx));
        let commit = tokio::spawn(async move { tx.commit().await });
        entered_rx.await.unwrap();
        let late = async {
            writer
                .get_store::<S>("subject")
                .await?
                .apply(Lww::Set(7))
                .await?;
            S::<B>::declare(&writer, "subject", Doc::new()).await
        }
        .await;
        assert!(late.is_err());
        assert!(pending.initialize("password", Doc::new()).await.is_err());
        assert!(!pending.is_initialized());
        assert!(pending.inner().await.is_err());
        assert!(ordinary.set("key", "late").await.is_err());
        if let Some(existing) = mixed {
            assert!(existing.apply(Lww::Set(2)).await.is_err());
            assert!(
                S::<B>::declare(&writer, "existing", Doc::new())
                    .await
                    .is_err()
            );
        }
        if let Some(secret) = secret.take() {
            assert!(secret.declare_inner::<S<B>>(Doc::new()).await.is_err());
        }
        resume_tx.send(()).unwrap();
        let id = commit.await.unwrap().unwrap();
        let entry = db.get_entry(&id).await.unwrap();
        assert!(entry.data("subject").is_err());
        let index = Doc::decode(entry.data("_index").unwrap()).unwrap();
        assert!(index.get_literal("subject").is_none());
        let row = index.get_literal("pending").unwrap().as_doc().unwrap();
        assert!(row.get("config").unwrap().as_doc().unwrap().is_empty());
        assert_eq!(entry.data("existing").is_ok(), path == Path::Mixed);
        assert_eq!(entry.data("secret").is_ok(), path == Path::Wrapped);
        assert_eq!(
            Doc::decode(entry.data("ordinary").unwrap())
                .unwrap()
                .get("key")
                .unwrap()
                .as_text(),
            Some("original")
        );
        if path == Path::Mixed {
            let check = db.new_transaction().await.unwrap();
            assert_eq!(
                check
                    .inspect_contribution("existing", &id)
                    .await
                    .unwrap()
                    .unwrap()
                    .type_id,
                A::TYPE_ID
            );
            assert_eq!(
                check
                    .get_store::<S>("existing")
                    .await
                    .unwrap()
                    .read()
                    .await
                    .unwrap()
                    .into_value(),
                Lww::Set(1)
            );
        }
    }
}

#[tokio::test]
async fn structured_clones_cannot_change_a_transaction_that_is_committing() {
    let (_instance, db) = database().await;
    let mut tx = db.new_transaction().await.unwrap();
    let s = tx.get_store::<S>("subject").await.unwrap();
    s.apply(Lww::Set(1)).await.unwrap();
    assert!(tx.freeze_staging().unwrap());
    assert!(s.apply(Lww::Set(2)).await.is_err());
    assert!(
        S::<B>::declare(s.transaction(), "subject", Doc::new())
            .await
            .is_err()
    );
    assert!(s.set_config(Doc::new()).await.is_err());
}

#[tokio::test]
async fn structured_commit_rejects_public_config_writer_for_password_type() {
    assert_public_config_writer_refused(false).await;
}

#[tokio::test]
async fn structured_commit_rejects_public_config_writer_with_encrypted_data() {
    assert_public_config_writer_refused(true).await;
}

async fn assert_public_config_writer_refused(with_data: bool) {
    type Wrapped = PasswordStore<S>;
    let (_instance, db) = database().await;
    let tx = db.new_transaction().await.unwrap();
    let mut wrapped = tx.get_store::<Wrapped>("subject").await.unwrap();
    wrapped
        .initialize("test-password", Doc::new())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let before = db.snapshot().await.unwrap();

    let tx = db.new_transaction().await.unwrap();
    let mut wrapped = tx.get_store::<Wrapped>("subject").await.unwrap();
    wrapped.open("test-password").unwrap();
    let inner = wrapped.inner().await.unwrap();
    assert!(inner.set_config(Doc::new()).await.is_err());
    if with_data {
        inner.apply(Lww::Set(7)).await.unwrap();
    }
    // Exercise the finalization policy with synthetic attribution metadata,
    // without putting a plaintext config patch in the Entry builder.
    tx.literal_registrations
        .lock()
        .unwrap()
        .insert("subject".into());
    tx.structured_config_writers
        .lock()
        .unwrap()
        .insert("subject".into(), BTreeSet::from([A::TYPE_ID]));
    assert!(tx.commit().await.is_err());
    assert_eq!(db.snapshot().await.unwrap(), before);
}

#[tokio::test]
async fn structured_historical_cache_does_not_admit_an_out_of_cut_store_parent() {
    let (_instance, db) = database().await;
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<S>("subject").await.unwrap();
    let declaration = tx.commit().await.unwrap();
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<S>("subject")
        .await
        .unwrap()
        .apply(Lww::Set(7))
        .await
        .unwrap();
    let outside = db.get_entry(&tx.commit().await.unwrap()).await.unwrap();

    // Normal admission does not allow this edge: the two contributions are
    // main siblings, but the injected sibling consumes `outside` in the Store.
    // Consume the declaration's Store branch directly too. Otherwise it
    // remains an extra tip in the narrow cut where `outside` is absent.
    let mut parents = outside.subtree_parents("subject").unwrap();
    parents.push(outside.id());
    let entry = Entry::builder(db.root_id().clone())
        .add_parent(declaration)
        .set_height(outside.height())
        .set_subtree_parents("subject", parents)
        .set_subtree_height(
            "subject",
            Some(outside.subtree_height("subject").unwrap() + 1),
        )
        .set_subtree_data("subject", dag_cbor::encode(&Lww::<u64>::NoOp).unwrap())
        .build()
        .unwrap();
    let id = entry.id();
    let narrow = Snapshot::from([id.clone()]);
    let full = Snapshot::from([id.clone(), outside.id()]);
    let engine = db.ops().local_engine().unwrap();
    engine.put(entry).await.unwrap();
    engine
        .update_verification_status(&id, VerificationStatus::Verified)
        .await
        .unwrap();
    assert_eq!(engine.verified_snapshot(db.root_id()).await.unwrap(), full);
    for cut in [&full, &narrow] {
        assert_eq!(
            db.ops()
                .store_snapshot_at(db.root_id(), "subject", cut)
                .await
                .unwrap(),
            narrow,
            "both main cuts must select the same Store tips"
        );
    }

    let tx = db.new_transaction_at(&full).await.unwrap();
    let store = S::<A>::load(&tx, "subject".into()).await.unwrap();
    assert_eq!(store.read().await.unwrap().into_value(), Lww::Set(7));

    let tx = db.new_transaction_at(&narrow).await.unwrap();
    let req = request::<A>(&db, &tx, "subject", &narrow);
    assert!(state::load_cached(db.ops(), &req).await.unwrap().is_some());
    let store = S::<A>::load(&tx, "subject".into()).await.unwrap();
    assert_history_unavailable(store.read().await.err().unwrap());
}

#[tokio::test]
async fn structured_exact_historical_cache_matches_cold_joined_and_branch_reads() {
    let (_instance, db) = database().await;
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<S>("subject").await.unwrap();
    let base = Snapshot::from([tx.commit().await.unwrap()]);
    let mut branches = Vec::new();
    for value in [3, 7] {
        let tx = db.new_transaction_at(&base).await.unwrap();
        tx.get_store::<S>("subject")
            .await
            .unwrap()
            .apply(Lww::Set(value))
            .await
            .unwrap();
        branches.push(tx.commit().await.unwrap());
    }
    // The siblings have equal Store height, so the later ID wins the replay.
    // Read the other branch alone to distinguish its state from the join's.
    let (branch_index, branch_value, joined_value) = if branches[0] < branches[1] {
        (0, 3, 7)
    } else {
        (1, 7, 3)
    };
    let branch = Snapshot::from([branches[branch_index].clone()]);
    let joined = Snapshot::from(branches);
    assert_eq!(db.snapshot().await.unwrap(), joined);
    let tx = db.new_transaction_at(&joined).await.unwrap();
    tx.get_store::<S>("subject")
        .await
        .unwrap()
        .apply(Lww::Set(9))
        .await
        .unwrap();
    let latest = Snapshot::from([tx.commit().await.unwrap()]);
    assert_eq!(db.snapshot().await.unwrap(), latest);

    let engine = db.ops().local_engine().unwrap();
    for (cut, expected) in [(&joined, joined_value), (&branch, branch_value)] {
        let tx = db.new_transaction_at(cut).await.unwrap();
        let store = S::<A>::load(&tx, "subject".into()).await.unwrap();
        assert_eq!(store.read().await.unwrap().into_value(), Lww::Set(expected));
        let req = request::<A>(&db, &tx, "subject", cut);
        for warm in [true, false] {
            if !warm {
                engine.clear_derived_store_state().await.unwrap();
            }
            assert_eq!(
                state::load_cached(db.ops(), &req).await.unwrap().is_some(),
                warm
            );
            let tx = db.new_transaction_at(cut).await.unwrap();
            let store = S::<A>::load(&tx, "subject".into()).await.unwrap();
            assert_eq!(
                store.read().await.unwrap().into_value(),
                Lww::Set(expected),
                "warm {warm}"
            );
        }
    }
}

#[tokio::test]
async fn structured_warm_cache_cannot_replace_verified_history() {
    let (_instance, db) = database().await;
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<S>("subject").await.unwrap();
    let declaration = tx.commit().await.unwrap();
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<S>("subject")
        .await
        .unwrap()
        .apply(Lww::Set(7))
        .await
        .unwrap();
    let contribution = tx.commit().await.unwrap();
    let boundary = Snapshot::from([contribution.clone()]);
    let captured = db.new_transaction_at(&boundary).await.unwrap();
    let store = captured.get_store::<S>("subject").await.unwrap();
    assert_eq!(store.read().await.unwrap().into_value(), Lww::Set(7));
    let req = request::<A>(&db, &captured, "subject", &boundary);
    assert!(state::load_cached(db.ops(), &req).await.unwrap().is_some());
    // Warm the independent writer checkpoint at the very same tip.
    captured.check_settings_type("subject", true).await.unwrap();
    // Make this an exact historical hit. Demote the declaration after the
    // witness loads and Store-tip check but before the final proof recheck.
    let later = db.new_transaction().await.unwrap();
    later
        .get_store::<S>("subject")
        .await
        .unwrap()
        .apply(Lww::Set(8))
        .await
        .unwrap();
    later.commit().await.unwrap();
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let (resume_tx, resume_rx) = tokio::sync::oneshot::channel();
    *captured.snapshot_pause.lock().unwrap() = Some((entered_tx, resume_rx));
    let demote = async {
        entered_rx.await.unwrap();
        db.ops()
            .local_engine()
            .unwrap()
            .update_verification_status(&declaration, VerificationStatus::Unverified)
            .await
            .unwrap();
        resume_tx.send(()).unwrap();
    };
    let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(store.read(), demote)
    })
    .await
    .unwrap();
    assert_history_unavailable(result.err().unwrap());
    assert!(
        state::load_cached(db.ops(), &req).await.unwrap().is_some(),
        "the optional cache still exists"
    );
    assert_history_unavailable(
        captured
            .check_settings_type("subject", true)
            .await
            .unwrap_err(),
    );
    assert_history_unavailable(store.read().await.err().unwrap());
    assert_history_unavailable(S::<A>::open(&captured, "subject").await.err().unwrap());
    assert_history_unavailable(captured.get_store::<S>("absent").await.err().unwrap());
    let fresh = db.new_transaction_at(&boundary).await.unwrap();
    let store = S::<A>::load(&fresh, "subject".into()).await.unwrap();
    for _ in 0..2 {
        assert_history_unavailable(store.read().await.err().unwrap());
    }
    // Incomplete proof is not reported as a Store that never had a Type.
    assert_history_unavailable(
        captured
            .inspect_contribution("subject", &contribution)
            .await
            .unwrap_err(),
    );
}

#[tokio::test]
async fn structured_historical_gate_precedes_application_decode_and_staging() {
    static DECODE: AtomicUsize = AtomicUsize::new(0);
    #[derive(Clone, Default, Serialize)]
    #[serde(transparent)]
    struct Observed(Lww<u64>);
    impl<'de> Deserialize<'de> for Observed {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
            DECODE.fetch_add(1, Ordering::SeqCst);
            Lww::deserialize(d).map(Self)
        }
    }
    impl CRDT for Observed {
        fn merge(&self, other: &Self) -> Result<Self> {
            self.0.merge(&other.0).map(Self)
        }
    }
    structured_type!(WatchA, "private:v0.1", Observed);
    structured_type!(WatchB, "private:v0.2", Observed);

    let (_instance, db) = database().await;
    let tx = db.new_transaction().await.unwrap();
    let b = tx.get_store::<S<B>>("subject").await.unwrap();
    b.apply(Lww::Set(7)).await.unwrap();
    let committed = tx.commit().await.unwrap();
    for warm in [false, true] {
        let tx = db.new_transaction().await.unwrap();
        let wrong = S::<WatchA>::load(&tx, "subject".into()).await.unwrap();
        assert!(wrong.read().await.is_err(), "warm {warm}");
        assert!(wrong.apply(Observed(Lww::Set(8))).await.is_err());
        assert!(wrong.local_data().unwrap().is_none());
        assert_eq!(
            tx.inspect_contribution("subject", &committed)
                .await
                .unwrap()
                .unwrap()
                .type_id,
            B::TYPE_ID
        );
        assert_eq!(DECODE.swap(0, Ordering::SeqCst), 0);
        let right = tx.get_store::<S<WatchB>>("subject").await.unwrap();
        assert_eq!(right.read().await.unwrap().into_value().0, Lww::Set(7));
        assert!(
            DECODE.swap(0, Ordering::SeqCst) > 0,
            "the matching Type does decode"
        );
    }
}

#[derive(Clone, Default, Serialize)]
#[serde(transparent)]
struct Malicious(u64);
impl<'de> Deserialize<'de> for Malicious {
    fn deserialize<D: serde::Deserializer<'de>>(_: D) -> std::result::Result<Self, D::Error> {
        Err(serde::de::Error::custom("private-application-error"))
    }
}
impl CRDT for Malicious {
    fn merge(&self, _: &Self) -> Result<Self> {
        panic!("malformed data must not reach merge")
    }
}
structured_type!(Bad, "private:v0.1", Malicious);
structured_type!(Good, "private:v0.1", Plain);

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
struct Plain(u64);
impl CRDT for Plain {
    fn merge(&self, other: &Self) -> Result<Self> {
        Ok(other.clone())
    }
}

#[tokio::test]
async fn structured_encrypted_replay_and_cache_errors_are_redacted() {
    let (_instance, db) = database().await;
    let tx = db.new_transaction().await.unwrap();
    let mut wrapped = tx
        .get_store::<PasswordStore<S<Good>>>("secret")
        .await
        .unwrap();
    wrapped.initialize("pass", Doc::new()).await.unwrap();
    let inner = wrapped.inner().await.unwrap();
    inner.apply(Plain(1)).await.unwrap();
    let id = tx.commit().await.unwrap();
    let tx = db.new_transaction().await.unwrap();
    let mut wrapped = tx
        .get_store::<PasswordStore<S<Bad>>>("secret")
        .await
        .unwrap();
    wrapped.open("pass").unwrap();
    let s = wrapped.inner().await.unwrap();
    let check = |error: Error| {
        for text in [error.to_string(), format!("{error:?}")] {
            assert!(!text.contains("private"), "{text}");
        }
    };
    check(s.read().await.err().unwrap()); // cold replay
    // A direct load of another Type on the unlocked Store is gated and redacted.
    let other = S::<B>::load(&tx, "secret".into()).await.unwrap();
    check(other.read().await.err().unwrap());
    let req = request::<Bad>(&db, &tx, "secret", &Snapshot::from([id]));
    assert_eq!(
        req.projection.name,
        "eidetica/password/eidetica/structured-opaque"
    );
    let encrypted = tx
        .encrypt_if_needed(
            "secret",
            &StructuredState::<Good>::new(Plain(1))
                .encode_cached()
                .unwrap(),
        )
        .unwrap();
    seed(&db, req, encrypted).await;
    check(s.read().await.err().unwrap()); // exact cache
}
