//! Signed adversarial Store edges exercise acceptance, not raw storage.
use eidetica::{
    Database, Entry, Error, Instance, NewAccount, Snapshot,
    auth::{
        crypto::{PrivateKey, verify_entry_signature},
        types::{AuthKey, Permission, SigKey},
    },
    backend::{BackendError, VerificationStatus},
    constants::SETTINGS,
    crdt::{Doc, Lww, Map, dag_cbor, doc::Value},
    database::scoped::{
        Decision, EntryVerification, Rejection, ScopedError, ScopedOutcome, Selection,
    },
    entry::ID,
    store::{DocStore, StructuredStore, schema::StructuredType},
};

use crate::helpers::{LocalBackendTestExt, test_backend};

struct Fixture {
    instance: Instance,
    db: Database,
    key: PrivateKey,
}

impl Fixture {
    async fn new() -> Self {
        Self::with_backend(test_backend().await).await
    }

    async fn with_backend(backend: Box<dyn eidetica::backend::BackendImpl>) -> Self {
        let (instance, _) = Instance::create_backend(backend, NewAccount::passwordless("admin"))
            .await
            .unwrap();
        let key = PrivateKey::generate();
        let db = Database::create(&instance, key.clone(), Doc::new())
            .await
            .unwrap();
        Self { instance, db, key }
    }

    fn entry(
        &self,
        main: &[ID],
        store: &str,
        parents: &[ID],
        height: u64,
        store_height: Option<u64>,
    ) -> Entry {
        let mut data = Doc::new();
        data.set(format!("entry_{height}"), "present");
        self.build_entry(main, height, |builder| {
            builder.set_subtree_data_mut(store, serde_json::to_vec(&data).unwrap());
            builder.set_subtree_parents_mut(store, parents.to_vec());
            builder.set_subtree_height_mut(store, store_height);
        })
    }

    fn build_entry(
        &self,
        main: &[ID],
        height: u64,
        configure: impl FnOnce(&mut eidetica::entry::EntryBuilder),
    ) -> Entry {
        let mut builder = Entry::builder(self.db.root_id().clone())
            .set_parents(main.to_vec())
            .set_height(height)
            .set_metadata(
                serde_json::to_vec(&serde_json::json!({
                    "settings_tips": [self.db.root_id()], "entropy": null
                }))
                .unwrap(),
            );
        configure(&mut builder);
        let entry = builder
            .build()
            .unwrap()
            .with_auth(|auth| auth.key = SigKey::from_pubkey(&self.key.public_key()))
            .sign(&self.key)
            .unwrap();
        verify_entry_signature(&entry, &self.key.public_key()).unwrap();
        entry
    }

    async fn status(&self, entry: &Entry) -> VerificationStatus {
        self.instance
            .backend()
            .get_verification_status(&entry.id())
            .await
            .unwrap()
    }

    async fn ingest(&self, entry: &Entry, status: VerificationStatus) {
        self.instance.backend().put(entry.clone()).await.unwrap();
        self.db.verify().await.unwrap();
        assert_eq!(
            self.status(entry).await,
            status,
            "main {:?}; Store {:?}; height {}",
            entry.parents(),
            entry.subtree_parents("data"),
            entry.height()
        );
        assert_eq!(
            self.instance.backend().get(&entry.id()).await.unwrap(),
            *entry,
            "raw bytes survive any verdict"
        );
    }

    async fn first(&self) -> Entry {
        let first = self.entry(&[self.db.root_id().clone()], "data", &[], 1, None);
        self.ingest(&first, VerificationStatus::Verified).await;
        first
    }
}

#[tokio::test]
async fn test_store_verification_rejects_sibling_and_wrong_targets() {
    let f = Fixture::new().await;
    let first = f.first().await;
    let sibling = f.entry(&[f.db.root_id().clone()], "data", &[], 2, None);
    f.ingest(&sibling, VerificationStatus::Verified).await;
    let other = f.entry(&[first.id()], "other", &[], 3, None);
    f.ingest(&other, VerificationStatus::Verified).await;
    let foreign = Fixture::new().await;
    let foreign_entry = foreign.first().await;
    f.instance
        .backend()
        .put(foreign_entry.clone())
        .await
        .unwrap();

    for target in [
        sibling.id(),
        other.id(),
        foreign_entry.id(),
        ID::from_bytes("absent-store-parent"),
    ] {
        let invalid = f.entry(&[other.id()], "data", &[target], 10, None);
        f.ingest(&invalid, VerificationStatus::Failed).await;
    }
}

#[tokio::test]
async fn test_store_verification_allows_omitted_nonmaximal_and_redundant_parents() {
    let f = Fixture::new().await;
    let first = f.first().await;
    let a = f.entry(&[first.id()], "data", &[first.id()], 2, None);
    let b = f.entry(&[first.id()], "data", &[first.id()], 3, None);
    for entry in [&a, &b] {
        f.ingest(entry, VerificationStatus::Verified).await;
    }
    for parents in [
        vec![],
        vec![a.id()],
        vec![first.id()],
        vec![first.id(), a.id(), b.id()],
    ] {
        let valid = f.entry(&[a.id(), b.id()], "data", &parents, 10, None);
        f.ingest(&valid, VerificationStatus::Verified).await;
    }
    for parents in [vec![a.id(), b.id()], vec![b.id(), a.id()]] {
        let valid = f.entry(&[b.id(), a.id()], "data", &parents, 10, None);
        f.ingest(&valid, VerificationStatus::Verified).await;
    }
    // Redundant main parents do not change the ordinary Store-parent contract.
    let valid = f.entry(&[first.id(), a.id()], "data", &[a.id()], 11, None);
    f.ingest(&valid, VerificationStatus::Verified).await;
}

#[tokio::test]
async fn test_store_verification_preserves_untouched_stores_and_first_creation() {
    let f = Fixture::new().await;
    let root = f.db.get_root().await.unwrap();
    assert_eq!(f.status(&root).await, VerificationStatus::Verified);
    assert!(root.subtree_parents("_settings").unwrap().is_empty());
    let first = f.first().await;
    let middle = f.entry(&[first.id()], "other", &[], 2, None);
    f.ingest(&middle, VerificationStatus::Verified).await;
    let valid = f.entry(&[middle.id()], "data", &[first.id()], 3, Some(50));
    f.ingest(&valid, VerificationStatus::Verified).await;
    let omitted = f.entry(&[middle.id()], "data", &[], 3, None);
    f.ingest(&omitted, VerificationStatus::Verified).await;
}

#[tokio::test]
async fn test_store_verification_checks_effective_heights_not_main_heights() {
    for parent_height in [None, Some(100)] {
        let f = Fixture::new().await;
        let first = f.entry(&[f.db.root_id().clone()], "data", &[], 1, parent_height);
        f.ingest(&first, VerificationStatus::Verified).await;
        let effective = first.subtree_height("data").unwrap();
        for height in [Some(effective), Some(effective - 1)] {
            let invalid = f.entry(&[first.id()], "data", &[first.id()], 10, height);
            f.ingest(&invalid, VerificationStatus::Failed).await;
        }
        let gap = f.entry(
            &[first.id()],
            "data",
            &[first.id()],
            10,
            Some(effective + 50),
        );
        f.ingest(&gap, VerificationStatus::Verified).await;
        let inherited = f.entry(&[first.id()], "data", &[first.id()], effective + 1, None);
        f.ingest(&inherited, VerificationStatus::Verified).await;
        if parent_height.is_some() {
            let invalid = f.entry(&[first.id()], "data", &[first.id()], 2, None);
            f.ingest(&invalid, VerificationStatus::Failed).await;
        }
    }
}

#[tokio::test]
async fn test_store_verification_retry_propagates_failure_and_retains_raw_entries() {
    for valid in [false, true] {
        let f = Fixture::new().await;
        let first = f.first().await;
        let late = f.entry(&[first.id()], "data", &[first.id()], 2, Some(100));
        let child = f.entry(
            &[late.id()],
            "data",
            &[late.id()],
            3,
            Some(100 + u64::from(valid)),
        );
        let descendant = f.entry(&[child.id()], "data", &[child.id()], 4, Some(200));
        for entry in [&descendant, &child] {
            f.ingest(entry, VerificationStatus::Unverified).await;
        }
        // Bytes alone are not proof: even a held but Unverified parent blocks.
        f.instance.backend().put(late.clone()).await.unwrap();
        assert_eq!(f.status(&late).await, VerificationStatus::Unverified);
        assert_eq!(f.status(&child).await, VerificationStatus::Unverified);
        f.db.verify().await.unwrap();
        assert_eq!(f.status(&late).await, VerificationStatus::Verified);
        let expected = if valid {
            VerificationStatus::Verified
        } else {
            VerificationStatus::Failed
        };
        for entry in [&child, &descendant] {
            f.ingest(entry, expected).await;
        }
        let tips = f.db.snapshot().await.unwrap();
        assert_eq!(tips.contains(&descendant.id()), valid);
        assert_eq!(tips.contains(&late.id()), !valid);
    }
}

#[tokio::test]
async fn test_store_verification_invalid_evidence_beats_incomplete_ancestry() {
    let f = Fixture::new().await;
    let first = f.first().await;
    let missing = ID::from_bytes("missing-main-parent");
    for main in [vec![first.id(), missing.clone()], vec![missing, first.id()]] {
        let invalid = f.entry(&main, "data", &[first.id()], 10, Some(1));
        f.ingest(&invalid, VerificationStatus::Failed).await;
        // An independent ordinary Store root is valid, but must wait for its
        // entire main ancestry like any other Entry.
        let omitted = f.entry(&main, "data", &[], 10, Some(100));
        f.ingest(&omitted, VerificationStatus::Unverified).await;
        let invalid_settings = f.entry(&main, "_settings", &[], 10, None);
        f.ingest(&invalid_settings, VerificationStatus::Failed)
            .await;
    }
}

#[tokio::test]
async fn test_store_verification_incomplete_cut_is_not_an_empty_frontier() {
    let f = Fixture::new().await;
    let late = f.entry(&[f.db.root_id().clone()], "data", &[], 1, None);
    let omitted = f.entry(&[late.id()], "data", &[], 2, None);
    let valid = f.entry(&[late.id()], "data", &[late.id()], 2, None);
    for entry in [&omitted, &valid] {
        f.ingest(entry, VerificationStatus::Unverified).await;
    }
    f.ingest(&late, VerificationStatus::Verified).await;
    assert_eq!(f.status(&omitted).await, VerificationStatus::Verified);
    assert_eq!(f.status(&valid).await, VerificationStatus::Verified);
    assert_eq!(
        f.db.snapshot().await.unwrap(),
        Snapshot::from([omitted.id(), valid.id()])
    );
}

/// Main ancestry observes B but does not consume B's Store contribution.
/// Exercise acceptance, snapshot discovery, cold/warm reads and authored joins.
#[tokio::test]
async fn test_store_verification_main_descendant_keeps_unconsumed_tip() {
    let f = Fixture::new().await;
    let a = f.first().await;
    let b = f.entry(&[a.id()], "data", &[a.id()], 2, None);
    let c = f.entry(&[b.id()], "data", &[a.id()], 3, None);
    f.ingest(&b, VerificationStatus::Verified).await;
    f.ingest(&c, VerificationStatus::Verified).await;
    assert_eq!(f.db.snapshot().await.unwrap(), Snapshot::from([c.id()]));
    let frontier = Snapshot::from([b.id(), c.id()]);
    let backend = f.instance.backend();
    assert_eq!(
        backend
            .store_snapshot(f.db.root_id(), "data")
            .await
            .unwrap(),
        frontier
    );
    for boundary in [
        Snapshot::from([c.id()]),
        Snapshot::from([a.id(), b.id(), c.id()]),
    ] {
        assert_eq!(
            backend
                .store_snapshot_at(f.db.root_id(), "data", &boundary)
                .await
                .unwrap(),
            frontier
        );
    }
    let middle = f.entry(&[c.id()], "other", &[], 4, None);
    f.ingest(&middle, VerificationStatus::Verified).await;
    assert_eq!(
        backend
            .store_snapshot_at(f.db.root_id(), "data", &Snapshot::from([middle.id()]))
            .await
            .unwrap(),
        frontier
    );
    for _ in 0..2 {
        let view = f.db.get_store_viewer::<DocStore>("data").await.unwrap();
        for height in 1..=3 {
            assert_eq!(
                view.get(&format!("entry_{height}")).await.unwrap(),
                eidetica::crdt::doc::Value::Text("present".into())
            );
        }
    }
    // Ordinary transaction discovery must select BOTH tips, not just main C.
    let tx = f.db.new_transaction().await.unwrap();
    tx.get_store::<DocStore>("data")
        .await
        .unwrap()
        .set("joined", "yes")
        .await
        .unwrap();
    let join = tx.commit().await.unwrap();
    let joined = backend.get(&join).await.unwrap();
    assert_eq!(
        Snapshot::from(joined.subtree_parents("data").unwrap()),
        frontier
    );
    assert_eq!(
        backend.get_verification_status(&join).await.unwrap(),
        VerificationStatus::Verified
    );
    assert_eq!(
        backend
            .store_snapshot_at(f.db.root_id(), "data", &f.db.snapshot().await.unwrap())
            .await
            .unwrap(),
        Snapshot::from([join])
    );
    let view = f.db.get_store_viewer::<DocStore>("data").await.unwrap();
    assert_eq!(
        view.get("entry_2").await.unwrap(),
        eidetica::crdt::doc::Value::Text("present".into())
    );
    assert_eq!(
        view.get("entry_3").await.unwrap(),
        eidetica::crdt::doc::Value::Text("present".into())
    );
}

/// Child-first sync must not mistake an unresolved main cut for an absent Store
/// parent; after the dependency arrives both independent Store tips are visible.
#[tokio::test]
async fn test_store_verification_independent_branch_dependency_retry() {
    let f = Fixture::new().await;
    let a = f.first().await;
    let b = f.entry(&[a.id()], "data", &[a.id()], 2, None);
    let c = f.entry(&[b.id()], "data", &[a.id()], 3, None);
    f.ingest(&c, VerificationStatus::Unverified).await;
    f.ingest(&b, VerificationStatus::Verified).await;
    assert_eq!(f.status(&c).await, VerificationStatus::Verified);
    assert_eq!(
        f.instance
            .backend()
            .store_snapshot_at(f.db.root_id(), "data", &f.db.snapshot().await.unwrap())
            .await
            .unwrap(),
        Snapshot::from([b.id(), c.id()])
    );
}

#[tokio::test]
#[cfg_attr(miri, ignore)]
async fn test_store_verification_branch_survives_reopen() {
    #[cfg(feature = "sqlite")]
    use eidetica::backend::database::Sqlite;
    #[cfg(feature = "postgres")]
    use eidetica::backend::database::SqlxBackend;
    use eidetica::backend::{BackendImpl, database::InMemory};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("branches");
    let modes = [
        Some("memory"),
        cfg!(feature = "sqlite").then_some("sqlite"),
        (cfg!(feature = "postgres") && std::env::var("TEST_BACKEND").as_deref() == Ok("postgres"))
            .then_some("postgres"),
    ];
    #[cfg(feature = "postgres")]
    let (pg_url, schema) = (
        std::env::var("TEST_POSTGRES_URL")
            .unwrap_or_else(|_| "postgres://localhost/eidetica_test".into()),
        format!("store_branch_{}", uuid::Uuid::new_v4().simple()),
    );
    for mode in modes.into_iter().flatten() {
        let backend: Box<dyn BackendImpl> = match mode {
            "memory" => Box::new(InMemory::new()),
            #[cfg(feature = "sqlite")]
            "sqlite" => Box::new(Sqlite::open(&path).await.unwrap()),
            #[cfg(feature = "postgres")]
            "postgres" => Box::new(
                SqlxBackend::test_connect_postgres_schema(&pg_url, schema.clone())
                    .await
                    .unwrap(),
            ),
            _ => unreachable!(),
        };
        let f = Fixture::with_backend(backend).await;
        let a = f.first().await;
        let b = f.entry(&[a.id()], "data", &[a.id()], 2, None);
        let c = f.entry(&[b.id()], "data", &[a.id()], 3, None);
        f.ingest(&b, VerificationStatus::Verified).await;
        f.ingest(&c, VerificationStatus::Verified).await;
        // Populate a real derived read before restart as well as retained tips.
        f.db.get_store_viewer::<DocStore>("data")
            .await
            .unwrap()
            .get("entry_2")
            .await
            .unwrap();
        let cut = Snapshot::from([c.id()]);
        let scoped =
            f.db.verify_scoped(&cut, named("data", c.id()))
                .await
                .unwrap();
        assert_eq!(scoped.entries[&b.id()].stores["data"], Decision::Unchecked);
        let root = f.db.root_id().clone();
        let key = f.key.clone();
        if mode == "memory" {
            f.instance
                .backend()
                .local_engine()
                .unwrap()
                .as_any()
                .downcast_ref::<InMemory>()
                .unwrap()
                .save_to_file(&path)
                .unwrap();
        }
        drop(f);
        let reopened: Box<dyn BackendImpl> = match mode {
            "memory" => {
                let loaded = InMemory::load_from_file(&path).await.unwrap();
                std::fs::remove_file(&path).unwrap();
                Box::new(loaded)
            }
            #[cfg(feature = "sqlite")]
            "sqlite" => Box::new(Sqlite::open(&path).await.unwrap()),
            #[cfg(feature = "postgres")]
            "postgres" => {
                SqlxBackend::test_await_postgres_namespace_release(
                    &pg_url,
                    &schema,
                    std::time::Duration::from_secs(5),
                )
                .await
                .unwrap();
                Box::new(
                    SqlxBackend::test_connect_postgres_schema(&pg_url, schema.clone())
                        .await
                        .unwrap(),
                )
            }
            _ => unreachable!(),
        };
        // Observe the stored decision before any verifier can regenerate it.
        assert_eq!(
            reopened
                .scoped_decision(&c.id(), scoped.generation)
                .await
                .unwrap()
                .unwrap(),
            scoped.entries[&c.id()]
        );
        assert_eq!(
            reopened
                .scoped_shared_snapshot(&root, scoped.generation)
                .await
                .unwrap(),
            cut
        );
        let instance = Instance::open_backend(reopened).await.unwrap();
        let db = Database::open(&instance, &root)
            .await
            .unwrap()
            .with_key(key);
        for entry in [&a, &b, &c] {
            assert_eq!(
                instance
                    .backend()
                    .get_verification_status(&entry.id())
                    .await
                    .unwrap(),
                VerificationStatus::Verified
            );
        }
        assert_eq!(db.snapshot().await.unwrap(), Snapshot::from([c.id()]));
        assert_eq!(
            instance
                .backend()
                .store_snapshot_at(&root, "data", &Snapshot::from([c.id()]))
                .await
                .unwrap(),
            Snapshot::from([b.id(), c.id()])
        );
        let view = db.get_store_viewer::<DocStore>("data").await.unwrap();
        assert_eq!(
            view.get("entry_2").await.unwrap(),
            eidetica::crdt::doc::Value::Text("present".into())
        );
        assert_eq!(
            view.get("entry_3").await.unwrap(),
            eidetica::crdt::doc::Value::Text("present".into())
        );
        instance
            .backend()
            .clear_derived_store_state()
            .await
            .unwrap();
        let cold = db.get_store_viewer::<DocStore>("data").await.unwrap();
        assert_eq!(
            cold.get("entry_2").await.unwrap(),
            eidetica::crdt::doc::Value::Text("present".into())
        );
    }
}

fn named(name: &str, tip: ID) -> Selection {
    Selection::Named([(name.into(), Snapshot::from([tip]))].into())
}

#[tokio::test]
#[cfg(feature = "testing")]
async fn test_scoped_cold_chain_and_mixed_live_work() {
    use eidetica::backend::database::InMemory;
    for n in [16, 32] {
        let f = Fixture::with_backend(Box::new(InMemory::new())).await;
        let engine = f.instance.backend().local_engine().unwrap();
        let memory = engine.as_any().downcast_ref::<InMemory>().unwrap();
        let mut tip = f.db.root_id().clone();
        for h in 1..=n {
            let parent = std::slice::from_ref(&tip);
            let entry = f.entry(parent, "data", if h == 1 { &[] } else { parent }, h, None);
            tip = entry.id();
            engine.put(entry).await.unwrap();
        }
        let (loads, walks) = memory.main_history_read_counts();
        let reads = memory.store_history_read_count();
        let cut = Snapshot::from([tip.clone()]);
        let report = f.db.verify_scoped(&cut, Selection::All).await.unwrap();
        assert_eq!(report.accepted_tips["data"], cut);
        let (after, traversals) = memory.main_history_read_counts();
        assert!(after - loads <= n as usize + 1);
        assert_eq!(traversals, walks);
        assert!(memory.store_history_read_count() - reads <= 1);

        // Legacy is one entry ahead. Rechecking a captured permission must
        // refresh the suffix decisions without reloading immutable history.
        let parent = std::slice::from_ref(&tip);
        let next = f.entry(parent, "data", parent, n + 1, None);
        f.ingest(&next, VerificationStatus::Verified).await;
        let (_, walks) = memory.main_history_read_counts();
        assert!(f.db.current_permission().await.unwrap().can_admin());
        assert!(memory.main_history_read_counts().1 - walks <= 2);
    }
}

#[tokio::test]
#[cfg_attr(miri, ignore)]
async fn test_scoped_named_reads_wide_store_frontier() {
    let f = Fixture::new().await;
    let tx = f.db.new_transaction().await.unwrap();
    tx.get_store::<DocStore>("data")
        .await
        .unwrap()
        .set("entry_1", "present")
        .await
        .unwrap();
    let parent = [tx.commit().await.unwrap()];
    // Each sibling contributes a separate Store tip, above SQLite's 500-term
    // compound SELECT limit. They all share the same Store ancestor.
    let mut tips = Vec::new();
    for height in 2..=502 {
        let entry = f.entry(&parent, "data", &parent, height, Some(2));
        tips.push(entry.id());
        f.instance.backend().put(entry).await.unwrap();
    }
    let selected = Snapshot::from(&tips);
    let unselected = f.entry(&parent, "data", &parent, 503, Some(2));
    tips.push(unselected.id());
    f.instance.backend().put(unselected).await.unwrap();
    let cut = Snapshot::from(tips);
    let selection = Selection::Named([("data".into(), selected.clone())].into());

    let view = f.db.snapshot_scoped(&cut, selection).await.unwrap();
    assert_eq!(view.report().outcome, ScopedOutcome::NamedSatisfied);
    assert_eq!(view.store_snapshot("data").await.unwrap(), selected);
    let engine = f.instance.backend().engine();
    let main = engine
        .get_tree_from_tips(f.db.root_id(), &cut)
        .await
        .unwrap();
    assert_eq!(main.len(), cut.len() + 2); // genesis and the common parent
    assert_eq!(
        engine
            .store_snapshot_at(f.db.root_id(), "data", &cut)
            .await
            .unwrap(),
        cut
    );
    let tx = f.db.transaction_scoped(&view).await.unwrap();
    let doc = tx
        .get_store::<DocStore>("data")
        .await
        .unwrap()
        .get_all()
        .await
        .unwrap();
    let present = Value::Text("present".into());
    for height in 1..=502 {
        assert_eq!(doc.get(format!("entry_{height}")), Some(&present));
    }
    assert!(doc.get("entry_503").is_none());

    // A Doc merge can hide duplicate inputs. Check the traversal also returns
    // the shared ancestor once, followed by the equal-height tips in CID order.
    let entries = f
        .instance
        .backend()
        .store_at(f.db.root_id(), "data", &selected)
        .await
        .unwrap();
    assert!(
        entries
            .iter()
            .map(Entry::id)
            .eq(parent.into_iter().chain(selected.into_tips()))
    );
}

#[tokio::test]
async fn test_scoped_rejection_does_not_consume_tips_or_poison_other_stores() {
    let f = Fixture::new().await;
    let a = f.first().await;
    let sibling = f.entry(&[f.db.root_id().clone()], "data", &[], 2, None);
    let wrong = f.entry(&[a.id()], "other", &[], 3, None);
    let mixed = |id: ID| {
        f.build_entry(&[wrong.id()], 4, |entry| {
            entry.set_subtree_parents_mut("data", vec![a.id(), id]);
            entry.set_subtree_parents_mut("other", vec![wrong.id()]);
        })
    };
    f.ingest(&sibling, VerificationStatus::Verified).await;
    f.ingest(&wrong, VerificationStatus::Verified).await;
    let cross = mixed(sibling.id());
    let wrong_store = mixed(wrong.id());
    let child = f.entry(&[cross.id()], "data", &[cross.id()], 5, None);
    for entry in [&cross, &wrong_store, &child] {
        f.ingest(entry, VerificationStatus::Failed).await;
    }
    let cut = Snapshot::from([child.id(), sibling.id(), wrong_store.id()]);
    let report = f.db.verify_scoped(&cut, Selection::All).await.unwrap();
    assert_eq!(report.outcome, ScopedOutcome::FullCutSettled);
    assert_eq!(
        report.entries[&cross.id()].verification(),
        EntryVerification::PartiallyVerified
    );
    assert_eq!(
        report.entries[&cross.id()].stores["data"],
        Decision::Invalid(Rejection::OutsideMain(sibling.id()))
    );
    assert_eq!(
        report.entries[&wrong_store.id()].stores["data"],
        Decision::Invalid(Rejection::StoreParent(wrong.id()))
    );
    assert_eq!(
        report.entries[&child.id()].stores["data"],
        Decision::Invalid(Rejection::StoreParent(cross.id()))
    );
    assert_eq!(
        report.accepted_tips["data"],
        Snapshot::from([a.id(), sibling.id()])
    );
    assert_eq!(
        report.accepted_tips["other"],
        Snapshot::from([cross.id(), wrong_store.id()])
    );
    let named_report =
        f.db.verify_scoped(&cut, named("data", child.id()))
            .await
            .unwrap();
    assert_eq!(named_report.outcome, ScopedOutcome::RejectedEndpoints);
    assert_eq!(named_report.accepted_tips["data"], Snapshot::from([a.id()]));
    assert!(
        f.db.snapshot_scoped(&cut, named("data", child.id()))
            .await
            .is_err()
    );
    assert_eq!(
        f.db.verify_scoped(&cut, named("other", cross.id()))
            .await
            .unwrap()
            .outcome,
        ScopedOutcome::NamedSatisfied
    );
    // No side effect promoted either partial Entry into legacy access.
    assert_eq!(f.status(&cross).await, VerificationStatus::Failed);
}

#[tokio::test]
async fn test_scoped_demotion_follows_only_proof_dependencies() {
    use eidetica::auth::types::{DelegatedTreeRef, PermissionBounds, TreeReference};
    let f = Fixture::new().await;
    let engine = f.instance.backend().local_engine().unwrap();
    let mut chain = vec![f.db.clone()];
    for _ in 0..2 {
        let source = chain.last().unwrap();
        let cut = source.snapshot().await.unwrap();
        source.verify_scoped(&cut, Selection::All).await.unwrap();
        let db = Database::create(&f.instance, PrivateKey::generate(), Doc::new())
            .await
            .unwrap();
        let tx = db.new_transaction().await.unwrap();
        tx.get_settings()
            .unwrap()
            .add_delegated_tree(DelegatedTreeRef {
                permission_bounds: PermissionBounds {
                    min: None,
                    max: Permission::Read,
                },
                tree: TreeReference {
                    root: source.root_id().clone(),
                    tips: cut.into_tips(),
                },
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
        chain.push(db);
    }
    let unrelated = Database::create(&f.instance, PrivateKey::generate(), Doc::new())
        .await
        .unwrap();
    for db in chain.iter().chain([&unrelated]) {
        let cut = db.snapshot().await.unwrap();
        let report = db.verify_scoped(&cut, Selection::All).await.unwrap();
        assert_eq!(report.outcome, ScopedOutcome::FullCutSettled);
        assert_eq!(
            engine
                .scoped_shared_snapshot(db.root_id(), report.generation)
                .await
                .unwrap(),
            cut
        );
    }
    f.instance
        .demote_to_unverified(f.db.root_id(), f.db.root_id())
        .await
        .unwrap();
    let generation = engine.scoped_generation().await.unwrap();
    for db in chain {
        assert!(
            !engine
                .scoped_required_snapshot(db.root_id(), generation)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            engine
                .scoped_shared_snapshot(db.root_id(), generation)
                .await
                .unwrap()
                .is_empty()
        );
    }
    assert!(unrelated.current_permission().await.unwrap().can_admin());
}

#[tokio::test]
async fn test_scoped_demotion_ignores_replaced_pending_dependencies() {
    use eidetica::{
        auth::{
            AuthSettings,
            types::{DelegatedTreeRef, PermissionBounds, TreeReference},
        },
        database::scoped::Need,
    };

    let f = Fixture::new().await;
    let engine = f.instance.backend().local_engine().unwrap();
    let make_source = async || {
        let db = Database::create(&f.instance, f.key.clone(), Doc::new())
            .await
            .unwrap();
        db.verify_scoped(&Snapshot::from([db.root_id().clone()]), Selection::All)
            .await
            .unwrap();
        db
    };
    // Settings checks pointers in root ID order. Once the first pointer is
    // rejected, neither of the later sources is consulted on that branch.
    let mut sources = [
        make_source().await,
        make_source().await,
        make_source().await,
    ];
    sources.sort_by_key(|db| db.root_id().clone());
    let [rejecting, former, retained] = &sources;
    let source = Fixture {
        instance: f.instance.clone(),
        db: rejecting.clone(),
        key: f.key.clone(),
    };
    let bad_tip = source.build_entry(std::slice::from_ref(rejecting.root_id()), 1, |builder| {
        builder.set_metadata_mut(br#"{"settings_tips":[],"entropy":null}"#.to_vec());
        builder.set_subtree_data_mut("data", b"{}".to_vec());
    });
    let bad_id = bad_tip.id();
    engine.put(bad_tip).await.unwrap();

    let settings_child = |pointers: &[(&ID, &ID)]| {
        let mut auth = AuthSettings::new();
        for &(root, tip) in pointers {
            auth.add_delegated_tree(DelegatedTreeRef {
                tree: TreeReference {
                    root: root.clone(),
                    tips: vec![tip.clone()],
                },
                permission_bounds: PermissionBounds {
                    min: None,
                    max: Permission::Read,
                },
            })
            .unwrap();
        }
        let mut delta = Doc::new();
        delta.set("auth", auth.as_doc().clone());
        let root = f.db.root_id();
        f.build_entry(std::slice::from_ref(root), 1, |builder| {
            builder.set_subtree_data_mut(SETTINGS, serde_json::to_vec(&delta).unwrap());
            builder.set_subtree_parents_mut(SETTINGS, vec![root.clone()]);
            builder.set_subtree_height_mut(SETTINGS, Some(1));
        })
    };
    let pending = settings_child(&[
        (rejecting.root_id(), &bad_id),
        (former.root_id(), former.root_id()),
        (retained.root_id(), retained.root_id()),
    ]);
    let sibling = settings_child(&[(retained.root_id(), retained.root_id())]);
    let pending_id = pending.id();
    let sibling_id = sibling.id();
    let sibling_cut = Snapshot::from([sibling_id.clone()]);
    let cut = Snapshot::from([pending_id.clone(), sibling_id.clone()]);
    engine.put(pending).await.unwrap();
    engine.put(sibling).await.unwrap();
    let report = f.db.verify_scoped(&cut, Selection::All).await.unwrap();
    assert_eq!(
        report.entries[&pending_id].shared,
        Decision::Pending(vec![Need::Shared {
            database: rejecting.root_id().clone(),
            entry: bad_id.clone(),
        }])
    );
    assert_eq!(report.entries[&sibling_id].shared, Decision::Accepted);

    let rejected = Decision::Invalid(Rejection::HistoricalAuthority);
    let proof = rejecting
        .verify_scoped(&Snapshot::from([bad_id.clone()]), Selection::All)
        .await
        .unwrap();
    assert_eq!(proof.entries[&bad_id].shared, rejected);
    let report = f.db.verify_scoped(&cut, Selection::All).await.unwrap();
    assert_eq!(report.entries[&pending_id].shared, rejected);
    let tree = f.db.root_id();
    assert_eq!(
        engine
            .scoped_shared_snapshot(tree, report.generation)
            .await
            .unwrap(),
        sibling_cut
    );

    f.instance
        .demote_to_unverified(former.root_id(), former.root_id())
        .await
        .unwrap();
    let generation = engine.scoped_generation().await.unwrap();
    assert_eq!(
        engine
            .scoped_shared_snapshot(tree, generation)
            .await
            .unwrap(),
        sibling_cut
    );
    assert_eq!(
        engine
            .scoped_required_snapshot(tree, generation)
            .await
            .unwrap(),
        Snapshot::EMPTY
    );
    assert_eq!(
        engine
            .scoped_decision(&pending_id, generation)
            .await
            .unwrap()
            .unwrap()
            .shared,
        rejected
    );

    // The same replacement must not remove the edge still used by the sibling.
    f.instance
        .demote_to_unverified(retained.root_id(), retained.root_id())
        .await
        .unwrap();
    let generation = engine.scoped_generation().await.unwrap();
    assert_eq!(
        engine
            .scoped_shared_snapshot(tree, generation)
            .await
            .unwrap(),
        Snapshot::EMPTY
    );
    assert_eq!(
        engine
            .scoped_required_snapshot(tree, generation)
            .await
            .unwrap(),
        sibling_cut
    );
}

#[tokio::test]
async fn test_scoped_named_reads_retry_but_do_not_gain_an_independent_branch() {
    let f = Fixture::new().await;
    let tx = f.db.new_transaction().await.unwrap();
    tx.get_store::<DocStore>("data")
        .await
        .unwrap()
        .set("a", "base")
        .await
        .unwrap();
    let a = tx.commit().await.unwrap();
    let b = f.entry(
        std::slice::from_ref(&a),
        "data",
        std::slice::from_ref(&a),
        2,
        None,
    );
    let c = f.entry(&[b.id()], "data", &[a], 3, None);
    let desc = f.entry(&[c.id()], "data", &[b.id()], 4, None);
    let cut = Snapshot::from([c.id(), desc.id()]);
    f.ingest(&c, VerificationStatus::Unverified).await;
    f.ingest(&desc, VerificationStatus::Unverified).await;
    let pending =
        f.db.verify_scoped(&cut, named("data", desc.id()))
            .await
            .unwrap();
    assert_eq!(pending.outcome, ScopedOutcome::Pending);
    assert!(matches!(
        pending.entries[&desc.id()].stores["data"],
        Decision::Pending(_)
    ));
    f.ingest(&b, VerificationStatus::Verified).await;
    let named_view =
        f.db.snapshot_scoped(&cut, named("data", c.id()))
            .await
            .unwrap();
    assert_eq!(
        named_view.report().entries[&b.id()].stores["data"],
        Decision::Unchecked
    );
    let all_view = f.db.snapshot_scoped(&cut, Selection::All).await.unwrap();
    assert_eq!(
        all_view.report().entries[&desc.id()].stores["data"],
        Decision::Accepted
    );
    for (view, sees_b, sees_desc) in [
        (&named_view, false, false),
        (&all_view, true, true),
        (&named_view, false, false),
    ] {
        let tx = f.db.transaction_scoped(view).await.unwrap();
        let store = tx.get_store::<DocStore>("data").await.unwrap();
        assert_eq!(store.get_string("a").await.unwrap(), "base");
        assert_eq!(store.get_string("entry_3").await.unwrap(), "present");
        assert_eq!(store.try_get("entry_2").await.unwrap().is_some(), sees_b);
        assert_eq!(store.try_get("entry_4").await.unwrap().is_some(), sees_desc);
        if !sees_b {
            assert!(tx.get_store::<DocStore>("other").await.is_err());
        }
    }
    // Stage both kinds of publication, then reset after generation capture but
    // before either storage call. The backend CAS must reject both atomically.
    let engine = f.instance.backend().local_engine().unwrap();
    let stale = all_view.report().generation;
    let facts = all_view.report().entries[&desc.id()].clone();
    let next = f.entry(&[desc.id()], "data", &[desc.id()], 5, None);
    let next_id = next.id();
    let raw_before = engine.snapshot(f.db.root_id()).await.unwrap();
    engine.reset_local_verification().await.unwrap();
    let generation = engine.scoped_generation().await.unwrap();
    assert!(generation > stale);
    assert_eq!(
        engine
            .scoped_required_snapshot(f.db.root_id(), generation)
            .await
            .unwrap(),
        Snapshot::from([desc.id()])
    );

    assert!(matches!(
        f.db.transaction_scoped(&named_view).await,
        Err(Error::Scoped(ScopedError::StaleView))
    ));
    assert!(matches!(
        engine
            .publish_scoped_decisions(stale, &[(desc.id(), facts.clone())])
            .await,
        Err(Error::Scoped(ScopedError::StaleView))
    ));
    assert!(matches!(
        engine.put_scoped(stale, next, facts).await,
        Err(Error::Scoped(ScopedError::StaleView))
    ));
    assert!(matches!(
        engine.get(&next_id).await,
        Err(Error::Backend(error)) if matches!(error.as_ref(), BackendError::EntryNotFound { id } if id == &next_id)
    ));
    assert_eq!(engine.snapshot(f.db.root_id()).await.unwrap(), raw_before);
    for id in [desc.id(), next_id] {
        assert!(
            engine
                .scoped_decision(&id, generation)
                .await
                .unwrap()
                .is_none()
        );
    }
    assert!(
        engine
            .scoped_shared_snapshot(f.db.root_id(), generation)
            .await
            .unwrap()
            .is_empty()
    );
    // Repeated resets while rebuilding an older prefix must not accumulate
    // a requirement per historical query along one branch.
    f.db.verify_scoped(&Snapshot::from([b.id()]), Selection::All)
        .await
        .unwrap();
    engine.reset_local_verification().await.unwrap();
    assert_eq!(
        engine
            .scoped_required_snapshot(f.db.root_id(), engine.scoped_generation().await.unwrap())
            .await
            .unwrap(),
        Snapshot::from([desc.id()])
    );
    f.db.verify_scoped(&cut, Selection::All).await.unwrap();
    assert!(
        engine
            .scoped_required_snapshot(f.db.root_id(), engine.scoped_generation().await.unwrap())
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn test_scoped_omitted_settings_is_invalid_even_with_a_missing_parent() {
    use eidetica::auth::{
        AuthSettings,
        types::{DelegatedTreeRef, PermissionBounds, TreeReference},
    };

    let f = Fixture::new().await;
    let a = f.first().await;
    let missing = f.entry(&[f.db.root_id().clone()], "other", &[], 2, None);
    let parents = [a.id(), missing.id()];
    let valid = f.entry(&parents, "data", &[a.id()], 3, None);
    let empty_pin = f.build_entry(&parents, 3, |entry| {
        entry.set_subtree_parents_mut("data", vec![a.id()]);
        entry.set_metadata_mut(br#"{"settings_tips":[],"entropy":null}"#.to_vec());
    });
    let mut delta = Doc::new();
    delta.set("name", "updated");
    let delta = serde_json::to_vec(&delta).unwrap();
    let empty_settings_parents = f.build_entry(&parents, 3, |entry| {
        entry.set_subtree_data_mut(SETTINGS, delta.clone());
    });
    let root = f.db.root_id();
    let settings_tip = f.entry(&[a.id()], SETTINGS, std::slice::from_ref(root), 2, None);
    f.ingest(&settings_tip, VerificationStatus::Verified).await;
    // Both references name real Settings entries, but they cannot both match the frontier.
    let unequal_settings = f.build_entry(&[settings_tip.id(), missing.id()], 3, |entry| {
        entry.set_subtree_data_mut(SETTINGS, delta);
        entry.set_subtree_parents_mut(SETTINGS, vec![root.clone()]);
        entry.set_metadata_mut(
            serde_json::to_vec(&serde_json::json!({
                "settings_tips": [settings_tip.id()], "entropy": null
            }))
            .unwrap(),
        );
    });
    for entry in [
        &valid,
        &empty_pin,
        &empty_settings_parents,
        &unequal_settings,
    ] {
        f.instance.backend().put(entry.clone()).await.unwrap();
    }
    let valid_cut = Snapshot::from([valid.id()]);
    let pending =
        f.db.verify_scoped(&valid_cut, Selection::All)
            .await
            .unwrap();
    assert_eq!(pending.outcome, ScopedOutcome::Pending);
    for entry in [&empty_pin, &empty_settings_parents, &unequal_settings] {
        let cut = Snapshot::from([entry.id()]);
        let report = f.db.verify_scoped(&cut, Selection::All).await.unwrap();
        assert_eq!(
            report.entries[&entry.id()].shared,
            Decision::Invalid(Rejection::HistoricalAuthority)
        );
        assert_eq!(report.outcome, ScopedOutcome::InvalidContext);
    }

    // The exact scoped rejection above is already conclusive for a dependent
    // database, even though walking the source's full history would fail.
    let mut auth = AuthSettings::new();
    auth.add_key(
        &f.key.public_key(),
        AuthKey::active(None, Permission::Admin(0)),
    )
    .unwrap();
    auth.add_delegated_tree(DelegatedTreeRef {
        tree: TreeReference {
            root: root.clone(),
            tips: vec![unequal_settings.id()],
        },
        permission_bounds: PermissionBounds {
            min: None,
            max: Permission::Read,
        },
    })
    .unwrap();
    let mut settings = Doc::new();
    settings.set("auth", auth.as_doc().clone());
    let dependent = Entry::root_builder()
        .set_metadata(br#"{"settings_tips":[],"entropy":null}"#)
        .set_subtree_data(SETTINGS, serde_json::to_vec(&settings).unwrap())
        .build()
        .unwrap()
        .with_auth(|auth| auth.key = SigKey::from_pubkey(&f.key.public_key()))
        .sign(&f.key)
        .unwrap();
    verify_entry_signature(&dependent, &f.key.public_key()).unwrap();
    let dependent_id = dependent.id();
    f.instance.backend().put(dependent).await.unwrap();
    let db = Database::open(&f.instance, &dependent_id).await.unwrap();
    let report = db
        .verify_scoped(&Snapshot::from([dependent_id.clone()]), Selection::All)
        .await
        .unwrap();
    assert_eq!(
        report.entries[&dependent_id].shared,
        Decision::Invalid(Rejection::HistoricalAuthority)
    );

    f.ingest(&missing, VerificationStatus::Verified).await;
    let settled =
        f.db.verify_scoped(&valid_cut, Selection::All)
            .await
            .unwrap();
    assert_eq!(settled.outcome, ScopedOutcome::FullCutSettled);
}

#[tokio::test]
async fn test_scoped_settings_distinguishes_malformed_policy_from_empty() {
    let f = Fixture::new().await;
    let mut empty = Doc::new();
    empty.set("auth.keys", Doc::new());
    empty.set("auth.delegations", Doc::new());
    empty.remove("auth.global");
    let mut cases = vec![("absent", Doc::new(), true), ("empty", empty, true)];

    let pubkey = f.key.public_key();
    for path in [
        "auth.keys".into(),
        format!("auth.keys.{pubkey}.status"),
        "auth.delegations".into(),
        format!("auth.delegations.{}.tree", f.db.root_id()),
        "auth.global.permissions".into(),
    ] {
        let mut malformed = Doc::new();
        malformed.set(&path, "not a native policy value");
        cases.push(("malformed", malformed, false));
    }

    for (index, (label, settings, valid)) in cases.into_iter().enumerate() {
        // Unsigned history is permitted for genuinely empty policy, not for
        // an unreadable policy. Check both genesis and a later Settings write.
        for genesis in [true, false] {
            let bytes = serde_json::to_vec(&settings).unwrap();
            let root = Entry::root_builder()
                .set_metadata(
                    serde_json::to_vec(&serde_json::json!({
                        "settings_tips": [], "entropy": 2 * index + usize::from(genesis)
                    }))
                    .unwrap(),
                )
                .set_subtree_data(
                    SETTINGS,
                    if genesis {
                        bytes.clone()
                    } else {
                        serde_json::to_vec(&Doc::new()).unwrap()
                    },
                )
                .build()
                .unwrap();
            f.instance.backend().put(root.clone()).await.unwrap();
            let db = Database::open(&f.instance, &root.id()).await.unwrap();
            let entry = if genesis {
                root
            } else {
                let entry = Entry::builder(root.id())
                    .set_parents(vec![root.id()])
                    .set_height(1)
                    .set_metadata(
                        serde_json::to_vec(&serde_json::json!({
                            "settings_tips": [root.id()], "entropy": null
                        }))
                        .unwrap(),
                    )
                    .set_subtree_parents(SETTINGS, vec![root.id()])
                    .set_subtree_data(SETTINGS, bytes)
                    .build()
                    .unwrap();
                f.instance.backend().put(entry.clone()).await.unwrap();
                entry
            };
            let report = db
                .verify_scoped(&Snapshot::from([entry.id()]), Selection::All)
                .await
                .unwrap();
            assert_eq!(
                report.entries[&entry.id()].shared,
                if valid {
                    Decision::Accepted
                } else {
                    Decision::Invalid(Rejection::HistoricalAuthority)
                },
                "{label} policy, genesis={genesis}: {settings:?}"
            );
        }
    }

    let root = f.db.root_id().clone();
    let native = f.build_entry(std::slice::from_ref(&root), 1, |builder| {
        let mut delta = Doc::new();
        delta.set("auth.global", AuthKey::active(None, Permission::Read));
        delta.set(
            format!("auth.keys.{}", PrivateKey::generate().public_key()),
            Value::Deleted,
        );
        builder.set_subtree_parents_mut(SETTINGS, vec![root.clone()]);
        builder.set_subtree_data_mut(SETTINGS, serde_json::to_vec(&delta).unwrap());
    });
    f.ingest(&native, VerificationStatus::Verified).await;
    let report =
        f.db.verify_scoped(&Snapshot::from([native.id()]), Selection::All)
            .await
            .unwrap();
    assert_eq!(report.entries[&native.id()].shared, Decision::Accepted);
}

#[tokio::test]
async fn test_scoped_authoring_pins_named_tips_not_other_accepted_branches() {
    let f = Fixture::new().await;
    let tx = f.db.new_transaction().await.unwrap();
    tx.get_store::<DocStore>("data")
        .await
        .unwrap()
        .set("a", "base")
        .await
        .unwrap();
    let a = tx.commit().await.unwrap();
    let b = f.entry(
        std::slice::from_ref(&a),
        "data",
        std::slice::from_ref(&a),
        2,
        None,
    );
    let c = f.entry(&[b.id()], "data", &[a], 3, None);
    f.ingest(&b, VerificationStatus::Verified).await;
    f.ingest(&c, VerificationStatus::Verified).await;
    let cut = Snapshot::from([c.id()]);
    let view =
        f.db.snapshot_scoped(&cut, named("data", c.id()))
            .await
            .unwrap();
    let tx = f.db.transaction_scoped(&view).await.unwrap();
    tx.get_store::<DocStore>("data")
        .await
        .unwrap()
        .set("from_scope", "yes")
        .await
        .unwrap();
    // A concurrent main head and independent Store branch must not re-pin that write.
    let concurrent = f.entry(&[c.id()], "data", &[], 9, None);
    f.ingest(&concurrent, VerificationStatus::Verified).await;
    let result = tx.commit().await.unwrap();
    let entry = f.db.get_entry(&result).await.unwrap();
    assert_eq!(entry.parents().unwrap(), [c.id()]);
    assert_eq!(entry.subtree_parents("data").unwrap(), [c.id()]);
    let engine = f.instance.backend().local_engine().unwrap();
    assert_eq!(
        engine
            .scoped_decision(&result, view.report().generation)
            .await
            .unwrap()
            .unwrap()
            .verification(),
        EntryVerification::Verified
    );
    assert_eq!(
        engine.get_verification_status(&result).await.unwrap(),
        VerificationStatus::Unverified
    );
    assert!(
        !engine
            .verified_snapshot(f.db.root_id())
            .await
            .unwrap()
            .contains(&result)
    );

    let cut = Snapshot::from([result.clone()]);
    let view =
        f.db.snapshot_scoped(&cut, named("data", result.clone()))
            .await
            .unwrap();
    let tx = f.db.transaction_scoped(&view).await.unwrap();
    let store = tx.get_store::<DocStore>("data").await.unwrap();
    assert_eq!(store.get_string("from_scope").await.unwrap(), "yes");
    store.set("follow_up", "also yes").await.unwrap();
    let second = f.db.get_entry(tx.commit().await.unwrap()).await.unwrap();
    let expected_parent = std::slice::from_ref(&result);
    assert_eq!(second.parents().unwrap(), expected_parent);
    assert_eq!(second.subtree_parents("data").unwrap(), expected_parent);

    let cut = Snapshot::from([second.id()]);
    let view =
        f.db.snapshot_scoped(&cut, named("data", second.id()))
            .await
            .unwrap();
    let tx = f.db.transaction_scoped(&view).await.unwrap();
    let store = tx.get_store::<DocStore>("data").await.unwrap();
    for (key, value) in [
        ("a", "base"),
        ("entry_3", "present"),
        ("from_scope", "yes"),
        ("follow_up", "also yes"),
    ] {
        assert_eq!(store.get_string(key).await.unwrap(), value);
    }
    assert!(store.try_get("entry_2").await.unwrap().is_none());
    assert_eq!(
        engine.get_verification_status(&result).await.unwrap(),
        VerificationStatus::Unverified
    );
    assert_eq!(f.status(&second).await, VerificationStatus::Unverified);
}

#[tokio::test]
async fn test_scoped_authoring_extends_accepted_store_of_legacy_failed_entry() {
    let f = Fixture::new().await;
    let tx = f.db.new_transaction().await.unwrap();
    for name in ["data", "other"] {
        tx.get_store::<DocStore>(name)
            .await
            .unwrap()
            .set("base", name)
            .await
            .unwrap();
    }
    let base = f.db.get_entry(tx.commit().await.unwrap()).await.unwrap();
    let parent = [base.id()];
    let mixed = f.build_entry(&parent, base.height() + 1, |entry| {
        for name in ["data", "other"] {
            let mut delta = Doc::new();
            delta.set("mixed", name);
            entry.set_subtree_data_mut(name, serde_json::to_vec(&delta).unwrap());
            entry.set_subtree_parents_mut(name, parent.to_vec());
        }
        entry.set_subtree_height_mut("data", Some(base.subtree_height("data").unwrap()));
    });
    f.ingest(&mixed, VerificationStatus::Failed).await;
    let cut = Snapshot::from([mixed.id()]);
    let view =
        f.db.snapshot_scoped(&cut, named("other", mixed.id()))
            .await
            .unwrap();
    let tx = f.db.transaction_scoped(&view).await.unwrap();
    tx.get_store::<DocStore>("other")
        .await
        .unwrap()
        .set("child", "accepted")
        .await
        .unwrap();
    let child = f.db.get_entry(tx.commit().await.unwrap()).await.unwrap();
    assert_eq!(child.parents().unwrap(), [mixed.id()]);
    assert_eq!(child.subtree_parents("other").unwrap(), [mixed.id()]);

    let cut = Snapshot::from([child.id()]);
    let view =
        f.db.snapshot_scoped(&cut, named("other", child.id()))
            .await
            .unwrap();
    let tx = f.db.transaction_scoped(&view).await.unwrap();
    let store = tx.get_store::<DocStore>("other").await.unwrap();
    for (key, value) in [("base", "other"), ("mixed", "other"), ("child", "accepted")] {
        assert_eq!(store.get_string(key).await.unwrap(), value);
    }
    assert_eq!(f.status(&mixed).await, VerificationStatus::Failed);
}

#[tokio::test]
async fn test_scoped_named_structured_read_uses_only_selected_store_history() {
    struct Counters;
    impl StructuredType for Counters {
        const TYPE_ID: &'static str = "scoped-counters:v1";
        type Data = Map<String, Lww<u64>>;

        fn grammar(_: &[Doc]) -> eidetica::Result<Doc> {
            Ok(Doc::new())
        }
    }
    let delta = |key: &str, count| {
        let mut value = Map::new();
        value.insert(key.to_owned(), Lww::Set(count));
        value
    };
    let f = Fixture::new().await;
    let tx = f.db.new_transaction().await.unwrap();
    StructuredStore::<Counters>::declare(&tx, "counts", Doc::new())
        .await
        .unwrap()
        .apply(delta("base", 1))
        .await
        .unwrap();
    let base = f.db.get_entry(tx.commit().await.unwrap()).await.unwrap();
    let branch = |main: ID, store: ID, height, key, count| {
        f.build_entry(&[main], height, |entry| {
            entry.set_subtree_parents_mut("counts", vec![store]);
            entry.set_subtree_data_mut("counts", dag_cbor::encode(&delta(key, count)).unwrap());
        })
    };
    let independent = branch(base.id(), base.id(), base.height() + 1, "independent", 2);
    f.ingest(&independent, VerificationStatus::Verified).await;
    // Main history sees the independent contribution, but the Store edge skips it.
    let selected = branch(
        independent.id(),
        base.id(),
        independent.height() + 1,
        "selected",
        3,
    );
    f.instance.backend().put(selected.clone()).await.unwrap();
    assert_eq!(f.status(&selected).await, VerificationStatus::Unverified);
    let cut = Snapshot::from([selected.id()]);
    for (selection, expected_independent) in [
        (named("counts", selected.id()), None),
        (Selection::All, Some(&Lww::Set(2))),
    ] {
        let view = f.db.snapshot_scoped(&cut, selection).await.unwrap();
        let tx = f.db.transaction_scoped(&view).await.unwrap();
        let store = tx
            .get_store::<StructuredStore<Counters>>("counts")
            .await
            .unwrap();
        let state = store.read().await.unwrap();
        let value = state.value().unwrap();
        assert_eq!(value.get("base"), Some(&Lww::Set(1)));
        assert_eq!(value.get("selected"), Some(&Lww::Set(3)));
        assert_eq!(value.get("independent"), expected_independent);
        let attribution = tx.inspect_contribution("counts", &independent.id()).await;
        if expected_independent.is_some() {
            assert_eq!(attribution.unwrap().unwrap().type_id, Counters::TYPE_ID);
        } else {
            assert!(matches!(attribution, Err(Error::Store(_))));
        }
    }
    assert_eq!(f.status(&selected).await, VerificationStatus::Unverified);
}

#[tokio::test]
async fn test_scoped_watch_retries_pending_evidence_at_the_same_main_cut() {
    use eidetica::database::scoped::WatchTarget;
    let f = Fixture::new().await;
    let a = f.first().await;
    let b = f.entry(&[a.id()], "data", &[a.id()], 2, None);
    let c = f.entry(&[b.id()], "data", &[b.id()], 3, None);
    f.ingest(&c, VerificationStatus::Unverified).await;
    let cut = Snapshot::from([c.id()]);
    let (send, mut receive) = tokio::sync::mpsc::unbounded_channel();
    let watch =
        f.db.on_write_scoped(
            WatchTarget::Fixed(cut.clone()),
            named("data", c.id()),
            move |report, read_only| {
                assert!(read_only.auth_identity().is_none());
                let send = send.clone();
                let report = report.clone();
                let db = read_only.clone();
                async move {
                    // This waits on the verification lock; invocation under that
                    // lock would never reach the assertion in the test.
                    let fresh = db
                        .verify_scoped(&report.original, report.selection.clone())
                        .await?;
                    if report.outcome == ScopedOutcome::NamedSatisfied {
                        let (running, stopped) = tokio::sync::oneshot::channel::<()>();
                        send.send((report, fresh.outcome, Some(stopped))).unwrap();
                        // The callback cannot finish on its own. Dropping its
                        // future closes the channel without sending a value.
                        std::future::pending::<()>().await;
                        drop(running);
                    } else {
                        send.send((report, fresh.outcome, None)).unwrap();
                    }
                    Ok(())
                }
            },
        )
        .await
        .unwrap();
    let timeout = std::time::Duration::from_secs(5);
    let (first, _, _) = tokio::time::timeout(timeout, receive.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first.outcome, ScopedOutcome::Pending);
    f.ingest(&b, VerificationStatus::Verified).await;
    let (report, confirmed, stopped) = tokio::time::timeout(timeout, receive.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(report.original, cut);
    assert_eq!(report.outcome, ScopedOutcome::NamedSatisfied);
    assert_eq!(confirmed, ScopedOutcome::NamedSatisfied);
    assert_eq!(first.generation, report.generation);
    assert_ne!(first.revision().unwrap(), report.revision().unwrap());
    let reread =
        f.db.verify_scoped(&cut, named("data", c.id()))
            .await
            .unwrap();
    assert_eq!(report.revision().unwrap(), reread.revision().unwrap());
    let mut stopped = stopped.unwrap();
    assert_eq!(
        stopped.try_recv(),
        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
    );
    drop(watch);
    assert!(
        tokio::time::timeout(timeout, stopped)
            .await
            .expect("callback did not cancel")
            .is_err()
    );
}

#[cfg(all(unix, feature = "service"))]
#[tokio::test]
async fn test_scoped_connected_engine_refuses_instead_of_falling_back() {
    use crate::helpers::test_instance_with_user_and_key;
    if std::env::var("TEST_BACKEND").as_deref() != Ok("service") {
        return;
    }
    let (_instance, mut account, key) = test_instance_with_user_and_key("scoped", None).await;
    let db = account.create_database(Doc::new(), &key).await.unwrap();
    let legacy = db.snapshot().await.unwrap();
    assert!(
        !legacy.is_empty(),
        "control: the real legacy service cut is readable"
    );
    assert!(matches!(
        db.verify_scoped(&legacy, Selection::All).await,
        Err(Error::Scoped(ScopedError::Unsupported))
    ));
}
