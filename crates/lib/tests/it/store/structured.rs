//! Type attribution through real public Store/transaction/backend boundaries.
use std::collections::{BTreeMap, HashMap};

// Own the daemon-side cache administrator as well as the client. Remote clear
// is intentionally a no-op; testing a real clear must act on the owned server.
pub(super) struct Fixture {
    _client: eidetica::Instance,
    pub(super) source: eidetica::Instance,
    key: eidetica::auth::crypto::PrivateKey,
    #[cfg(all(unix, feature = "service"))]
    _service: Option<(tokio::sync::watch::Sender<()>, tempfile::TempDir)>,
}

pub(super) async fn setup_tree() -> (Fixture, Database) {
    let (source, _) = eidetica::Instance::create_backend(
        crate::helpers::test_backend().await,
        eidetica::NewAccount::passwordless("admin"),
    )
    .await
    .unwrap();
    let client = source.clone();
    #[cfg(all(unix, feature = "service"))]
    let (client, service) = if std::env::var("TEST_BACKEND").as_deref() == Ok("service") {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = dir.path().join("structured.sock");
        let server = eidetica::service::ServiceServer::bind(source.clone(), socket.clone())
            .await
            .unwrap();
        let (tx, rx) = tokio::sync::watch::channel(());
        tokio::spawn(server.run(rx));
        let client = eidetica::Instance::connect(format!("unix://{}", socket.display()))
            .await
            .unwrap();
        (client, Some((tx, dir)))
    } else {
        (client, None)
    };
    let mut user = client.login_account("admin", "").await.unwrap();
    let public = user.get_default_key().unwrap();
    let key = user.get_signing_key(&public).unwrap();
    let db = user.create_database(Doc::new(), &public).await.unwrap();
    (
        Fixture {
            _client: client,
            source,
            key,
            #[cfg(all(unix, feature = "service"))]
            _service: service,
        },
        db,
    )
}

/// A valid signed Entry the typed writer would not author.
fn signed_entry(
    fixture: &Fixture,
    db: &Database,
    parents: &[&Entry],
    store_parents: &[&Entry],
    bytes: Option<Vec<u8>>,
    index: Option<&Doc>,
) -> Entry {
    let ids = |entries: &[&Entry]| entries.iter().map(|e| e.id()).collect::<Vec<_>>();
    let mut builder = Entry::builder(db.root_id().clone())
        .set_parents(ids(parents))
        .set_height(parents.iter().map(|e| e.height()).max().unwrap() + 1)
        .set_subtree_parents("subject", ids(store_parents))
        .set_metadata(parents[0].metadata().unwrap().clone())
        .set_auth(eidetica::auth::types::AuthInfo::from_pubkey(
            &fixture.key.public_key(),
        ));
    if let Some(bytes) = bytes {
        builder = builder.set_subtree_data("subject", bytes);
    }
    if let Some(index) = index {
        let tips = parents.iter().filter(|e| e.in_subtree("_index"));
        builder = builder
            .set_subtree_parents("_index", tips.map(|e| e.id()).collect())
            .set_subtree_data("_index", index.encode().unwrap());
    }
    builder.build().unwrap().sign(&fixture.key).unwrap()
}

/// Received through raw storage, then accepted by ordinary verification.
async fn receive(fixture: &Fixture, db: &Database, entry: Entry) -> ID {
    let id = entry.id();
    db.insert_raw(entry).await.unwrap();
    let local = Database::open(&fixture.source, db.root_id()).await.unwrap();
    local.verify().await.unwrap();
    assert_eq!(
        fixture
            .source
            .backend()
            .get_verification_status(&id)
            .await
            .unwrap(),
        eidetica::backend::VerificationStatus::Verified
    );
    id
}

use crate::helpers::LocalBackendTestExt;
use eidetica::{
    Database, Error, HeightStrategy, ID, Result, Snapshot, Store, Transaction,
    backend::{CacheScope, ProjectionDescriptor, StoreStateLifecycle, StoreStateRequest},
    crdt::{CRDT, Codec, Doc, Lww, Map, dag_cbor, doc::Value},
    entry::Entry,
    store::{
        DEFAULT_ARGON2_M_COST, DEFAULT_ARGON2_P_COST, DEFAULT_ARGON2_T_COST, DocStore,
        OPAQUE_STATE_KEY, PasswordStore, PasswordStoreConfig, StoreError, StructuredStore,
        SubtreeSettings, Table,
        schema::{ContributionType, KeyedPairs, StructuredState, StructuredType},
    },
    testing::{count_attribution_entry_loads, count_attribution_rebuilds},
};
use ipld_core::ipld::Ipld;
use serde::{Deserialize, Serialize};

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

structured_type!(A, "contacts:v0.1", Events);
structured_type!(B, "contacts:v0.2", Events);
structured_type!(C, "contacts:v0.3", Events);

/// One Type whose row grammar depends on a config member it owns.
struct Tuned;
impl StructuredType for Tuned {
    const TYPE_ID: &'static str = "tuned:v0.1";
    type Data = Events;
    fn grammar(configs: &[Doc]) -> Result<Doc> {
        let [config] = configs else {
            return Err(StoreError::InvalidConfiguration {
                store: "tuned".into(),
                reason: "ambiguous concurrent config".into(),
            }
            .into());
        };
        let mut grammar = Doc::new();
        if let Some(mode) = config.get("mode") {
            grammar.set("mode", mode.clone());
        }
        Ok(grammar)
    }
}

type S<T = A> = StructuredStore<T>;

// Associative concatenation deliberately has a nonidentity Default. Absent
// subtree nodes must not invent an operation or invoke this application's merge.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
struct Events(Vec<String>);
impl Default for Events {
    fn default() -> Self {
        Self(vec!["not-a-source".into()])
    }
}
impl CRDT for Events {
    fn merge(&self, other: &Self) -> Result<Self> {
        Ok(Self(self.0.iter().chain(&other.0).cloned().collect()))
    }
}
fn events(value: &str) -> Events {
    Events(vec![value.into()])
}
fn native(value: &str) -> Vec<u8> {
    dag_cbor::encode(&events(value)).unwrap()
}

fn at(ids: &[&ID]) -> Snapshot {
    Snapshot::from(ids.iter().map(|id| (*id).clone()).collect::<Vec<_>>())
}
async fn tx_at(db: &Database, ids: &[&ID]) -> Transaction {
    db.new_transaction_at(&at(ids)).await.unwrap()
}
async fn read_at<T: StructuredType>(
    db: &Database,
    name: &str,
    ids: &[&ID],
) -> Result<StructuredState<T>> {
    // `load`, not `get_store`: attribution must not depend on the displayed row.
    S::<T>::load(&tx_at(db, ids).await, name.into())
        .await?
        .read()
        .await
}
async fn type_at(db: &Database, name: &str, ids: &[&ID], entry: &ID) -> Result<ContributionType> {
    tx_at(db, ids)
        .await
        .inspect_contribution(name, entry)
        .await
        .map(|found| found.expect("contribution"))
}
async fn declare<T: StructuredType>(db: &Database, name: &str, ids: &[&ID]) -> ID {
    let tx = tx_at(db, ids).await;
    S::<T>::declare(&tx, name, Doc::new()).await.unwrap();
    tx.commit().await.unwrap()
}
async fn write<T: StructuredType<Data = Events>>(
    db: &Database,
    name: &str,
    ids: &[&ID],
    value: &str,
) -> Result<ID> {
    let tx = tx_at(db, ids).await;
    S::<T>::load(&tx, name.into())
        .await?
        .apply(events(value))
        .await?;
    tx.commit().await
}
#[track_caller]
fn assert_unresolved(error: Error, reason: &str) {
    let Error::Store(error) = &error else {
        panic!("{error}")
    };
    assert!(
        matches!(&**error, StoreError::UnresolvedType { reason: r, .. } if r.contains(reason)),
        "{error}"
    );
}

/// E0 declares A without data, E1 changes to B and writes B data, and F is an A
/// write by a peer that has only seen E0.
async fn offline_fixture() -> (Fixture, Database, ID, ID, ID) {
    let (fixture, db) = setup_tree().await;
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<S>("subject").await.unwrap();
    let e0 = tx.commit().await.unwrap();
    let tx = tx_at(&db, &[&e0]).await;
    let b = S::<B>::declare(&tx, "subject", Doc::new()).await.unwrap();
    b.apply(events("b")).await.unwrap();
    let e1 = tx.commit().await.unwrap();
    let f = write::<A>(&db, "subject", &[&e0], "a").await.unwrap();
    (fixture, db, e0, e1, f)
}

#[tokio::test]
async fn test_structured_contribution_keeps_the_type_its_writer_saw() {
    let (_fixture, db, e0, e1, f) = offline_fixture().await;
    let entry = db.get_entry(&e1).await.unwrap();
    assert_eq!(entry.data("subject").unwrap(), &native("b"), "native bytes");
    assert_eq!(hex::encode(native("b")), "816162");
    assert_eq!(
        db.get_entry(&f).await.unwrap().data("subject").unwrap(),
        &native("a")
    );
    // A parent-only resolver reports A for E1. A current-row resolver reports B
    // for F. Arrival order and the cut that is asked cannot change either.
    for cut in [vec![&e1, &f], vec![&f, &e1]] {
        let b = type_at(&db, "subject", &cut, &e1).await.unwrap();
        assert_eq!(
            (b.type_id.as_str(), b.declared_by),
            (B::TYPE_ID, vec![e1.clone()])
        );
        let a = type_at(&db, "subject", &cut, &f).await.unwrap();
        assert_eq!(
            (a.type_id.as_str(), a.declared_by),
            (A::TYPE_ID, vec![e0.clone()])
        );
        for error in [
            read_at::<A>(&db, "subject", &cut).await.err().unwrap(),
            read_at::<B>(&db, "subject", &cut).await.err().unwrap(),
        ] {
            assert_unresolved(error, "unsupported Type");
        }
        // Only B survives at the join, but it cannot extend the mixed view.
        let tx = tx_at(&db, &cut).await;
        let store = S::<B>::load(&tx, "subject".into()).await.unwrap();
        assert!(store.apply(events("x")).await.is_err());
        assert!(store.local_data().unwrap().is_none());
    }
    assert_eq!(
        read_at::<A>(&db, "subject", &[&f])
            .await
            .unwrap()
            .into_value(),
        events("a")
    );
    assert_eq!(
        read_at::<B>(&db, "subject", &[&e1])
            .await
            .unwrap()
            .into_value(),
        events("b")
    );
    // Outside a cut is not "never registered".
    let error = type_at(&db, "subject", &[&f], &e1).await.err().unwrap();
    assert!(
        matches!(&error, Error::Store(e) if matches!(**e, StoreError::HistoryUnavailable { .. })),
        "{error}"
    );
    assert!(
        tx_at(&db, &[&e1])
            .await
            .inspect_contribution("subject", &e0)
            .await
            .unwrap()
            .is_none(),
        "a declaration without data is not a contribution"
    );
    let x = write::<B>(&db, "subject", &[&e1], "x").await.unwrap();
    assert_eq!(
        type_at(&db, "subject", &[&x], &x)
            .await
            .unwrap()
            .declared_by,
        [e1]
    );
}

#[tokio::test]
async fn test_structured_same_entry_declaration_is_order_independent() {
    let (_fixture, db, e0, ..) = offline_fixture().await;
    for declare_first in [true, false] {
        let tx = tx_at(&db, &[&e0]).await;
        let store = S::<B>::load(&tx, "subject".into()).await.unwrap();
        if declare_first {
            S::<B>::declare(&tx, "subject", Doc::new()).await.unwrap();
        }
        store.apply(events("b")).await.unwrap();
        if !declare_first {
            S::<B>::declare(&tx, "subject", Doc::new()).await.unwrap();
        }
        let id = tx.commit().await.unwrap();
        assert_eq!(
            db.get_entry(&id).await.unwrap().data("subject").unwrap(),
            &native("b")
        );
        let found = type_at(&db, "subject", &[&id], &id).await.unwrap();
        assert_eq!(
            (found.type_id.as_str(), found.declared_by),
            (B::TYPE_ID, vec![id.clone()])
        );
        assert!(db.verify_entry_signature(&id).await.unwrap());
    }
    // Same two orders, with bytes of the Type that is being replaced.
    for declare_first in [true, false] {
        let tx = tx_at(&db, &[&e0]).await;
        let store = tx.get_store::<S>("subject").await.unwrap();
        if declare_first {
            S::<B>::declare(&tx, "subject", Doc::new()).await.unwrap();
        }
        store.apply(events("a")).await.unwrap();
        if !declare_first {
            S::<B>::declare(&tx, "subject", Doc::new()).await.unwrap();
            // The B handle cannot adopt staged A bytes either.
            let b = S::<B>::load(&tx, "subject".into()).await.unwrap();
            assert!(b.apply(events("b")).await.is_err());
        }
        assert_unresolved(
            tx.commit().await.err().unwrap(),
            "encoded for a different Type",
        );
    }
}

#[tokio::test]
async fn test_structured_observed_type_is_emitted_or_refused_without_effects() {
    let (_fixture, db) = setup_tree().await;
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<S>("subject").await.unwrap();
    let e0 = tx.commit().await.unwrap();
    let first = write::<A>(&db, "subject", &[&e0], "a").await.unwrap();
    let changed = declare::<B>(&db, "subject", &[&first]).await;
    let entry = db.get_entry(&changed).await.unwrap();
    assert!(entry.in_subtree("subject") && entry.data("subject").is_err());
    assert_eq!(
        type_at(&db, "subject", &[&changed], &first)
            .await
            .unwrap()
            .type_id,
        A::TYPE_ID
    );
    // A metadata-only change leaves the A history readable as A, not as B.
    assert_eq!(
        read_at::<A>(&db, "subject", &[&changed])
            .await
            .unwrap()
            .into_value(),
        events("a")
    );
    assert!(read_at::<B>(&db, "subject", &[&changed]).await.is_err());

    let before = db.snapshot().await.unwrap();
    let tx = db.new_transaction().await.unwrap();
    assert!(
        tx.get_store::<S>("subject").await.is_err(),
        "ordinary open refuses"
    );
    let stale = S::<A>::load(&tx, "subject".into()).await.unwrap();
    stale.apply(events("a under B")).await.unwrap();
    tx.get_store::<DocStore>("unrelated")
        .await
        .unwrap()
        .set("key", "not committed")
        .await
        .unwrap();
    assert_unresolved(
        tx.commit().await.err().unwrap(),
        "encoded for a different Type",
    );
    assert_eq!(db.snapshot().await.unwrap(), before);
    let tx = db.new_transaction().await.unwrap();
    assert!(
        tx.get_index()
            .await
            .unwrap()
            .get_entry("unrelated")
            .await
            .is_err()
    );

    // Any other route that changes the staged row is checked at commit too.
    let tx = tx_at(&db, &[&first]).await;
    tx.get_store::<S>("subject")
        .await
        .unwrap()
        .apply(events("x"))
        .await
        .unwrap();
    tx.get_index()
        .await
        .unwrap()
        .set_entry("subject", B::TYPE_ID, Doc::new())
        .await
        .unwrap();
    assert_unresolved(
        tx.commit().await.err().unwrap(),
        "encoded for a different Type",
    );
    // Foreign bytes under a structured row have no encoder Type.
    let tx = tx_at(&db, &[&first]).await;
    tx.get_store::<S>("subject").await.unwrap();
    DocStore::load(&tx, "subject".into())
        .await
        .unwrap()
        .set("k", "v")
        .await
        .unwrap();
    assert_unresolved(tx.commit().await.err().unwrap(), "no encoder Type");
    // So do bytes that replaced a typed value after it was staged.
    let tx = tx_at(&db, &[&first]).await;
    let store = tx.get_store::<S>("subject").await.unwrap();
    store.apply(events("x")).await.unwrap();
    assert!(
        DocStore::load(&tx, "subject".into())
            .await
            .unwrap()
            .set("k", "v")
            .await
            .is_err()
    );
    tx.commit().await.unwrap();
}

#[tokio::test]
async fn test_structured_conflicts_need_an_explicit_choice() {
    let (fixture, db) = setup_tree().await;
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<S>("subject").await.unwrap();
    let origin = tx.commit().await.unwrap();
    let left = declare::<B>(&db, "subject", &[&origin]).await;
    let mut right = declare::<C>(&db, "subject", &[&origin]).await;
    // A taller or later declaration does not win.
    right = declare::<C>(&db, "subject", &[&right]).await;
    let join = [&left, &right];
    for error in [
        write::<B>(&db, "subject", &join, "b").await.err().unwrap(),
        write::<C>(&db, "subject", &join, "c").await.err().unwrap(),
    ] {
        assert_unresolved(error, "concurrent declarations disagree");
    }
    // Saving the displayed row would silently choose one.
    let tx = tx_at(&db, &join).await;
    let error = tx
        .get_index()
        .await
        .unwrap()
        .set_subtree_settings("subject", Default::default())
        .await
        .err()
        .unwrap();
    assert_unresolved(error, "concurrent declarations disagree");

    // A valid Entry at the ambiguous cut keeps its unusable Type for good.
    let (l, r) = (
        db.get_entry(&left).await.unwrap(),
        db.get_entry(&right).await.unwrap(),
    );
    let raw = signed_entry(&fixture, &db, &[&l, &r], &[&l, &r], Some(native("?")), None);
    let raw = receive(&fixture, &db, raw).await;
    let repaired = declare::<B>(&db, "subject", &[&raw]).await;
    for cut in [&raw, &repaired] {
        assert_unresolved(
            type_at(&db, "subject", &[cut], &raw).await.err().unwrap(),
            "concurrent declarations disagree",
        );
        assert_unresolved(
            read_at::<B>(&db, "subject", &[cut]).await.err().unwrap(),
            "concurrent declarations disagree",
        );
    }

    let tx = tx_at(&db, &join).await;
    let store = S::<B>::declare(&tx, "subject", Doc::new()).await.unwrap();
    store.apply(events("resolved")).await.unwrap();
    let resolved = tx.commit().await.unwrap();
    // A dominated declaration reachable from another parent is not a conflict.
    let next = write::<B>(&db, "subject", &[&right, &resolved], "next")
        .await
        .unwrap();
    let found = type_at(&db, "subject", &[&next], &next).await.unwrap();
    assert_eq!(
        (found.type_id.as_str(), found.declared_by),
        (B::TYPE_ID, vec![resolved])
    );
    assert_eq!(
        read_at::<B>(&db, "subject", &[&next])
            .await
            .unwrap()
            .into_value()
            .0,
        ["resolved", "next"]
    );
    // Equal concurrent declarations agree, and both are reported.
    let again = declare::<B>(&db, "subject", &[&next]).await;
    let tx = tx_at(&db, &[&next]).await;
    S::<B>::declare(&tx, "subject", Doc::new()).await.unwrap();
    tx.get_store::<S>("distinct").await.unwrap();
    let other = tx.commit().await.unwrap();
    assert_ne!(again, other);
    let joined = write::<B>(&db, "subject", &[&again, &other], "x")
        .await
        .unwrap();
    let found = type_at(&db, "subject", &[&joined], &joined).await.unwrap();
    assert_eq!(found.type_id, B::TYPE_ID);
    assert_eq!(Snapshot::from(found.declared_by), at(&[&again, &other]));
}

#[tokio::test]
async fn test_structured_removal_replacement_and_malformed_rows_do_not_resurrect() {
    let (fixture, db) = setup_tree().await;
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<S>("subject").await.unwrap();
    let origin = tx.commit().await.unwrap();
    let parent = db.get_entry(&origin).await.unwrap();
    let mut deleted = Doc::new();
    deleted.set_literal("subject", Value::Deleted);
    let mut replaced = Doc::new();
    let mut row = Doc::atomic();
    row.set("config", Value::Doc(Doc::new()));
    replaced.set_literal("subject", Value::Doc(row));
    let mut malformed = Doc::new();
    malformed.set_literal("subject", "not a row");
    for (index, reason) in [
        (&deleted, "removed"),
        (&replaced, "removed"),
        (&malformed, "malformed"),
    ] {
        let gone = signed_entry(&fixture, &db, &[&parent], &[&parent], None, Some(index));
        let gone = receive(&fixture, &db, gone).await;
        let gone_entry = db.get_entry(&gone).await.unwrap();
        let value = signed_entry(
            &fixture,
            &db,
            &[&gone_entry],
            &[&gone_entry],
            Some(native("x")),
            None,
        );
        let value = receive(&fixture, &db, value).await;
        assert_unresolved(
            type_at(&db, "subject", &[&value], &value)
                .await
                .err()
                .unwrap(),
            reason,
        );
        // Pure removal/replacement/malformed row is not true absence: ordinary
        // open refuses without staging `_index`, while explicit `declare` starts fresh.
        let tx = tx_at(&db, &[&gone]).await;
        assert_unresolved(S::<B>::open(&tx, "subject").await.err().unwrap(), reason);
        assert_unresolved(tx.get_store::<S<B>>("subject").await.err().unwrap(), reason);
        let noop = tx.commit().await.unwrap();
        assert!(db.get_entry(&noop).await.unwrap().data("_index").is_err());

        // A removal racing a declaration is ambiguous regardless of which
        // displayed row wins LWW height tie-breaking.
        let kept_low = declare::<B>(&db, "subject", &[&origin]).await;
        let right = declare::<C>(&db, "subject", &[&origin]).await;
        let right_entry = db.get_entry(&right).await.unwrap();
        let gone_high = signed_entry(
            &fixture,
            &db,
            &[&right_entry],
            &[&right_entry],
            None,
            Some(index),
        );
        let gone_high = receive(&fixture, &db, gone_high).await;

        let step = declare::<C>(&db, "subject", &[&origin]).await;
        let kept_high = declare::<B>(&db, "subject", &[&step]).await;

        for (gone_id, kept_id, kept_wins_displayed) in
            [(&gone_high, &kept_low, false), (&gone, &kept_high, true)]
        {
            for join in [[gone_id, kept_id], [kept_id, gone_id]] {
                let tx = tx_at(&db, &join).await;
                let displayed = tx.get_index().await.unwrap().get_entry("subject").await;
                if kept_wins_displayed {
                    assert_eq!(displayed.unwrap().type_id, B::TYPE_ID);
                } else {
                    assert!(displayed.is_err());
                }
                assert!(write::<B>(&db, "subject", &join, "x").await.is_err());
                assert_unresolved(S::<B>::open(&tx, "subject").await.err().unwrap(), reason);
                assert_unresolved(tx.get_store::<S<B>>("subject").await.err().unwrap(), reason);
                // Choosing a different handle cannot implicitly settle the conflict.
                assert!(tx.get_store::<DocStore>("subject").await.is_err());
                assert!(
                    tx.get_store::<PasswordStore<DocStore>>("subject")
                        .await
                        .is_err()
                );
                // Refusal must leave no staged `_index` registration behind.
                let untouched = tx.commit().await.unwrap();
                assert!(
                    db.get_entry(&untouched)
                        .await
                        .unwrap()
                        .data("_index")
                        .is_err()
                );

                // Explicit declaration settles the conflict for this Entry onward.
                let tx = tx_at(&db, &join).await;
                let resolved = S::<B>::declare(&tx, "subject", Doc::new()).await.unwrap();
                resolved.apply(events("resolved")).await.unwrap();
                let id = tx.commit().await.unwrap();
                assert_eq!(
                    type_at(&db, "subject", &[&id], &id)
                        .await
                        .unwrap()
                        .declared_by,
                    vec![id]
                );
            }
        }
        // An explicit descendant declaration is a fresh start.
        let fresh = declare::<B>(&db, "subject", &[&gone]).await;
        write::<B>(&db, "subject", &[&fresh], "x").await.unwrap();
    }
}

#[tokio::test]
async fn test_structured_genesis_declares_and_writes() {
    let (fixture, _) = setup_tree().await;
    let db = Database::create_with_init(
        &fixture._client,
        fixture.key.clone(),
        Doc::new(),
        async |tx: &Transaction| {
            let store = tx.get_store::<S>("subject").await?;
            store.apply(events("genesis")).await
        },
    )
    .await
    .unwrap();
    let root = db.root_id().clone();
    let found = type_at(&db, "subject", &[&root], &root).await.unwrap();
    assert_eq!(
        (found.type_id.as_str(), found.declared_by),
        (A::TYPE_ID, vec![root.clone()])
    );
    let next = write::<A>(&db, "subject", &[&root], "next").await.unwrap();
    let state = read_at::<A>(&db, "subject", &[&next]).await.unwrap();
    assert_eq!(state.into_value().0, ["genesis", "next"]);
}

#[tokio::test]
async fn test_structured_main_history_types_an_independent_store_branch() {
    let (fixture, db, _, e1, f) = offline_fixture().await;
    let parent = db.get_entry(&e1).await.unwrap();
    // No Store parents: consumes nothing, but has seen the change to B.
    let raw = signed_entry(&fixture, &db, &[&parent], &[], Some(native("branch")), None);
    let raw = receive(&fixture, &db, raw).await;
    let found = type_at(&db, "subject", &[&raw], &raw).await.unwrap();
    assert_eq!(
        (found.type_id.as_str(), found.declared_by),
        (B::TYPE_ID, vec![e1.clone()])
    );
    assert_eq!(
        read_at::<B>(&db, "subject", &[&raw])
            .await
            .unwrap()
            .into_value()
            .0
            .len(),
        2
    );
    // Seen through main links and not consumed is still part of the frontier.
    let a = db.get_entry(&f).await.unwrap();
    let late = signed_entry(&fixture, &db, &[&a], &[], Some(native("late")), None);
    let late = receive(&fixture, &db, late).await;
    assert_eq!(
        type_at(&db, "subject", &[&late], &late)
            .await
            .unwrap()
            .type_id,
        A::TYPE_ID
    );
    assert_eq!(
        read_at::<A>(&db, "subject", &[&late])
            .await
            .unwrap()
            .into_value()
            .0
            .len(),
        2
    );
}

#[tokio::test]
async fn test_structured_unusable_contributions_are_retained_not_skipped() {
    let (fixture, db) = setup_tree().await;
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<S>("subject")
        .await
        .unwrap()
        .apply(events("a"))
        .await
        .unwrap();
    let a = tx.commit().await.unwrap();
    let parent = db.get_entry(&a).await.unwrap();
    for bad in [
        vec![],
        b"{}".to_vec(),
        vec![0xa0],
        [native("b"), vec![0]].concat(),
    ] {
        let raw = signed_entry(
            &fixture,
            &db,
            &[&parent],
            &[&parent],
            Some(bad.clone()),
            None,
        );
        let bytes = raw.canonical_bytes().unwrap();
        let id = receive(&fixture, &db, raw).await;
        // Zero-length is still an A contribution. The Type rejects the value.
        assert_eq!(
            type_at(&db, "subject", &[&id], &id).await.unwrap().type_id,
            A::TYPE_ID
        );
        assert!(read_at::<A>(&db, "subject", &[&id]).await.is_err());
        assert_eq!(
            db.get_entry(&id).await.unwrap().canonical_bytes().unwrap(),
            bytes
        );
        assert!(db.verify_entry_signature(&id).await.unwrap());
        assert_eq!(
            read_at::<A>(&db, "subject", &[&a])
                .await
                .unwrap()
                .into_value(),
            events("a")
        );
    }

    // Legacy bytes keep their own Type and reader after a new declaration.
    let tx = db.new_transaction_at(&at(&[&a])).await.unwrap();
    tx.get_store::<DocStore>("legacy")
        .await
        .unwrap()
        .set("k", "v")
        .await
        .unwrap();
    let legacy = tx.commit().await.unwrap();
    let original = db
        .get_entry(&legacy)
        .await
        .unwrap()
        .canonical_bytes()
        .unwrap();
    let adopted = declare::<A>(&db, "legacy", &[&legacy]).await;
    assert_eq!(
        type_at(&db, "legacy", &[&adopted], &legacy)
            .await
            .unwrap()
            .type_id,
        "docstore:v0"
    );
    assert_unresolved(
        read_at::<A>(&db, "legacy", &[&adopted])
            .await
            .err()
            .unwrap(),
        "unsupported Type",
    );
    assert!(write::<A>(&db, "legacy", &[&adopted], "x").await.is_err());
    assert_eq!(
        db.get_entry(&legacy)
            .await
            .unwrap()
            .canonical_bytes()
            .unwrap(),
        original
    );
    let old = tx_at(&db, &[&legacy]).await;
    assert_eq!(
        old.get_store::<DocStore>("legacy")
            .await
            .unwrap()
            .get("k")
            .await
            .unwrap()
            .as_text(),
        Some("v")
    );
    // Data whose Store was never registered has no Type to guess.
    assert_unresolved(
        tx_at(&db, &[&a])
            .await
            .inspect_contribution("_settings", db.root_id())
            .await
            .err()
            .unwrap(),
        "no Type was declared",
    );
}

#[tokio::test]
async fn test_structured_config_belongs_to_the_type() {
    let (_fixture, db) = setup_tree().await;
    let mode = |mode: &str| {
        let mut config = Doc::new();
        config.set("mode", mode);
        config.set("label", "ignored by the grammar");
        config
    };
    let tx = db.new_transaction().await.unwrap();
    let store = S::<Tuned>::declare(&tx, "subject", mode("x"))
        .await
        .unwrap();
    store.apply(events("x")).await.unwrap();
    let x = tx.commit().await.unwrap();

    // A grammar-neutral edit neither declares a Type nor changes the view.
    let tx = tx_at(&db, &[&x]).await;
    let mut label = Doc::new();
    label.set("label", "People");
    let store = tx.get_store::<S<Tuned>>("subject").await.unwrap();
    store.set_config(label).await.unwrap();
    store.apply(events("same")).await.unwrap();
    let same = tx.commit().await.unwrap();
    let index = Doc::decode(db.get_entry(&same).await.unwrap().data("_index").unwrap()).unwrap();
    let row = index.get_literal("subject").unwrap().as_doc().unwrap();
    assert!(row.get_literal("type").is_none() && row.get_literal("config").is_some());
    assert_eq!(
        type_at(&db, "subject", &[&same], &same)
            .await
            .unwrap()
            .declared_by,
        std::slice::from_ref(&x)
    );
    assert_eq!(
        read_at::<Tuned>(&db, "subject", &[&same])
            .await
            .unwrap()
            .into_value()
            .0,
        ["x", "same"]
    );
    let config = tx_at(&db, &[&same]).await;
    let config = config
        .get_store::<S<Tuned>>("subject")
        .await
        .unwrap()
        .get_config()
        .await
        .unwrap();
    assert_eq!(config.get_as::<&str>("mode"), Some("x"));
    assert_eq!(config.get_as::<&str>("label"), Some("People"));

    // A config change under one Type is not a new Type, and is not combined.
    let tx = tx_at(&db, &[&same]).await;
    let store = tx.get_store::<S<Tuned>>("subject").await.unwrap();
    store.set_config(mode("y")).await.unwrap();
    assert!(store.apply(events("y")).await.is_err());
    let y = tx.commit().await.unwrap();
    assert_eq!(
        read_at::<Tuned>(&db, "subject", &[&y])
            .await
            .unwrap()
            .into_value()
            .0,
        ["x", "same"],
        "old values keep the config they were written under"
    );
    assert!(write::<Tuned>(&db, "subject", &[&y], "y").await.is_err());
    // Bytes encoded for x are not retagged by a later staged config.
    let tx = tx_at(&db, &[&same]).await;
    let store = tx.get_store::<S<Tuned>>("subject").await.unwrap();
    store.apply(events("x")).await.unwrap();
    store.set_config(mode("y")).await.unwrap();
    assert_unresolved(tx.commit().await.err().unwrap(), "different Store config");
    // The Type cannot resolve concurrent configs, so a join is refused while
    // each branch stays readable.
    let tx = tx_at(&db, &[&same]).await;
    let store = tx.get_store::<S<Tuned>>("subject").await.unwrap();
    store.set_config(mode("z")).await.unwrap();
    let z = tx.commit().await.unwrap();
    for branch in [&y, &z] {
        assert!(read_at::<Tuned>(&db, "subject", &[branch]).await.is_ok());
    }
    assert!(
        write::<Tuned>(&db, "subject", &[&y, &z], "?")
            .await
            .is_err()
    );
    // Neither does the half of a join that matches the values already there.
    let tx = tx_at(&db, &[&same]).await;
    let store = tx.get_store::<S<Tuned>>("subject").await.unwrap();
    store.set_config(mode("x")).await.unwrap();
    let kept = tx.commit().await.unwrap();
    for other in [&y, &z] {
        let error = write::<Tuned>(&db, "subject", &[&kept, other], "?")
            .await
            .err()
            .unwrap();
        assert!(error.to_string().contains("ambiguous"), "{error}");
    }
    let tx = tx_at(&db, &[&y, &z]).await;
    S::<Tuned>::declare(&tx, "subject", mode("x"))
        .await
        .unwrap();
    let settled = tx.commit().await.unwrap();
    let last = write::<Tuned>(&db, "subject", &[&settled], "last")
        .await
        .unwrap();
    assert_eq!(
        read_at::<Tuned>(&db, "subject", &[&last])
            .await
            .unwrap()
            .into_value()
            .0,
        ["x", "same", "last"]
    );
    // A config edit made through another Type's handle is refused at commit.
    let tx = tx_at(&db, &[&last]).await;
    let stale = S::<A>::load(&tx, "subject".into()).await.unwrap();
    stale.set_config(mode("a")).await.unwrap();
    assert_unresolved(tx.commit().await.err().unwrap(), "config was edited");
    // Settings are independent of both.
    let tx = tx_at(&db, &[&last]).await;
    let store = tx.get_store::<S<Tuned>>("subject").await.unwrap();
    store.set_height_strategy(None).await.unwrap();
    let settings = tx.commit().await.unwrap();
    write::<Tuned>(&db, "subject", &[&settings], "ok")
        .await
        .unwrap();
}

#[tokio::test]
async fn test_structured_offline_settings_are_not_declarations() {
    use eidetica::{HeightStrategy, store::SubtreeSettings};

    let wanted = SubtreeSettings {
        height_strategy: Some(HeightStrategy::Incremental),
    };

    // Offline Registry::set_subtree_settings writes only a settings patch for both
    // single-segment and dotted literal Store names: no type/config copy, no false
    // Type conflict on join, and settings/type/config preservation across updates.
    for name in ["subject", "team.notes"] {
        let (_fixture, db) = setup_tree().await;
        let mut cfg_a = Doc::new();
        cfg_a.set("mode", "v1");
        let tx = tx_at(&db, &[db.root_id()]).await;
        S::<A>::declare(&tx, name, cfg_a).await.unwrap();
        let a = tx.commit().await.unwrap();

        let mut cfg_b = Doc::new();
        cfg_b.set("mode", "v2");
        let tx = tx_at(&db, &[&a]).await;
        S::<B>::declare(&tx, name, cfg_b).await.unwrap();
        let b = tx.commit().await.unwrap();

        let tx = tx_at(&db, &[&a]).await;
        let index = tx.get_index().await.unwrap();
        index
            .set_subtree_settings(name, wanted.clone())
            .await
            .unwrap();
        assert_eq!(index.get_subtree_settings(name).await.unwrap(), wanted);
        let settings = tx.commit().await.unwrap();

        let settings_entry = db.get_entry(&settings).await.unwrap();
        let index_delta = Doc::decode(settings_entry.data("_index").unwrap()).unwrap();
        let Some(Value::Doc(row)) = index_delta.get_literal(name) else {
            panic!("expected literal row patch for {name}, got {index_delta}");
        };
        assert!(!row.is_atomic());
        assert!(row.get_literal("type").is_none(), "copied type: {row}");
        assert!(row.get_literal("config").is_none(), "copied config: {row}");
        assert!(row.get_literal("settings").is_some());
        if name.contains('.') {
            assert!(
                index_delta.get_literal("team").is_none(),
                "literal dotted Store created nested path: {index_delta}"
            );
        }

        let tx = tx_at(&db, &[&settings, &b]).await;
        assert_eq!(
            tx.get_index()
                .await
                .unwrap()
                .get_subtree_settings(name)
                .await
                .unwrap(),
            wanted
        );
        let store = tx.get_store::<S<B>>(name).await.unwrap();
        assert_eq!(
            store.get_height_strategy().await.unwrap(),
            Some(HeightStrategy::Incremental)
        );
        assert_eq!(
            store.get_config().await.unwrap().get_as::<&str>("mode"),
            Some("v2")
        );
        store.apply(events("B")).await.unwrap();
        let written = tx
            .commit()
            .await
            .expect("settings-only edit must not create a Type conflict");

        let found = type_at(&db, name, &[&written], &written).await.unwrap();
        assert_eq!(
            (found.type_id.as_str(), found.declared_by),
            (B::TYPE_ID, vec![b.clone()])
        );
        assert_eq!(
            read_at::<B>(&db, name, &[&written])
                .await
                .unwrap()
                .into_value(),
            events("B")
        );

        // Resetting settings to default clears the override durably without
        // copying type/config or creating a new Type declaration.
        let tx = tx_at(&db, &[&written]).await;
        let index = tx.get_index().await.unwrap();
        index
            .set_subtree_settings(name, SubtreeSettings::default())
            .await
            .unwrap();
        assert_eq!(
            index.get_subtree_settings(name).await.unwrap(),
            SubtreeSettings::default()
        );
        let cleared = tx.commit().await.unwrap();
        let cleared_delta = Doc::decode(
            db.get_entry(&cleared)
                .await
                .unwrap()
                .data("_index")
                .unwrap(),
        )
        .unwrap();
        let Some(Value::Doc(cleared_row)) = cleared_delta.get_literal(name) else {
            panic!("expected literal settings clear patch for {name}, got {cleared_delta}");
        };
        assert!(!cleared_row.is_atomic());
        assert!(cleared_row.get_literal("type").is_none());
        assert!(cleared_row.get_literal("config").is_none());
        assert!(cleared_row.get_literal("settings").is_some());

        let tx = tx_at(&db, &[&cleared]).await;
        assert_eq!(
            tx.get_index()
                .await
                .unwrap()
                .get_subtree_settings(name)
                .await
                .unwrap(),
            SubtreeSettings::default()
        );
        let store = tx.get_store::<S<B>>(name).await.unwrap();
        assert_eq!(store.get_height_strategy().await.unwrap(), None);
        assert_eq!(
            store.get_config().await.unwrap().get_as::<&str>("mode"),
            Some("v2")
        );
        let after_clear = write::<B>(&db, name, &[&cleared], "after-clear")
            .await
            .unwrap();
        assert_eq!(
            type_at(&db, name, &[&after_clear], &after_clear)
                .await
                .unwrap()
                .declared_by,
            vec![b]
        );

        // Settings edits never resolve a Type conflict, whether attempted at
        // the conflict cut or authored on one branch before the join.
        let (_fixture, conflict_db) = setup_tree().await;
        let origin = declare::<A>(&conflict_db, name, &[conflict_db.root_id()]).await;
        let left = declare::<B>(&conflict_db, name, &[&origin]).await;
        let right = declare::<C>(&conflict_db, name, &[&origin]).await;

        let tx = tx_at(&conflict_db, &[&left, &right]).await;
        assert_unresolved(
            tx.get_index()
                .await
                .unwrap()
                .set_subtree_settings(name, wanted.clone())
                .await
                .unwrap_err(),
            "concurrent declarations disagree",
        );
        // Low-level load bypasses the open-time Type check, not the settings check.
        let store = S::<B>::load(&tx, name.into()).await.unwrap();
        assert_unresolved(
            store
                .set_height_strategy(Some(HeightStrategy::Incremental))
                .await
                .unwrap_err(),
            "concurrent declarations disagree",
        );
        let untouched = tx.commit().await.unwrap();
        assert!(
            conflict_db
                .get_entry(&untouched)
                .await
                .unwrap()
                .data("_index")
                .is_err()
        );

        let tx = tx_at(&conflict_db, &[&left]).await;
        tx.get_index()
            .await
            .unwrap()
            .set_subtree_settings(name, wanted.clone())
            .await
            .unwrap();
        let left_settings = tx.commit().await.unwrap();
        for join in [[&left_settings, &right], [&right, &left_settings]] {
            assert_unresolved(
                write::<B>(&conflict_db, name, &join, "b")
                    .await
                    .unwrap_err(),
                "concurrent declarations disagree",
            );
            assert_unresolved(
                write::<C>(&conflict_db, name, &join, "c")
                    .await
                    .unwrap_err(),
                "concurrent declarations disagree",
            );
            let tx = tx_at(&conflict_db, &join).await;
            assert_unresolved(
                tx.get_index()
                    .await
                    .unwrap()
                    .set_subtree_settings(name, SubtreeSettings::default())
                    .await
                    .unwrap_err(),
                "concurrent declarations disagree",
            );
        }
        let tx = tx_at(&conflict_db, &[&left_settings, &right]).await;
        let settled = S::<B>::declare(&tx, name, Doc::new()).await.unwrap();
        settled.apply(events("settled")).await.unwrap();
        let settled_id = tx.commit().await.unwrap();
        let tx = tx_at(&conflict_db, &[&settled_id]).await;
        assert_eq!(
            tx.get_index()
                .await
                .unwrap()
                .get_subtree_settings(name)
                .await
                .unwrap(),
            wanted
        );
    }

    // Offline settings edits must not copy config and cause a config conflict.
    let (_fixture, db) = setup_tree().await;
    let mut mode_x = Doc::new();
    mode_x.set("mode", "x");
    let mut mode_y = Doc::new();
    mode_y.set("mode", "y");
    let tx = tx_at(&db, &[db.root_id()]).await;
    S::<Tuned>::declare(&tx, "subject", mode_x).await.unwrap();
    let origin = tx.commit().await.unwrap();

    let tx = tx_at(&db, &[&origin]).await;
    tx.get_store::<S<Tuned>>("subject")
        .await
        .unwrap()
        .set_config(mode_y)
        .await
        .unwrap();
    let reconfigured = tx.commit().await.unwrap();

    let tx = tx_at(&db, &[&origin]).await;
    tx.get_index()
        .await
        .unwrap()
        .set_subtree_settings("subject", wanted)
        .await
        .unwrap();
    let settings = tx.commit().await.unwrap();

    let written = write::<Tuned>(&db, "subject", &[&settings, &reconfigured], "y-value")
        .await
        .expect("settings-only edit must not create a config conflict");
    assert_eq!(
        read_at::<Tuned>(&db, "subject", &[&written])
            .await
            .unwrap()
            .into_value(),
        events("y-value")
    );
    let tx = tx_at(&db, &[&written]).await;
    let store = tx.get_store::<S<Tuned>>("subject").await.unwrap();
    assert_eq!(
        store.get_config().await.unwrap().get_as::<&str>("mode"),
        Some("y")
    );
    assert_eq!(
        store.get_height_strategy().await.unwrap(),
        Some(HeightStrategy::Incremental)
    );
}

#[tokio::test]
async fn test_registry_settings_leave_concurrent_docstore_configs_alone() {
    let (_fixture, db) = setup_tree().await;
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<DocStore>("ordinary").await.unwrap();
    let origin = tx.commit().await.unwrap();
    let mut branches = Vec::new();
    for mode in ["left", "right"] {
        let tx = tx_at(&db, &[&origin]).await;
        let mut config = Doc::new();
        config.set("mode", mode);
        tx.get_store::<DocStore>("ordinary")
            .await
            .unwrap()
            .set_config(config)
            .await
            .unwrap();
        branches.push(tx.commit().await.unwrap());
    }
    let tx = tx_at(&db, &[&branches[0], &branches[1]]).await;
    tx.get_index()
        .await
        .unwrap()
        .set_subtree_settings("ordinary", Default::default())
        .await
        .unwrap();
    let id = tx.commit().await.unwrap();
    let patch = Doc::decode(db.get_entry(&id).await.unwrap().data("_index").unwrap()).unwrap();
    let row = patch.get_literal("ordinary").unwrap().as_doc().unwrap();
    assert!(row.get_literal("settings").is_some());
    assert!(row.get_literal("type").is_none() && row.get_literal("config").is_none());
}

#[tokio::test]
async fn test_registry_settings_refuse_conflicting_legacy_dotted_types() {
    let (_fixture, db) = setup_tree().await;
    let name = "legacy.notes";
    let mut branches = Vec::new();
    for type_id in [A::TYPE_ID, B::TYPE_ID] {
        let tx = tx_at(&db, &[db.root_id()]).await;
        tx.get_index()
            .await
            .unwrap()
            .set_entry(name, type_id, Doc::new())
            .await
            .unwrap();
        branches.push(tx.commit().await.unwrap());
    }

    // A later tombstone hides the row in the merged view, but still races B.
    let tx = tx_at(&db, &[&branches[0]]).await;
    let raw_index = DocStore::load(&tx, "_index".into()).await.unwrap();
    assert!(raw_index.delete(name).await.unwrap());
    let deleted = tx.commit().await.unwrap();

    for (left, visible) in [(&branches[0], true), (&deleted, false)] {
        let tx = tx_at(&db, &[left, &branches[1]]).await;
        let index = tx.get_index().await.unwrap();
        let displayed = index.get_entry(name).await;
        if visible {
            assert!(displayed.is_ok());
        } else {
            assert!(displayed.unwrap_err().is_not_found());
        }
        assert_unresolved(
            index
                .set_subtree_settings(name, Default::default())
                .await
                .unwrap_err(),
            "concurrent declarations disagree",
        );
    }
}

#[tokio::test]
async fn test_registry_set_subtree_settings_legacy_paths_and_boundaries() {
    use eidetica::{HeightStrategy, Registered, store::SubtreeSettings};

    let wanted = SubtreeSettings {
        height_strategy: Some(HeightStrategy::Incremental),
    };

    // Legacy dotted path names patch only settings at the nested path without
    // copying type/config, disturbing sibling entries, or creating a literal key.
    let (_fixture, db) = setup_tree().await;
    let mut cfg_v1 = Doc::new();
    cfg_v1.set("k", "v1");
    let tx = db.new_transaction().await.unwrap();
    let index = tx.get_index().await.unwrap();
    index
        .set_entry("legacy.notes", DocStore::type_id(), cfg_v1.clone())
        .await
        .unwrap();
    index
        .set_entry("legacy.other", DocStore::type_id(), Doc::new())
        .await
        .unwrap();
    let origin = tx.commit().await.unwrap();

    let tx = tx_at(&db, &[&origin]).await;
    let index = tx.get_index().await.unwrap();
    index
        .set_subtree_settings("legacy.notes", wanted.clone())
        .await
        .unwrap();
    let staged = index.get_entry("legacy.notes").await.unwrap();
    assert_eq!(
        index.get_resolved_entry("legacy.notes").await.unwrap(),
        staged
    );
    assert_eq!(staged.type_id, DocStore::type_id());
    assert_eq!(staged.config, cfg_v1);
    assert_eq!(staged.settings, wanted);
    assert_eq!(
        index.get_subtree_settings("legacy.notes").await.unwrap(),
        wanted
    );
    let settings_id = tx.commit().await.unwrap();

    let delta = Doc::decode(
        db.get_entry(&settings_id)
            .await
            .unwrap()
            .data("_index")
            .unwrap(),
    )
    .unwrap();
    assert!(
        delta.get_literal("legacy.notes").is_none(),
        "legacy path must not create a literal key: {delta}"
    );
    assert!(delta.get("legacy.other").is_none());
    let Some(Value::Doc(row)) = delta.get("legacy.notes") else {
        panic!("expected nested settings patch for legacy.notes, got {delta}");
    };
    assert!(!row.is_atomic());
    assert!(row.get_literal("type").is_none(), "copied type: {row}");
    assert!(row.get_literal("config").is_none(), "copied config: {row}");
    assert!(row.get_literal("settings").is_some());

    // Offline legacy settings patch does not clobber a concurrent type/config update.
    let mut cfg_v2 = Doc::new();
    cfg_v2.set("k", "v2");
    let tx = tx_at(&db, &[&origin]).await;
    tx.get_index()
        .await
        .unwrap()
        .set_entry("legacy.notes", "custom:v2", cfg_v2.clone())
        .await
        .unwrap();
    let upgraded = tx.commit().await.unwrap();

    let tx = tx_at(&db, &[&settings_id, &upgraded]).await;
    let index = tx.get_index().await.unwrap();
    let merged = index.get_entry("legacy.notes").await.unwrap();
    assert_eq!(merged.type_id, "custom:v2");
    assert_eq!(merged.config, cfg_v2);
    assert_eq!(merged.settings, wanted);
    assert_eq!(
        index.get_subtree_settings("legacy.notes").await.unwrap(),
        wanted
    );
    assert_eq!(
        index.get_entry("legacy.other").await.unwrap().type_id,
        DocStore::type_id()
    );

    // Clearing settings resets the override durably on legacy paths too.
    index
        .set_subtree_settings("legacy.notes", SubtreeSettings::default())
        .await
        .unwrap();
    assert_eq!(
        index.get_subtree_settings("legacy.notes").await.unwrap(),
        SubtreeSettings::default()
    );
    let cleared = tx.commit().await.unwrap();
    let tx = tx_at(&db, &[&cleared]).await;
    let after_clear = tx
        .get_index()
        .await
        .unwrap()
        .get_entry("legacy.notes")
        .await
        .unwrap();
    assert_eq!(after_clear.type_id, "custom:v2");
    assert_eq!(after_clear.config, cfg_v2);
    assert_eq!(after_clear.settings, SubtreeSettings::default());

    // Same-transaction registration followed by set_subtree_settings preserves
    // the staged type/config alongside the settings patch.
    for name in ["fresh", "ns.path"] {
        let mut cfg = Doc::new();
        cfg.set("k", "v");
        let tx = db.new_transaction().await.unwrap();
        let index = tx.get_index().await.unwrap();
        index
            .set_entry(name, DocStore::type_id(), cfg.clone())
            .await
            .unwrap();
        index
            .set_subtree_settings(name, wanted.clone())
            .await
            .unwrap();
        let staged = index.get_entry(name).await.unwrap();
        assert_eq!(staged.type_id, DocStore::type_id());
        assert_eq!(staged.config, cfg);
        assert_eq!(staged.settings, wanted);
        let id = tx.commit().await.unwrap();

        let tx = tx_at(&db, &[&id]).await;
        let committed = tx.get_index().await.unwrap().get_entry(name).await.unwrap();
        assert_eq!(committed.type_id, DocStore::type_id());
        assert_eq!(committed.config, cfg);
        assert_eq!(committed.settings, wanted);
    }

    // Unregistered names fail with not-found and read back default settings.
    let tx = db.new_transaction().await.unwrap();
    let index = tx.get_index().await.unwrap();
    for missing in ["missing", "missing.dotted"] {
        assert!(
            index
                .get_resolved_entry(missing)
                .await
                .unwrap_err()
                .is_not_found()
        );
        let err = index
            .set_subtree_settings(missing, wanted.clone())
            .await
            .unwrap_err();
        assert!(
            err.is_not_found(),
            "expected not-found for {missing}: {err}"
        );
        assert_eq!(
            index.get_subtree_settings(missing).await.unwrap(),
            SubtreeSettings::default()
        );
    }

    // When both literal and legacy path forms exist for a dotted name, refuse
    // to guess which row to patch or read.
    let (_fixture, alias_db) = setup_tree().await;
    let literal = declare::<A>(&alias_db, "dup.name", &[alias_db.root_id()]).await;
    let tx = tx_at(&alias_db, &[&literal]).await;
    tx.get_index()
        .await
        .unwrap()
        .set_entry("dup.name", B::TYPE_ID, Doc::new())
        .await
        .unwrap();
    let both = tx.commit().await.unwrap();
    let tx = tx_at(&alias_db, &[&both]).await;
    let index = tx.get_index().await.unwrap();
    let err = index
        .set_subtree_settings("dup.name", wanted)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            Error::Store(ref e) if matches!(e.as_ref(), StoreError::InvalidOperation { .. })
        ),
        "{err}"
    );
    assert!(index.get_subtree_settings("dup.name").await.is_err());
    assert_eq!(
        index.get_entry("dup.name").await.unwrap().type_id,
        B::TYPE_ID
    );
    assert!(matches!(
        index.get_resolved_entry("dup.name").await.unwrap_err(),
        Error::Store(e) if matches!(e.as_ref(), StoreError::InvalidOperation { .. })
    ));

    // A malformed path is not absence even when a valid literal row exists.
    let tx = tx_at(&alias_db, &[&literal]).await;
    DocStore::load(&tx, "_index".into())
        .await
        .unwrap()
        .set("dup.name", "not a row")
        .await
        .unwrap();
    let index = tx.get_index().await.unwrap();
    assert!(matches!(
        index.get_resolved_entry("dup.name").await.unwrap_err(),
        Error::Store(e) if matches!(e.as_ref(), StoreError::DeserializationFailed { .. })
    ));
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Numbers {
    lo: i64,
    hi: u64,
    #[serde(with = "eidetica::store::schema::u128_bytes")]
    wide_u: u128,
    #[serde(with = "eidetica::store::schema::i128_bytes")]
    wide_i: i128,
    #[serde(with = "serde_bytes")]
    bytes: Vec<u8>,
    pairs: KeyedPairs<(i64, u64), String>,
}

structured_type!(Rows, "rows:v0.1", Map<String, Lww<Numbers>>);

#[test]
fn test_structured_domains_and_complete_nested_state() {
    for (u, i) in [
        (0, 0),
        (1, -1),
        (u128::MAX, i128::MIN),
        (u128::MAX, i128::MAX),
    ] {
        let record = Numbers {
            lo: i64::MIN,
            hi: u64::MAX,
            wide_u: u,
            wide_i: i,
            bytes: vec![0, 255],
            pairs: KeyedPairs(vec![((1, 2), "b".into()), ((-1, 0), "a".into())]),
        };
        let mut map = Map::new();
        map.insert("".to_string(), Lww::Set(record));
        map.insert("literal.key".into(), Lww::Delete);
        map.insert("λ".into(), Lww::NoOp);
        let encoded = StructuredState::<Rows>::new(map.clone()).encode().unwrap();
        assert_eq!(
            encoded,
            dag_cbor::encode(&map).unwrap(),
            "no common framing"
        );
        let decoded = StructuredState::<Rows>::decode(&encoded).unwrap();
        assert_eq!(decoded.encode().unwrap(), encoded);
        let state = decoded.into_value();
        assert_eq!(state.get("literal.key"), Some(&Lww::Delete));
        assert_eq!(state.get("λ"), Some(&Lww::NoOp));
        let Lww::Set(record) = state.get("").unwrap() else {
            panic!()
        };
        assert_eq!(
            (record.lo, record.hi, record.wide_u, record.wide_i),
            (i64::MIN, u64::MAX, u, i)
        );
        let mut next = Map::new();
        next.insert("".into(), Lww::Delete);
        assert_eq!(state.merge(&next).unwrap(), map.merge(&next).unwrap());
        let mut raw: Ipld = dag_cbor::decode(&encoded).unwrap();
        let Ipld::Map(rows) = &mut raw else { panic!() };
        let Ipld::Map(set) = rows.get_mut("").unwrap() else {
            panic!()
        };
        let Ipld::Map(fields) = set.get_mut("Set").unwrap() else {
            panic!()
        };
        fields.insert("wide_u".into(), Ipld::Bytes(vec![0; 15]));
        assert!(StructuredState::<Rows>::decode(&dag_cbor::encode(&raw).unwrap()).is_err());
    }
    let btree = BTreeMap::from([("z".to_owned(), 1u64), ("aa".to_owned(), 2)]);
    let hash = HashMap::from([("aa".to_owned(), 2u64), ("z".to_owned(), 1)]);
    assert_eq!(
        dag_cbor::encode(&btree).unwrap(),
        dag_cbor::encode(&hash).unwrap()
    );
    let pairs = KeyedPairs(vec![(2u64, 1u64), (1, 2)]);
    assert_eq!(
        dag_cbor::encode(&pairs).unwrap(),
        dag_cbor::encode(&KeyedPairs(vec![(1u64, 2u64), (2, 1)])).unwrap()
    );
    assert!(dag_cbor::encode(&KeyedPairs(vec![(1u64, 2u64), (1, 3)])).is_err());
    assert!(dag_cbor::encode(&KeyedPairs(vec![(0.0f64, 1u64), (-0.0, 2)])).is_err());
    for pair in [(i64::MIN, 0u64), (i64::MAX, u64::MAX)] {
        let bytes = dag_cbor::encode(&pair).unwrap();
        assert_eq!(dag_cbor::decode::<(i64, u64)>(&bytes).unwrap(), pair);
    }
    assert!(
        dag_cbor::decode::<KeyedPairs<u64, u64>>(
            &dag_cbor::encode(&vec![(2u64, 1u64), (1, 2)]).unwrap()
        )
        .is_err()
    );
    // A known Type cannot authorize lossy application decoding.
    #[derive(Clone, Serialize, Deserialize)]
    struct Partial {
        retained: u64,
    }
    impl CRDT for Partial {
        fn merge(&self, other: &Self) -> Result<Self> {
            Ok(other.clone())
        }
    }
    structured_type!(Lossy, "lossy:v0.1", Partial);
    let bytes = dag_cbor::encode(&BTreeMap::from([
        ("retained".to_owned(), 1u64),
        ("lost".to_owned(), 2),
    ]))
    .unwrap();
    assert!(StructuredState::<Lossy>::decode(&bytes).is_err());
    assert!(!StructuredState::<A>::default().has_source());
    assert!(StructuredState::<A>::default().encode().is_err());
}

async fn request(db: &Database, name: &str, main: &Snapshot, encrypted: bool) -> StoreStateRequest {
    let backend = db.backend().unwrap();
    let source = backend
        .store_snapshot_at(db.root_id(), name, main)
        .await
        .unwrap();
    StoreStateRequest {
        database: db.root_id().clone(),
        store: name.into(),
        lifecycle: StoreStateLifecycle::Derived,
        scope: CacheScope::Shared,
        source_key: source.store_cache_key_bytes(),
        projection: ProjectionDescriptor {
            name: if encrypted {
                "eidetica/password/eidetica/structured-opaque"
            } else {
                "eidetica/structured-opaque"
            }
            .into(),
            version: 3,
        },
    }
}
async fn seed(db: &Database, req: StoreStateRequest, bytes: Vec<u8>) {
    let backend = db.backend().unwrap();
    let token = backend.begin_store_state_staging(req).await.unwrap();
    backend
        .stage_store_state_records(
            &token,
            BTreeMap::from([(OPAQUE_STATE_KEY.to_vec(), Some(bytes))]),
        )
        .await
        .unwrap();
    backend.publish_store_state(token).await.unwrap();
}

#[tokio::test]
async fn test_structured_mixed_stores_cache_and_legacy_formats() {
    let (fixture, db) = setup_tree().await;
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<S>("empty").await.unwrap();
    let empty = tx.commit().await.unwrap();
    for _ in 0..2 {
        assert!(
            !read_at::<A>(&db, "empty", &[&empty])
                .await
                .unwrap()
                .has_source()
        );
    }
    let req = request(&db, "empty", &at(&[&empty]), false).await;
    let backend = db.backend().unwrap();
    assert!(backend.resolve_store_state(&req).await.unwrap().is_none());

    let tx = db.new_transaction().await.unwrap();
    let first = tx.get_store::<S>("first").await.unwrap();
    let second = tx.get_store::<S<B>>("second.雪").await.unwrap();
    first.apply(events("one")).await.unwrap();
    second.apply(events("two")).await.unwrap();
    tx.get_store::<DocStore>("legacy")
        .await
        .unwrap()
        .set("k", "legacy")
        .await
        .unwrap();
    let id = tx.commit().await.unwrap();
    let original = db.get_entry(&id).await.unwrap();
    let bytes = original.canonical_bytes().unwrap();
    for (name, expected) in [
        ("first", A::TYPE_ID),
        ("second.雪", B::TYPE_ID),
        ("legacy", "docstore:v0"),
    ] {
        // Inspection needs no code for the Type it reports.
        let found = type_at(&db, name, &[&id], &id).await.unwrap();
        assert_eq!(
            (found.type_id.as_str(), found.declared_by),
            (expected, vec![id.clone()])
        );
    }
    let check = db.new_transaction().await.unwrap();
    assert!(check.get_store::<DocStore>("first").await.is_err());
    assert!(check.get_store::<S>("legacy").await.is_err());
    assert!(check.get_store::<S>("second.雪").await.is_err());
    assert!(read_at::<A>(&db, "legacy", &[&id]).await.is_err());
    // The path form of a literal name is a different, ambiguous registration.
    let tx = db.new_transaction().await.unwrap();
    assert!(tx.get_store::<DocStore>("second.雪").await.is_err());
    tx.get_index()
        .await
        .unwrap()
        .set_entry("second.雪", B::TYPE_ID, Doc::new())
        .await
        .unwrap();
    let alias = tx.commit().await.unwrap();
    assert_unresolved(
        write::<B>(&db, "second.雪", &[&alias], "x")
            .await
            .err()
            .unwrap(),
        "malformed registration",
    );

    for clear in [false, false, true] {
        if clear {
            fixture
                .source
                .backend()
                .clear_derived_store_state()
                .await
                .unwrap();
        }
        assert_eq!(
            read_at::<A>(&db, "first", &[&id])
                .await
                .unwrap()
                .into_value(),
            events("one")
        );
        assert_eq!(
            read_at::<B>(&db, "second.雪", &[&id])
                .await
                .unwrap()
                .into_value(),
            events("two")
        );
    }
    // A cached value of another Type, or untyped bytes, is never decoded.
    let record = {
        let req = request(&db, "second.雪", &at(&[&id]), false).await;
        let view = backend.resolve_store_state(&req).await.unwrap().unwrap();
        backend
            .store_state_record_get(&view, OPAQUE_STATE_KEY)
            .await
            .unwrap()
            .unwrap()
    };
    fixture
        .source
        .backend()
        .clear_derived_store_state()
        .await
        .unwrap();
    for poison in [record, native("poison")] {
        let req = request(&db, "first", &at(&[&id]), false).await;
        seed(&db, req, poison).await;
        assert!(read_at::<A>(&db, "first", &[&id]).await.is_err());
        // Nor can a matching cache overrule the source.
        assert_unresolved(
            read_at::<B>(&db, "first", &[&id]).await.err().unwrap(),
            "unsupported Type",
        );
        fixture
            .source
            .backend()
            .clear_derived_store_state()
            .await
            .unwrap();
    }
    assert_eq!(
        read_at::<A>(&db, "first", &[&id])
            .await
            .unwrap()
            .into_value(),
        events("one")
    );
    let after = db.get_entry(&id).await.unwrap();
    assert_eq!(after.canonical_bytes().unwrap(), bytes);
    assert_eq!(after.auth(), original.auth());
    assert!(db.verify_entry_signature(&id).await.unwrap());
    assert_eq!(
        db.get_store_viewer::<DocStore>("legacy")
            .await
            .unwrap()
            .get("k")
            .await
            .unwrap()
            .as_text(),
        Some("legacy")
    );
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(transparent)]
#[derive(Default)]
struct Fallible(Vec<String>);
impl Serialize for Fallible {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        if self.0.iter().any(|x| x == "serialize-secret") {
            return Err(serde::ser::Error::custom("serialize-secret"));
        }
        self.0.serialize(s)
    }
}
impl CRDT for Fallible {
    fn merge(&self, other: &Self) -> Result<Self> {
        if other.0.iter().any(|x| x == "merge-secret") {
            return Err(eidetica::store::StoreError::ImplementationError {
                store: "secret-schema".into(),
                reason: "merge-secret".into(),
            }
            .into());
        }
        Ok(Self(self.0.iter().chain(&other.0).cloned().collect()))
    }
}
structured_type!(Fa, "fallible:v0.1", Fallible);
structured_type!(Fb, "fallible:v0.2", Fallible);
type F<T = Fa> = StructuredStore<T>;

#[tokio::test]
async fn test_structured_atomic_staging_and_cloned_handles() {
    let (_fixture, db) = setup_tree().await;
    let tx = db.new_transaction().await.unwrap();
    let s = tx.get_store::<F>("subject").await.unwrap();
    s.apply(Fallible(vec!["first".into()])).await.unwrap();
    let before = s.local_data().unwrap().unwrap().encode().unwrap();
    for failure in ["merge-secret", "serialize-secret"] {
        assert!(s.apply(Fallible(vec![failure.into()])).await.is_err());
        assert_eq!(s.local_data().unwrap().unwrap().encode().unwrap(), before);
    }
    assert!(tx.get_store::<F<Fb>>("subject").await.is_err());
    assert_eq!(s.local_data().unwrap().unwrap().encode().unwrap(), before);
    let mut joins = vec![];
    for i in 0..12 {
        let handle = s.clone();
        joins.push(tokio::spawn(async move {
            handle.apply(Fallible(vec![format!("{i}")])).await.unwrap();
        }));
    }
    for join in joins {
        join.await.unwrap();
    }
    assert_eq!(s.read().await.unwrap().into_value().0.len(), 13);
    tx.get_store::<DocStore>("unrelated")
        .await
        .unwrap()
        .set("k", "kept")
        .await
        .unwrap();
    let id = tx.commit().await.unwrap();
    let reopened = db.get_store_viewer::<F>("subject").await.unwrap();
    assert_eq!(reopened.read().await.unwrap().into_value().0.len(), 13);
    assert_eq!(
        type_at(&db, "subject", &[&id], &id).await.unwrap().type_id,
        Fa::TYPE_ID
    );
    assert_eq!(
        db.get_store_viewer::<DocStore>("unrelated")
            .await
            .unwrap()
            .get("k")
            .await
            .unwrap()
            .as_text(),
        Some("kept")
    );
    for name in ["", "_index"] {
        let tx = db.new_transaction().await.unwrap();
        assert!(S::<A>::load(&tx, name.into()).await.is_err());
    }
}

structured_type!(Pa, "private:v0.1", Lww<u64>);
structured_type!(Pb, "private:a-much-longer-application-name:v0.2", Lww<u64>);
type E<T> = PasswordStore<StructuredStore<T>>;

async fn unlocked<T: StructuredType>(tx: &Transaction) -> E<T> {
    let mut wrapped = tx.get_store::<E<T>>("secret").await.unwrap();
    wrapped.open("test-password").unwrap();
    wrapped
}
async fn public_config(db: &Database, id: &ID) -> eidetica::store::PasswordStoreConfig {
    let index = Doc::decode(db.get_entry(id).await.unwrap().data("_index").unwrap()).unwrap();
    let row = index.get_literal("secret").unwrap().as_doc().unwrap();
    let config = row.get_literal("config").unwrap().as_doc().unwrap();
    eidetica::store::PasswordStoreConfig::try_from(config).unwrap()
}

#[tokio::test]
async fn test_structured_wrapped_declarations_across_padding_boundary() {
    let (_fixture, db) = setup_tree().await;
    let mut config = Doc::new();
    config.set("label", "x".repeat(425));
    let size = |name: &str| {
        serde_json::to_vec(&serde_json::json!({"type":name,"config":config}))
            .unwrap()
            .len()
    };
    assert!(size(Pa::TYPE_ID) <= 512 && size(Pb::TYPE_ID) > 512);
    let tx = db.new_transaction().await.unwrap();
    let mut wrapped = tx.get_store::<E<Pa>>("secret").await.unwrap();
    wrapped
        .initialize("test-password", config.clone())
        .await
        .unwrap();
    let first = tx.commit().await.unwrap();
    let initial = public_config(&db, &first)
        .await
        .wrapped_config
        .ciphertext
        .len();
    let mut forks = Vec::new();
    for value in [19, 20] {
        let tx = tx_at(&db, &[&first]).await;
        let b = unlocked::<Pa>(&tx)
            .await
            .declare_inner::<StructuredStore<Pb>>(config.clone())
            .await
            .unwrap();
        b.inner()
            .await
            .unwrap()
            .apply(Lww::Set(value))
            .await
            .unwrap();
        let id = tx.commit().await.unwrap();
        assert_eq!(
            initial,
            public_config(&db, &id)
                .await
                .wrapped_config
                .ciphertext
                .len()
        );
        forks.push(id);
    }
    let tx = tx_at(&db, &[&forks[0], &forks[1]]).await;
    let b = unlocked::<Pb>(&tx).await;
    // An unrelated patch after the fork inherits both protected origins.
    let mut patch = Doc::new();
    patch.set("note", "outer-only");
    b.set_config(patch).await.unwrap();
    b.inner().await.unwrap().apply(Lww::Set(21)).await.unwrap();
    let joined = tx.commit().await.unwrap();
    let tx = tx_at(&db, &[&joined]).await;
    let mut b = tx.get_store::<E<Pb>>("secret").await.unwrap();
    let wrong_pw = b.open("wrong").err().unwrap();
    let locked_inspect = b.inspect_contribution(&joined).await.err().unwrap();
    for err in [wrong_pw, locked_inspect] {
        let text = format!("{err} {err:?}");
        assert!(!text.contains("private:"), "{text}");
    }
    b.open("test-password").unwrap();
    assert!(b.inspect_contribution(&first).await.unwrap().is_none());
    for id in &forks {
        let found = b.inspect_contribution(id).await.unwrap().unwrap();
        assert_eq!(found.type_id, Pb::TYPE_ID);
        assert_eq!(found.declared_by, vec![id.clone()]);
    }
    let mut origins = b
        .inspect_contribution(&joined)
        .await
        .unwrap()
        .unwrap()
        .declared_by;
    origins.sort();
    forks.sort();
    assert_eq!(origins, forks);
    assert_eq!(
        tx.inspect_contribution("secret", &joined)
            .await
            .unwrap()
            .unwrap()
            .declared_by,
        vec![first]
    );
}

#[tokio::test]
async fn test_structured_wrapped_type_budget_boundary_and_compatibility() {
    use eidetica::store::PasswordStoreConfig;

    const fn escaped_exact_4096() -> [u8; 4086] {
        let mut bytes = [b'e'; 4086];
        bytes[0] = b'"';
        bytes[1] = b'\\';
        bytes[2] = b'\n';
        bytes[3] = 0;
        bytes
    }
    const fn escaped_over_4096() -> [u8; 4094] {
        let mut bytes = [b'r'; 4094];
        // Raw length is 4094, but `"` escapes to `\"` -> 4097 JSON bytes.
        bytes[4093] = b'"';
        bytes
    }
    const MAX_PLAIN_BYTES: [u8; 4094] = [b'p'; 4094];
    const MAX_ESCAPED_BYTES: [u8; 4086] = escaped_exact_4096();
    const OVER_PLAIN_BYTES: [u8; 4095] = [b'q'; 4095];
    const OVER_ESCAPED_BYTES: [u8; 4094] = escaped_over_4096();

    macro_rules! budget_type {
        ($name:ident, $id:expr) => {
            struct $name;
            impl StructuredType for $name {
                const TYPE_ID: &'static str = $id;
                type Data = Lww<u64>;
                fn grammar(_: &[Doc]) -> Result<Doc> {
                    Ok(Doc::new())
                }
            }
        };
    }

    budget_type!(Short, "a");
    budget_type!(
        MaxPlain,
        match std::str::from_utf8(&MAX_PLAIN_BYTES) {
            Ok(s) => s,
            Err(_) => unreachable!(),
        }
    );
    budget_type!(
        MaxEscaped,
        match std::str::from_utf8(&MAX_ESCAPED_BYTES) {
            Ok(s) => s,
            Err(_) => unreachable!(),
        }
    );
    budget_type!(
        OverPlain,
        match std::str::from_utf8(&OVER_PLAIN_BYTES) {
            Ok(s) => s,
            Err(_) => unreachable!(),
        }
    );
    budget_type!(
        OverEscaped,
        match std::str::from_utf8(&OVER_ESCAPED_BYTES) {
            Ok(s) => s,
            Err(_) => unreachable!(),
        }
    );

    assert_eq!(serde_json::to_vec(MaxPlain::TYPE_ID).unwrap().len(), 4096);
    assert_eq!(serde_json::to_vec(MaxEscaped::TYPE_ID).unwrap().len(), 4096);
    assert_eq!(serde_json::to_vec(OverPlain::TYPE_ID).unwrap().len(), 4097);
    assert_eq!(
        serde_json::to_vec(OverEscaped::TYPE_ID).unwrap().len(),
        4097
    );

    let (fixture, db) = setup_tree().await;

    // Pick a config whose exact-4096 JSON sits right on a 512-byte padded boundary,
    // plus one byte past it: all valid Types up to 4096 JSON bytes (short, normal,
    // plain 4096, escaped 4096) produce identical ciphertext lengths.
    let mut probe = Doc::new();
    probe.set("label", "");
    let probe_len = serde_json::to_vec(&serde_json::json!({
        "type": MaxPlain::TYPE_ID,
        "config": probe,
    }))
    .unwrap()
    .len();
    let edge_fill = probe_len.next_multiple_of(512) - probe_len;

    for fill in [edge_fill, edge_fill + 1] {
        let mut config = Doc::new();
        config.set("label", "x".repeat(fill));
        let store = format!("edge-{fill}");

        let tx = db.new_transaction().await.unwrap();
        let mut w = tx.get_store::<E<Short>>(&store).await.unwrap();
        w.initialize("test-password", config.clone()).await.unwrap();
        w.inner().await.unwrap().apply(Lww::Set(1)).await.unwrap();
        let id_short = tx.commit().await.unwrap();
        let ct_len = {
            let index = Doc::decode(
                db.get_entry(&id_short)
                    .await
                    .unwrap()
                    .data("_index")
                    .unwrap(),
            )
            .unwrap();
            let row = index.get_literal(&store).unwrap().as_doc().unwrap();
            PasswordStoreConfig::try_from(row.get_literal("config").unwrap().as_doc().unwrap())
                .unwrap()
                .wrapped_config
                .ciphertext
                .len()
        };

        let tx = tx_at(&db, &[&id_short]).await;
        let mut w = tx.get_store::<E<Short>>(&store).await.unwrap();
        w.open("test-password").unwrap();
        let w = w
            .declare_inner::<StructuredStore<MaxPlain>>(config.clone())
            .await
            .unwrap();
        let id_plain = tx.commit().await.unwrap();
        assert!(w.is_open());

        let tx = tx_at(&db, &[&id_plain]).await;
        let mut w = tx.get_store::<E<MaxPlain>>(&store).await.unwrap();
        w.open("test-password").unwrap();
        let w = w
            .declare_inner::<StructuredStore<MaxEscaped>>(config.clone())
            .await
            .unwrap();
        let id_escaped = tx.commit().await.unwrap();
        assert!(w.is_open());

        for id in [&id_plain, &id_escaped] {
            let index =
                Doc::decode(db.get_entry(id).await.unwrap().data("_index").unwrap()).unwrap();
            let row = index.get_literal(&store).unwrap().as_doc().unwrap();
            let len =
                PasswordStoreConfig::try_from(row.get_literal("config").unwrap().as_doc().unwrap())
                    .unwrap()
                    .wrapped_config
                    .ciphertext
                    .len();
            assert_eq!(len, ct_len, "fill={fill}");
        }

        // Exact-4096 escaped Type opens and inspects cleanly.
        let tx = tx_at(&db, &[&id_escaped]).await;
        let mut w = tx.get_store::<E<MaxEscaped>>(&store).await.unwrap();
        w.open("test-password").unwrap();
        assert_eq!(
            w.inspect_contribution(&id_short)
                .await
                .unwrap()
                .unwrap()
                .type_id,
            Short::TYPE_ID
        );
    }

    // Over-4096 encoded Types (plain and escaped) refuse without effects on
    // register (`get_store`), `initialize`, and `declare_inner`, without leaking Type text.
    let assert_redacted = |err: Error, needle: &str| {
        let text = format!("{err} {err:?}");
        assert!(!text.contains(needle), "{text}");
    };

    // 1. Refusal without effects on brand-new Store registration (`get_store`).
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<DocStore>("kept")
        .await
        .unwrap()
        .set("k", "v")
        .await
        .unwrap();
    assert_redacted(
        tx.get_store::<E<OverPlain>>("over_plain")
            .await
            .err()
            .unwrap(),
        "qqqq",
    );
    assert_redacted(
        tx.get_store::<E<OverEscaped>>("over_escaped")
            .await
            .err()
            .unwrap(),
        "rrrr",
    );
    let kept_id = tx.commit().await.unwrap();
    let kept_index = Doc::decode(
        db.get_entry(&kept_id)
            .await
            .unwrap()
            .data("_index")
            .unwrap(),
    )
    .unwrap();
    assert!(kept_index.get_literal("over_plain").is_none());
    assert!(kept_index.get_literal("over_escaped").is_none());

    // 2. Refusal without effects on `initialize` for an existing uninitialized PasswordStore.
    let tx = db.new_transaction().await.unwrap();
    let uninit = tx.get_store::<E<Pa>>("uninit").await.unwrap();
    assert!(!uninit.is_initialized());
    let uninit_id = tx.commit().await.unwrap();

    let tx = tx_at(&db, &[&uninit_id]).await;
    let mut over = tx.get_store::<E<OverEscaped>>("uninit").await.unwrap();
    assert_redacted(
        over.initialize("test-password", Doc::new())
            .await
            .err()
            .unwrap(),
        "rrrr",
    );
    assert!(!over.is_initialized());
    assert!(!over.is_open());
    assert!(over.inner().await.is_err());
    let untouched = tx.commit().await.unwrap();
    assert!(
        db.get_entry(&untouched)
            .await
            .unwrap()
            .data("_index")
            .is_err()
    );

    // 3. Refusal without effects on `declare_inner` for an unlocked PasswordStore.
    let tx = db.new_transaction().await.unwrap();
    let mut base = tx.get_store::<E<Pa>>("secret").await.unwrap();
    base.initialize("test-password", Doc::new()).await.unwrap();
    base.inner()
        .await
        .unwrap()
        .apply(Lww::Set(7))
        .await
        .unwrap();
    let base_id = tx.commit().await.unwrap();

    for escaped in [false, true] {
        let tx = tx_at(&db, &[&base_id]).await;
        let w = unlocked::<Pa>(&tx).await;
        if escaped {
            assert_redacted(
                w.declare_inner::<StructuredStore<OverEscaped>>(Doc::new())
                    .await
                    .err()
                    .unwrap(),
                "rrrr",
            );
        } else {
            assert_redacted(
                w.declare_inner::<StructuredStore<OverPlain>>(Doc::new())
                    .await
                    .err()
                    .unwrap(),
                "qqqq",
            );
        }
        let untouched = tx.commit().await.unwrap();
        assert!(
            db.get_entry(&untouched)
                .await
                .unwrap()
                .data("_index")
                .is_err()
        );
    }
    let tx = tx_at(&db, &[&base_id]).await;
    let still_pa = unlocked::<Pa>(&tx).await;
    assert_eq!(
        still_pa
            .inner()
            .await
            .unwrap()
            .read()
            .await
            .unwrap()
            .into_value(),
        Lww::Set(7)
    );

    // 4. Historical compatibility: unpadded legacy metadata and historical >4096-byte
    // encrypted metadata both remain openable, inspectable, and readable.
    for (store, type_id, value) in [
        ("hist_unpadded", Pa::TYPE_ID, 41u64),
        ("hist_over", OverEscaped::TYPE_ID, 42u64),
    ] {
        let hist_id =
            legacy_wrapped_contribution(&fixture, &db, &kept_id, store, type_id, value).await;

        let tx = tx_at(&db, &[&hist_id]).await;
        if store == "hist_unpadded" {
            let mut w = tx.get_store::<E<Pa>>(store).await.unwrap();
            w.open("test-password").unwrap();
            let found = w.inspect_contribution(&hist_id).await.unwrap().unwrap();
            assert_eq!(
                (found.type_id.as_str(), found.declared_by),
                (Pa::TYPE_ID, vec![hist_id])
            );
            assert_eq!(
                w.inner().await.unwrap().read().await.unwrap().into_value(),
                Lww::Set(41)
            );
        } else {
            let mut w = tx.get_store::<E<OverEscaped>>(store).await.unwrap();
            w.open("test-password").unwrap();
            let found = w.inspect_contribution(&hist_id).await.unwrap().unwrap();
            assert_eq!(
                (found.type_id.as_str(), found.declared_by),
                (OverEscaped::TYPE_ID, vec![hist_id])
            );
            assert_eq!(
                w.inner().await.unwrap().read().await.unwrap().into_value(),
                Lww::Set(42)
            );
        }
    }
}

fn legacy_wrapped_cipher(salt: &str) -> aes_gcm::Aes256Gcm {
    use aes_gcm::{Aes256Gcm, KeyInit};
    use argon2::{Argon2, Params};
    use eidetica::store::{DEFAULT_ARGON2_M_COST, DEFAULT_ARGON2_P_COST, DEFAULT_ARGON2_T_COST};

    let params = Params::new(
        DEFAULT_ARGON2_M_COST,
        DEFAULT_ARGON2_T_COST,
        DEFAULT_ARGON2_P_COST,
        Some(32),
    )
    .unwrap();
    let argon2 = Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(b"test-password", salt.as_bytes(), &mut key)
        .unwrap();
    Aes256Gcm::new_from_slice(&key).unwrap()
}

fn wrapped_data(cipher: &aes_gcm::Aes256Gcm, value: u64) -> Vec<u8> {
    use aes_gcm::{
        Aes256Gcm,
        aead::{Aead, AeadCore, OsRng},
    };

    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let data = dag_cbor::encode(&Lww::Set(value)).unwrap();
    let mut wire = nonce.to_vec();
    wire.extend(cipher.encrypt(&nonce, data.as_slice()).unwrap());
    wire
}

/// Write the historical v0 wire format, with unpadded metadata and a directly derived data key.
async fn legacy_wrapped_contribution(
    fixture: &Fixture,
    db: &Database,
    parent: &ID,
    store: &str,
    type_id: &str,
    value: u64,
) -> ID {
    use aes_gcm::{
        Aes256Gcm,
        aead::{Aead, AeadCore, OsRng},
    };
    use argon2::password_hash::SaltString;
    use eidetica::store::{
        DEFAULT_ARGON2_M_COST, DEFAULT_ARGON2_P_COST, DEFAULT_ARGON2_T_COST, EncryptedFragment,
        EncryptionInfo, PasswordStoreConfig,
    };

    let salt = SaltString::generate(&mut OsRng);
    let cipher = legacy_wrapped_cipher(salt.as_str());

    let meta_nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let raw_meta = serde_json::to_vec(&serde_json::json!({
        "type": type_id,
        "config": Doc::new(),
    }))
    .unwrap();
    let meta_ct = cipher.encrypt(&meta_nonce, raw_meta.as_slice()).unwrap();

    let pwd_cfg = PasswordStoreConfig {
        encryption: EncryptionInfo {
            algorithm: "aes-256-gcm".into(),
            kdf: "argon2id".into(),
            salt: salt.as_str().into(),
            version: "v0".into(),
            salt_encoding: None,
            argon2_m_cost: Some(DEFAULT_ARGON2_M_COST),
            argon2_t_cost: Some(DEFAULT_ARGON2_T_COST),
            argon2_p_cost: Some(DEFAULT_ARGON2_P_COST),
        },
        wrapped_config: EncryptedFragment {
            ciphertext: meta_ct,
            nonce: meta_nonce.to_vec(),
        },
        wrapped_key: None,
    };
    let mut row = Doc::new();
    row.set("type", "encrypted:password:v0");
    row.set("config", Value::Doc(pwd_cfg.into()));
    let mut index = Doc::new();
    index.set_literal(store, Value::Doc(row));

    receive_wrapped_data(
        fixture,
        db,
        parent,
        store,
        wrapped_data(&cipher, value),
        Some(&index),
    )
    .await
}

async fn receive_wrapped_data(
    fixture: &Fixture,
    db: &Database,
    parent: &ID,
    store: &str,
    data: Vec<u8>,
    index: Option<&Doc>,
) -> ID {
    // A parent's own pin predates its writes (including genesis settings).
    let settings = fixture
        .source
        .backend()
        .store_snapshot_at(db.root_id(), "_settings", &at(&[parent]))
        .await
        .unwrap();
    let metadata = serde_json::to_vec(&serde_json::json!({
        "settings_tips": settings.tips(),
        "entropy": serde_json::Value::Null,
    }))
    .unwrap();
    let parent = db.get_entry(parent).await.unwrap();
    let mut builder = Entry::builder(db.root_id().clone())
        .set_parents(vec![parent.id()])
        .set_height(parent.height() + 1)
        .set_subtree_parents(store, vec![])
        .set_subtree_data(store, data)
        .set_metadata(metadata)
        .set_auth(eidetica::auth::types::AuthInfo::from_pubkey(
            &fixture.key.public_key(),
        ));
    if let Some(index) = index {
        let index_parents = parent.in_subtree("_index").then(|| parent.id());
        builder = builder
            .set_subtree_parents("_index", index_parents.into_iter().collect())
            .set_subtree_data("_index", index.encode().unwrap());
    }
    let entry = builder.build().unwrap().sign(&fixture.key).unwrap();
    receive(fixture, db, entry).await
}

#[tokio::test]
async fn test_structured_kdf_upgrade_preserves_inner_type_attribution() {
    use eidetica::{Clock, SystemClock};

    let (fixture, db) = setup_tree().await;
    let origin =
        legacy_wrapped_contribution(&fixture, &db, db.root_id(), "secret", Pa::TYPE_ID, 41).await;
    let legacy = public_config(&db, &origin).await;

    let tx = tx_at(&db, &[&origin]).await;
    let mut wrapped = unlocked::<Pa>(&tx).await;
    let mut stale = unlocked::<Pa>(&tx).await;
    let strategy = Some(HeightStrategy::Timestamp);
    wrapped.set_height_strategy(strategy).await.unwrap();
    assert_eq!(wrapped.get_height_strategy().await.unwrap(), strategy);
    wrapped
        .inner()
        .await
        .unwrap()
        .apply(Lww::Set(41))
        .await
        .unwrap();
    assert!(wrapped.upgrade_kdf().await.unwrap());
    let config_after = wrapped.get_config().await.unwrap();
    assert!(!wrapped.upgrade_kdf().await.unwrap());
    assert!(stale.needs_rehash().unwrap());
    let error = stale.upgrade_kdf().await.unwrap_err();
    assert!(error.to_string().contains("reopen"), "{error}");
    assert_eq!(wrapped.get_config().await.unwrap(), config_after);
    assert_eq!(wrapped.get_height_strategy().await.unwrap(), strategy);
    let before = SystemClock.now_millis();
    let upgraded = tx.commit().await.unwrap();
    let after = SystemClock.now_millis();
    let entry = db.get_entry(&upgraded).await.unwrap();
    assert_eq!(
        entry.height(),
        db.get_entry(&origin).await.unwrap().height() + 1
    );
    assert!((before..=after).contains(&entry.subtree_height("secret").unwrap()));

    let tx = tx_at(&db, &[&upgraded]).await;
    let wrapped = unlocked::<Pa>(&tx).await;
    assert!(!wrapped.needs_rehash().unwrap());
    assert_eq!(wrapped.get_height_strategy().await.unwrap(), strategy);
    let config = wrapped.get_config().await.unwrap();
    assert_eq!(config, config_after);
    let config = eidetica::store::PasswordStoreConfig::try_from(&config).unwrap();
    assert_eq!(config.wrapped_config, legacy.wrapped_config);
    let inner = wrapped.inner().await.unwrap();
    assert_eq!(inner.read().await.unwrap().into_value(), Lww::Set(41));
    inner.apply(Lww::Set(42)).await.unwrap();
    let a = tx.commit().await.unwrap();

    let tx = tx_at(&db, &[&a]).await;
    let wrapped = unlocked::<Pa>(&tx).await;
    wrapped
        .declare_inner::<StructuredStore<Pb>>(Doc::new())
        .await
        .unwrap();
    let declared_b = tx.commit().await.unwrap();
    // A typed Pb write would have to fold the incompatible Pa contributions.
    // Receive an independent Store branch that sees Pb through its main parent.
    let cipher = legacy_wrapped_cipher(&legacy.encryption.salt);
    let b = receive_wrapped_data(
        &fixture,
        &db,
        &declared_b,
        "secret",
        wrapped_data(&cipher, 43),
        None,
    )
    .await;

    let tx = tx_at(&db, &[&b]).await;
    let locked = tx.get_store::<E<Pb>>("secret").await.unwrap();
    let reopened = unlocked::<Pb>(&tx).await;
    for (id, type_id, declaration) in [
        (&origin, Pa::TYPE_ID, &origin),
        (&upgraded, Pa::TYPE_ID, &origin),
        (&a, Pa::TYPE_ID, &origin),
        (&b, Pb::TYPE_ID, &declared_b),
    ] {
        let error = locked.inspect_contribution(id).await.unwrap_err();
        assert!(!format!("{error} {error:?}").contains("private:"));
        let found = reopened.inspect_contribution(id).await.unwrap().unwrap();
        assert_eq!(
            (found.type_id.as_str(), found.declared_by.as_slice()),
            (type_id, std::slice::from_ref(declaration))
        );
    }
}

#[tokio::test]
async fn test_structured_kdf_upgrade_joins_settings_only_sibling() {
    use eidetica::{Clock, SystemClock};

    let (fixture, db) = setup_tree().await;
    let origin =
        legacy_wrapped_contribution(&fixture, &db, db.root_id(), "secret", Pa::TYPE_ID, 41).await;
    let legacy = public_config(&db, &origin).await;
    let strategy = Some(HeightStrategy::Timestamp);
    let tx = tx_at(&db, &[&origin]).await;
    unlocked::<Pa>(&tx)
        .await
        .set_height_strategy(strategy)
        .await
        .unwrap();
    let settings = tx.commit().await.unwrap();
    let tx = tx_at(&db, &[&settings]).await;
    let wrapped = unlocked::<Pa>(&tx).await;
    assert!(wrapped.needs_rehash().unwrap());
    assert!(PasswordStoreConfig::try_from(&wrapped.get_config().await.unwrap()).unwrap() == legacy);
    assert_eq!(wrapped.get_height_strategy().await.unwrap(), strategy);

    let (upgraded, expected) = commit_kdf_sibling(&db, &origin).await;
    assert!(expected.wrapped_config == legacy.wrapped_config);
    let settings_entry = db.get_entry(&settings).await.unwrap();
    assert_eq!(settings_entry.parents().unwrap(), vec![origin.clone()]);
    assert!(settings_entry.data("secret").is_err());

    // Exercise both input orders through the public Snapshot canonicalization.
    for tips in [[&settings, &upgraded], [&upgraded, &settings]] {
        let tx = tx_at(&db, &tips).await;
        let wrapped = unlocked::<Pa>(&tx).await;
        assert_kdf_join(&wrapped, &expected, strategy, &origin, None, 41).await;
        wrapped
            .inner()
            .await
            .unwrap()
            .apply(Lww::Set(42))
            .await
            .unwrap();
        let before = SystemClock.now_millis();
        let joined = tx.commit().await.unwrap();
        let after = SystemClock.now_millis();
        let entry = db.get_entry(&joined).await.unwrap();
        assert_eq!(Snapshot::from(entry.parents().unwrap()), at(&tips));
        assert_eq!(
            entry.height(),
            db.get_entry(&upgraded).await.unwrap().height() + 1
        );
        assert!((before..=after).contains(&entry.subtree_height("secret").unwrap()));

        let tx = tx_at(&db, &[&joined]).await;
        let wrapped = unlocked::<Pa>(&tx).await;
        assert_kdf_join(&wrapped, &expected, strategy, &origin, Some(&joined), 42).await;
    }
}

#[tokio::test]
async fn test_structured_kdf_upgrade_joins_competing_committed_upgrades() {
    let (fixture, db) = setup_tree().await;
    let origin =
        legacy_wrapped_contribution(&fixture, &db, db.root_id(), "secret", Pa::TYPE_ID, 41).await;
    // The public upgrade API chooses costs from the same authenticated origin;
    // the two independently generated envelopes differ, not their KDF policy.
    let (left, left_config) = commit_kdf_sibling(&db, &origin).await;
    let (right, right_config) = commit_kdf_sibling(&db, &origin).await;
    assert!(left_config.encryption != right_config.encryption);
    assert!(left_config.wrapped_key != right_config.wrapped_key);
    let mut selected = None;

    for tips in [[&left, &right], [&right, &left]] {
        let tx = tx_at(&db, &tips).await;
        let wrapped = unlocked::<Pa>(&tx).await;
        let config = PasswordStoreConfig::try_from(&wrapped.get_config().await.unwrap()).unwrap();
        assert!(
            config == left_config || config == right_config,
            "join must retain one complete envelope"
        );
        if let Some(previous) = &selected {
            assert!(previous == &config, "tip input order changed the envelope");
        }
        assert_kdf_join(&wrapped, &config, None, &origin, None, 41).await;
        wrapped
            .inner()
            .await
            .unwrap()
            .apply(Lww::Set(42))
            .await
            .unwrap();
        let joined = tx.commit().await.unwrap();
        assert_eq!(
            Snapshot::from(db.get_entry(&joined).await.unwrap().parents().unwrap()),
            at(&tips)
        );
        let tx = tx_at(&db, &[&joined]).await;
        let wrapped = unlocked::<Pa>(&tx).await;
        assert_kdf_join(&wrapped, &config, None, &origin, Some(&joined), 42).await;
        // Competing envelopes of one protected declaration are not a Type
        // conflict: an ordinary settings edit at the join persists.
        let strategy = Some(HeightStrategy::Incremental);
        wrapped.set_height_strategy(strategy).await.unwrap();
        assert_eq!(wrapped.get_height_strategy().await.unwrap(), strategy);
        let settings = tx.commit().await.unwrap();
        let tx = tx_at(&db, &[&settings]).await;
        let wrapped = unlocked::<Pa>(&tx).await;
        assert_kdf_join(&wrapped, &config, strategy, &origin, Some(&joined), 42).await;
        selected = Some(config);
    }
}

#[tokio::test]
async fn test_structured_settings_refuse_competing_upgrades_that_redeclare() {
    use eidetica::store::SubtreeSettings;

    let wanted = SubtreeSettings {
        height_strategy: Some(HeightStrategy::Incremental),
    };
    let (fixture, db) = setup_tree().await;
    let origin =
        legacy_wrapped_contribution(&fixture, &db, db.root_id(), "secret", Pa::TYPE_ID, 41).await;
    let legacy = public_config(&db, &origin).await;
    let (left, _) = commit_kdf_sibling(&db, &origin).await;

    // A sibling that also redeclares the protected Type: same v1 wrapper,
    // different protected ciphertext.
    let tx = tx_at(&db, &[&origin]).await;
    let mut wrapped = unlocked::<Pa>(&tx).await;
    assert!(wrapped.upgrade_kdf().await.unwrap());
    wrapped
        .declare_inner::<StructuredStore<Pb>>(Doc::new())
        .await
        .unwrap();
    let redeclared = tx.commit().await.unwrap();

    // A sibling carrying the v0 envelope under the v1 Type.
    let tx = tx_at(&db, &[&origin]).await;
    tx.get_index()
        .await
        .unwrap()
        .set_entry("secret", "encrypted:password:v1", legacy.into())
        .await
        .unwrap();
    let v0_envelope = tx.commit().await.unwrap();

    for (sibling, name) in [(&redeclared, "redeclared"), (&v0_envelope, "v0")] {
        for tips in [[&left, sibling], [sibling, &left]] {
            let tx = tx_at(&db, &tips).await;
            let index = tx.get_index().await.unwrap();
            assert_unresolved(
                index
                    .set_subtree_settings("secret", wanted.clone())
                    .await
                    .unwrap_err(),
                "concurrent declarations disagree",
            );
            let untouched = tx.commit().await.unwrap();
            assert!(
                db.get_entry(&untouched)
                    .await
                    .unwrap()
                    .data("_index")
                    .is_err(),
                "{name} sibling must not accept a settings edit"
            );
        }
    }
}

async fn commit_kdf_sibling(db: &Database, origin: &ID) -> (ID, PasswordStoreConfig) {
    let tx = tx_at(db, &[origin]).await;
    let mut wrapped = unlocked::<Pa>(&tx).await;
    assert!(wrapped.upgrade_kdf().await.unwrap());
    let id = tx.commit().await.unwrap();
    let entry = db.get_entry(&id).await.unwrap();
    assert_eq!(entry.parents().unwrap(), vec![origin.clone()]);
    assert!(entry.data("secret").is_err());
    let tx = tx_at(db, &[&id]).await;
    let wrapped = unlocked::<Pa>(&tx).await;
    assert!(!wrapped.needs_rehash().unwrap());
    assert_eq!(wrapped.get_height_strategy().await.unwrap(), None);
    let config = PasswordStoreConfig::try_from(&wrapped.get_config().await.unwrap()).unwrap();
    (id, config)
}

async fn assert_kdf_join(
    wrapped: &E<Pa>,
    expected: &PasswordStoreConfig,
    strategy: Option<HeightStrategy>,
    origin: &ID,
    contribution: Option<&ID>,
    value: u64,
) {
    assert!(
        !wrapped.needs_rehash().unwrap(),
        "joined envelope rolled back"
    );
    let config = PasswordStoreConfig::try_from(&wrapped.get_config().await.unwrap()).unwrap();
    assert!(&config == expected, "joined envelope changed");
    assert_eq!(
        (
            config.encryption.argon2_m_cost,
            config.encryption.argon2_t_cost,
            config.encryption.argon2_p_cost
        ),
        (
            Some(DEFAULT_ARGON2_M_COST),
            Some(DEFAULT_ARGON2_T_COST),
            Some(DEFAULT_ARGON2_P_COST)
        )
    );
    assert_eq!(wrapped.get_height_strategy().await.unwrap(), strategy);
    assert!(
        wrapped
            .inner()
            .await
            .unwrap()
            .read()
            .await
            .unwrap()
            .into_value()
            == Lww::Set(value)
    );
    for id in std::iter::once(origin).chain(contribution) {
        let found = wrapped.inspect_contribution(id).await.unwrap().unwrap();
        assert!(found.type_id == Pa::TYPE_ID, "inner Type changed");
        assert_eq!(found.declared_by, vec![origin.clone()]);
    }
}

/// Reopened as the new Type, the Store keeps the upgraded envelope and still
/// attributes the data to its original protected declaration. Opening
/// authenticates the re-encrypted metadata with the unchanged data key.
async fn assert_declared_after_upgrade(
    db: &Database,
    declared: &ID,
    origin: &ID,
    upgraded: &PasswordStoreConfig,
) {
    let tx = tx_at(db, &[declared]).await;
    let reopened = unlocked::<Pb>(&tx).await;
    assert!(!reopened.needs_rehash().unwrap());
    let config = PasswordStoreConfig::try_from(&reopened.get_config().await.unwrap()).unwrap();
    assert_eq!(config.encryption, upgraded.encryption);
    assert_eq!(config.wrapped_key, upgraded.wrapped_key);
    assert_ne!(config.wrapped_config, upgraded.wrapped_config);
    let found = reopened
        .inspect_contribution(origin)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (found.type_id.as_str(), found.declared_by.as_slice()),
        (Pa::TYPE_ID, std::slice::from_ref(origin))
    );
    // The declaration is metadata only: the Entry is not a contribution.
    assert!(
        reopened
            .inspect_contribution(declared)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn test_structured_stale_declaration_cannot_revert_a_staged_kdf_upgrade() {
    let (fixture, db) = setup_tree().await;
    let origin =
        legacy_wrapped_contribution(&fixture, &db, db.root_id(), "secret", Pa::TYPE_ID, 41).await;
    let legacy = public_config(&db, &origin).await;
    let tx = tx_at(&db, &[&origin]).await;
    let mut wrapped = unlocked::<Pa>(&tx).await;
    let stale = unlocked::<Pa>(&tx).await;
    assert!(wrapped.upgrade_kdf().await.unwrap());
    let staged = wrapped.get_config().await.unwrap();
    let upgraded = PasswordStoreConfig::try_from(&staged).unwrap();
    assert!(upgraded.wrapped_config == legacy.wrapped_config);
    assert!(stale.needs_rehash().unwrap());

    // The stale handle authenticated the v0 envelope. A declaration from it
    // would write that envelope back over the staged upgrade.
    let error = stale
        .declare_inner::<StructuredStore<Pb>>(Doc::new())
        .await
        .err()
        .expect("a stale declaration must be refused");
    assert!(error.to_string().contains("reopen"), "{error}");
    assert!(!format!("{error} {error:?}").contains("private:"));
    assert_eq!(wrapped.get_config().await.unwrap(), staged);

    // Metadata only: the Entry declares no inner Type and carries no data.
    let metadata = tx.commit().await.unwrap();
    let entry = db.get_entry(&metadata).await.unwrap();
    assert!(entry.data("secret").is_err());
    let delta = Doc::decode(entry.data("_index").unwrap()).unwrap();
    let row = delta.get_literal("secret").unwrap().as_doc().unwrap();
    assert_eq!(
        row.get_literal("type").unwrap().as_text(),
        Some("encrypted:password:v1")
    );
    let config = row.get_literal("config").unwrap().as_doc().unwrap();
    assert!(config.get_literal("wrapped_config").is_none(), "{config}");
    let tx = tx_at(&db, &[&metadata]).await;
    let wrapped = unlocked::<Pa>(&tx).await;
    assert_kdf_join(&wrapped, &upgraded, None, &origin, None, 41).await;

    // A fresh handle at the upgraded envelope can still declare a new Type.
    let declared = wrapped
        .declare_inner::<StructuredStore<Pb>>(Doc::new())
        .await
        .unwrap();
    assert!(declared.is_open());
    assert!(!declared.needs_rehash().unwrap());
    let b = tx.commit().await.unwrap();
    assert_declared_after_upgrade(&db, &b, &origin, &upgraded).await;
}

#[tokio::test]
async fn test_structured_declaration_after_upgrade_on_one_handle_keeps_the_envelope() {
    let (fixture, db) = setup_tree().await;
    let origin =
        legacy_wrapped_contribution(&fixture, &db, db.root_id(), "secret", Pa::TYPE_ID, 41).await;
    let tx = tx_at(&db, &[&origin]).await;
    let mut wrapped = unlocked::<Pa>(&tx).await;
    assert!(wrapped.upgrade_kdf().await.unwrap());
    let upgraded = PasswordStoreConfig::try_from(&wrapped.get_config().await.unwrap()).unwrap();
    // The upgrading handle is current, so its own declaration is not stale.
    let declared = wrapped
        .declare_inner::<StructuredStore<Pb>>(Doc::new())
        .await
        .unwrap();
    assert!(declared.is_open());
    assert!(!declared.needs_rehash().unwrap());
    let b = tx.commit().await.unwrap();
    assert_declared_after_upgrade(&db, &b, &origin, &upgraded).await;
}

#[tokio::test]
async fn test_structured_encrypted_inner_type_is_historical_and_private() {
    let (_fixture, db) = setup_tree().await;
    let tx = db.new_transaction().await.unwrap();
    let mut wrapped = tx.get_store::<E<Pa>>("secret").await.unwrap();
    wrapped
        .initialize("test-password", Doc::new())
        .await
        .unwrap();
    wrapped
        .inner()
        .await
        .unwrap()
        .apply(Lww::Set(7))
        .await
        .unwrap();
    let first = tx.commit().await.unwrap();

    // Same Entry, both orders.
    let tx = tx_at(&db, &[&first]).await;
    let wrapped = unlocked::<Pa>(&tx).await;
    wrapped
        .inner()
        .await
        .unwrap()
        .apply(Lww::Set(8))
        .await
        .unwrap();
    let wrapped = wrapped
        .declare_inner::<StructuredStore<Pb>>(Doc::new())
        .await
        .unwrap();
    assert!(
        wrapped
            .inner()
            .await
            .unwrap()
            .apply(Lww::Set(9))
            .await
            .is_err()
    );
    let error = tx.commit().await.err().unwrap();
    for text in [error.to_string(), format!("{error:?}")] {
        assert!(!text.contains("private:"), "{text}");
    }
    let mut forks = Vec::new();
    for _ in 0..2 {
        let tx = tx_at(&db, &[&first]).await;
        let wrapped = unlocked::<Pa>(&tx).await;
        let wrapped = wrapped
            .declare_inner::<StructuredStore<Pb>>(Doc::new())
            .await
            .unwrap();
        let id = tx.commit().await.unwrap();
        assert!(wrapped.is_open());
        let entry = db.get_entry(&id).await.unwrap();
        assert!(entry.data("secret").is_err());
        // No public Type change, and no length that depends on the inner Type.
        let text = String::from_utf8(entry.data("_index").unwrap().clone()).unwrap();
        assert!(
            !text.contains("private:") && !text.contains("\"type\""),
            "{text}"
        );
        let (before, after) = (
            public_config(&db, &first).await,
            public_config(&db, &id).await,
        );
        assert_eq!(
            before.wrapped_config.ciphertext.len(),
            after.wrapped_config.ciphertext.len()
        );
        assert_ne!(before.wrapped_config, after.wrapped_config);
        forks.push(id);
    }
    let [left, right] = &forks[..] else { panic!() };
    // The public Type and bytes say nothing about the inner Type.
    for id in [&first, left] {
        assert_eq!(
            type_at(&db, "secret", &[id], &first).await.unwrap().type_id,
            "encrypted:password:v1"
        );
    }
    // Separately encrypted equal metadata is not a conflict.
    let tx = tx_at(&db, &[left, right]).await;
    let wrapped = unlocked::<Pb>(&tx).await;
    let first_found = wrapped.inspect_contribution(&first).await.unwrap().unwrap();
    assert_eq!(
        (first_found.type_id.as_str(), first_found.declared_by),
        (Pa::TYPE_ID, vec![first.clone()]),
        "today's inner Type must not relabel it"
    );
    assert!(wrapped.inner().await.unwrap().read().await.is_err());
    let locked = tx.get_store::<E<Pb>>("secret").await.unwrap();
    assert!(locked.inspect_contribution(&first).await.is_err());
    // A direct typed handle cannot reach past a locked wrapper.
    let tx = tx_at(&db, &[left, right]).await;
    assert!(
        S::<Pa>::load(&tx, "secret".into())
            .await
            .unwrap()
            .read()
            .await
            .is_err()
    );
    assert!(S::<Pa>::declare(&tx, "secret", Doc::new()).await.is_err());
    assert_eq!(
        unlocked::<Pa>(&tx_at(&db, &[&first]).await)
            .await
            .inner()
            .await
            .unwrap()
            .read()
            .await
            .unwrap()
            .into_value(),
        Lww::Set(7)
    );
    // An inner config conflict is unavailable, not whichever row is displayed.
    let mut configs = Vec::new();
    for mode in ["x", "y"] {
        let mut config = Doc::new();
        config.set("mode", mode);
        let tx = tx_at(&db, &[&first]).await;
        unlocked::<Pa>(&tx)
            .await
            .declare_inner::<StructuredStore<Pa>>(config)
            .await
            .unwrap();
        configs.push(tx.commit().await.unwrap());
    }
    let tx = tx_at(&db, &[&configs[0], left]).await;
    let displayed = tx.get_index().await.unwrap();
    assert!(
        displayed
            .set_subtree_settings("secret", Default::default())
            .await
            .is_err()
    );
    for join in [[&configs[0], left], [left, &configs[0]]] {
        let tx = tx_at(&db, &join).await;
        let mut opened = tx.get_store::<E<Pa>>("secret").await.unwrap();
        if opened.open("test-password").is_ok() {
            opened
                .inner()
                .await
                .unwrap()
                .apply(Lww::Set(1))
                .await
                .unwrap();
            assert!(tx.commit().await.is_err());
        }
        let tx = tx_at(&db, &join).await;
        let mut opened = tx.get_store::<E<Pb>>("secret").await.unwrap();
        if opened.open("test-password").is_ok() {
            assert!(
                opened
                    .inner()
                    .await
                    .unwrap()
                    .apply(Lww::Set(1))
                    .await
                    .is_err()
            );
        }
    }
    // Equal-size values have equal ciphertext and cache sizes under either Type.
    let tx = db.new_transaction_at(&at(&[&first])).await.unwrap();
    unlocked::<Pa>(&tx)
        .await
        .inner()
        .await
        .unwrap()
        .apply(Lww::Set(9))
        .await
        .unwrap();
    let next = tx.commit().await.unwrap();
    let len = async |id: &ID| {
        db.get_entry(id)
            .await
            .unwrap()
            .data("secret")
            .unwrap()
            .len()
    };
    assert_eq!(len(&first).await, len(&next).await);
}

#[tokio::test]
async fn test_structured_encrypted_inner_cache_and_redaction() {
    let (fixture, db) = setup_tree().await;
    let tx = db.new_transaction().await.unwrap();
    let mut wrapped = tx.get_store::<PasswordStore<F>>("secret").await.unwrap();
    assert!(wrapped.inner().await.is_err());
    wrapped
        .initialize("test-password", Doc::new())
        .await
        .unwrap();
    let s = wrapped.inner().await.unwrap();
    s.apply(Fallible(vec!["first".into()])).await.unwrap();
    for failure in ["merge-secret", "serialize-secret"] {
        let error = s.apply(Fallible(vec![failure.into()])).await.err().unwrap();
        for rendering in [error.to_string(), format!("{error:?}")] {
            assert!(!rendering.contains(failure));
            assert!(!rendering.contains("secret-schema"));
        }
    }
    let id = tx.commit().await.unwrap();
    let original = db.get_entry(&id).await.unwrap();
    let bytes = original.canonical_bytes().unwrap();
    assert!(dag_cbor::decode::<Ipld>(original.data("secret").unwrap()).is_err());
    let bare = db.get_store_viewer::<F>("secret").await.unwrap();
    assert!(bare.read().await.is_err());
    for _ in 0..2 {
        let tx = db.new_transaction().await.unwrap();
        let mut wrapped = tx.get_store::<PasswordStore<F>>("secret").await.unwrap();
        assert!(wrapped.open("wrong").is_err());
        wrapped.open("test-password").unwrap();
        assert_eq!(
            wrapped
                .inner()
                .await
                .unwrap()
                .read()
                .await
                .unwrap()
                .into_value(),
            Fallible(vec!["first".into()])
        );
        let wrong = tx
            .get_store::<PasswordStore<F<Fb>>>("secret")
            .await
            .unwrap();
        // A locked wrapper cannot construct an inner handle even if another
        // handle on this transaction already registered an encryptor.
        assert!(wrong.inner().await.is_err());
    }
    assert_eq!(
        db.get_entry(&id).await.unwrap().canonical_bytes().unwrap(),
        bytes
    );
    let snapshot = Snapshot::from([id]);
    let encrypted_request = request(&db, "secret", &snapshot, true).await;
    assert!(
        db.backend()
            .unwrap()
            .resolve_store_state(&encrypted_request)
            .await
            .unwrap()
            .is_some(),
        "the actual encrypted layout must be routed"
    );
    assert!(
        db.backend()
            .unwrap()
            .resolve_store_state(&request(&db, "secret", &snapshot, false).await)
            .await
            .unwrap()
            .is_none()
    );
    #[cfg(all(unix, feature = "service"))]
    if let Some((_, dir)) = &fixture._service {
        use eidetica::auth::types::{AuthKey, Permission};
        crate::helpers::create_account(&fixture.source, "reader", "")
            .await
            .unwrap();
        let second = eidetica::Instance::connect(format!(
            "unix://{}",
            dir.path().join("structured.sock").display()
        ))
        .await
        .unwrap();
        let user = second.login_account("reader", "").await.unwrap();
        let public = user.get_default_key().unwrap();
        // A denied request is not mistaken for an empty, supported typed view.
        assert!(
            second
                .backend()
                .resolve_store_state(&encrypted_request)
                .await
                .is_err()
        );
        let tx = db.new_transaction().await.unwrap();
        tx.get_settings()
            .unwrap()
            .set_auth_key(&public, AuthKey::active(None, Permission::Read))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        // Now Read is genuinely granted, yet the first login's client cache
        // remains invisible. A typed read with the password builds its own.
        assert!(
            second
                .backend()
                .resolve_store_state(&encrypted_request)
                .await
                .unwrap()
                .is_none()
        );
        let foreign = StoreStateRequest {
            scope: CacheScope::Login("foreign-login".into()),
            ..encrypted_request.clone()
        };
        assert!(
            second
                .backend()
                .resolve_store_state(&foreign)
                .await
                .is_err()
        );
        let second_db = Database::open(&second, db.root_id())
            .await
            .unwrap()
            .with_key(user.get_signing_key(&public).unwrap());
        // A verified Read login can build its own bounded private cache.
        let mut wrapped = second_db
            .get_store_viewer::<PasswordStore<F>>("secret")
            .await
            .unwrap();
        assert!(wrapped.inner().await.is_err());
        wrapped.open("test-password").unwrap();
        assert_eq!(
            wrapped
                .inner()
                .await
                .unwrap()
                .read()
                .await
                .unwrap()
                .into_value(),
            Fallible(vec!["first".into()])
        );
        assert!(
            second
                .backend()
                .resolve_store_state(&encrypted_request)
                .await
                .unwrap()
                .is_some()
        );
    }
    fixture
        .source
        .backend()
        .clear_derived_store_state()
        .await
        .unwrap();
    let tx = db.new_transaction().await.unwrap();
    let mut wrong = tx
        .get_store::<PasswordStore<F<Fb>>>("secret")
        .await
        .unwrap();
    let error = wrong.open("test-password").err().unwrap();
    for text in [error.to_string(), format!("{error:?}")] {
        assert!(!text.contains(Fa::TYPE_ID), "{text}");
    }
}

#[tokio::test]
async fn test_structured_declare_refuses_concurrent_password_registration() {
    use eidetica::Registered;

    let (_fixture, db) = setup_tree().await;
    let root = db.root_id();
    // A prior `_index` write makes either registration win by height, not by
    // the ordering of Entry IDs. The registrations at each cut are concurrent.
    let step = declare::<A>(&db, "unrelated", &[root]).await;
    let plain_low = declare::<A>(&db, "subject", &[root]).await;
    let plain_high = declare::<A>(&db, "subject", &[&step]).await;
    let tx = tx_at(&db, &[root]).await;
    tx.get_store::<E<A>>("subject")
        .await
        .unwrap()
        .initialize("test-password", Doc::new())
        .await
        .unwrap();
    let password_low = tx.commit().await.unwrap();
    let tx = tx_at(&db, &[&step]).await;
    tx.get_store::<E<A>>("subject")
        .await
        .unwrap()
        .initialize("test-password", Doc::new())
        .await
        .unwrap();
    let password_high = tx.commit().await.unwrap();

    for (join, displayed) in [
        ([&plain_low, &password_high], E::<A>::type_id()),
        ([&plain_high, &password_low], A::TYPE_ID),
    ] {
        let tx = tx_at(&db, &join).await;
        let index = tx.get_index().await.unwrap();
        let before = index.get_entry("subject").await.unwrap();
        assert_eq!(before.type_id, displayed);
        assert!(S::<B>::declare(&tx, "subject", Doc::new()).await.is_err());
        assert_eq!(index.get_entry("subject").await.unwrap(), before);

        let untouched = tx.commit().await.unwrap();
        let entry = db.get_entry(&untouched).await.unwrap();
        assert!(!entry.in_subtree("_index"));
        assert!(!entry.in_subtree("subject"));
    }

    // Even an uninitialized wrapper staged in this transaction is protected.
    let tx = tx_at(&db, &[root]).await;
    tx.get_store::<E<A>>("subject").await.unwrap();
    assert!(S::<B>::declare(&tx, "subject", Doc::new()).await.is_err());
    let id = tx.commit().await.unwrap();
    let tx = tx_at(&db, &[&id]).await;
    tx.get_store::<E<A>>("subject").await.unwrap();
}

#[tokio::test]
async fn test_failed_literal_open_preserves_legacy_dotted_write() {
    use eidetica::{Clock, SystemClock};

    let (_fixture, db) = setup_tree().await;
    let names = ["legacy.height", "simple"];
    let tx = db.new_transaction().await.unwrap();
    for name in names {
        tx.get_store::<DocStore>(name)
            .await
            .unwrap()
            .set_literal("key", "native history")
            .await
            .unwrap();
    }
    let native = tx.commit().await.unwrap();
    let tx = tx_at(&db, &[&native]).await;
    for name in names {
        tx.get_store::<DocStore>(name)
            .await
            .unwrap()
            .set_height_strategy(Some(HeightStrategy::Timestamp))
            .await
            .unwrap();
    }
    let base = tx.commit().await.unwrap();
    let tree_height = db.get_entry(&base).await.unwrap().height() + 1;

    enum Attempt {
        Control,
        PlainLoad(&'static str),
        WrappedLoad,
        PlainDeclaration,
    }

    // Each branch starts at the same snapshot and keeps the timestamp override.
    for attempt in [
        Attempt::Control,
        Attempt::PlainLoad(names[0]),
        Attempt::PlainLoad(names[1]),
        Attempt::WrappedLoad,
        Attempt::PlainDeclaration,
    ] {
        let tx = tx_at(&db, &[&base]).await;
        let (name, value) = match attempt {
            Attempt::Control => (names[0], "control"),
            Attempt::PlainLoad(name) => {
                let probe = S::<A>::load(&tx.clone(), name.into()).await.unwrap();
                assert!(probe.read().await.is_err());
                assert!(probe.apply(events("wrong Type")).await.is_err());
                assert!(probe.local_data().unwrap().is_none());
                (name, "after plain probe")
            }
            Attempt::WrappedLoad => {
                let name = names[0];
                let err = E::<A>::load(&tx.clone(), name.into()).await.err().unwrap();
                assert!(err.is_not_found(), "unexpected load error: {err}");
                (name, "after load refusal")
            }
            Attempt::PlainDeclaration => {
                let name = names[0];
                let err = S::<A>::declare(&tx.clone(), name, Doc::new())
                    .await
                    .err()
                    .unwrap();
                assert!(err.to_string().contains("other registration form"), "{err}");
                (name, "after declaration refusal")
            }
        };
        tx.get_store::<DocStore>(name)
            .await
            .unwrap()
            .set_literal("key", value)
            .await
            .unwrap();
        let before = SystemClock.now_millis();
        let id = tx.commit().await.unwrap();
        let after = SystemClock.now_millis();
        let entry = db.get_entry(&id).await.unwrap();
        assert_eq!(entry.height(), tree_height);
        assert!((before..=after).contains(&entry.subtree_height(name).unwrap()));
        assert!(!entry.in_subtree("_index"));
        let mut expected = Doc::new();
        expected.set_literal("key", value);
        assert_eq!(entry.data(name).unwrap(), &expected.encode().unwrap());
        let view = tx_at(&db, &[&id]).await;
        let store = view.get_store::<DocStore>(name).await.unwrap();
        assert_eq!(store.get_literal("key").await.unwrap(), Value::from(value));
    }
}

#[tokio::test]
async fn test_structured_doc_writer_cannot_shadow_literal_with_legacy_path() {
    let (_fixture, db) = setup_tree().await;
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<DocStore>("legacy.notes")
        .await
        .unwrap()
        .set_literal("key", "kept")
        .await
        .unwrap();
    S::<A>::declare(&tx, "literal.notes", Doc::new())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let before = db.snapshot().await.unwrap();

    let tx = db.new_transaction().await.unwrap();
    DocStore::load(&tx, "literal.notes".into())
        .await
        .unwrap()
        .get_value_mut("key")
        .set(Value::Int(1))
        .await
        .unwrap();
    tx.get_index()
        .await
        .unwrap()
        .set_entry("literal.notes", "docstore:v0", Doc::new())
        .await
        .unwrap();
    assert_unresolved(tx.commit().await.unwrap_err(), "ambiguous");
    assert_eq!(db.snapshot().await.unwrap(), before);
}

async fn foreign_writer_fixture() -> (Fixture, Database) {
    let (fixture, db) = setup_tree().await;
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<S>("subject")
        .await
        .unwrap()
        .apply(events("kept"))
        .await
        .unwrap();
    tx.get_store::<S>("unrelated").await.unwrap();
    tx.commit().await.unwrap();
    (fixture, db)
}

async fn stage_unrelated_write(tx: &Transaction) {
    tx.get_store::<S>("unrelated")
        .await
        .unwrap()
        .apply(events("unrelated write"))
        .await
        .unwrap();
}

async fn assert_foreign_write_refused(db: &Database, tx: Transaction, before: &Snapshot) {
    assert_unresolved(
        tx.commit()
            .await
            .expect_err("foreign write must not commit"),
        "no encoder Type",
    );
    assert_eq!(&db.snapshot().await.unwrap(), before);
}

async fn assert_subject_kept(db: &Database) {
    assert_eq!(
        db.get_store_viewer::<S>("subject")
            .await
            .unwrap()
            .read()
            .await
            .unwrap()
            .into_value(),
        events("kept")
    );
}

#[tokio::test]
async fn test_structured_refuses_docstore_bytes_without_a_matching_handle() {
    let (_fixture, db) = foreign_writer_fixture().await;
    let before = db.snapshot().await.unwrap();

    for mixed in [false, true] {
        let tx = db.new_transaction().await.unwrap();
        if mixed {
            stage_unrelated_write(&tx).await;
        }
        DocStore::load(&tx, "subject".into())
            .await
            .unwrap()
            .set("k", "not committed")
            .await
            .unwrap();
        assert_foreign_write_refused(&db, tx, &before).await;
        assert_subject_kept(&db).await;
    }
}

async fn write_doc(db: &Database, name: &str, value: i64) {
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<DocStore>(name)
        .await
        .unwrap()
        .set("value", value)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

async fn write_doc_settings(db: &Database, height_strategy: Option<HeightStrategy>) {
    let tx = db.new_transaction().await.unwrap();
    tx.get_index()
        .await
        .unwrap()
        .set_subtree_settings("subject", SubtreeSettings { height_strategy })
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

#[cfg(feature = "sqlite")]
#[tokio::test]
async fn test_attribution_loads_are_bounded_after_sqlite_reopen() {
    use eidetica::{Instance, NewAccount, backend::database::Sqlite};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("history.db");
    let root = {
        let (_instance, mut user) = Instance::create_backend(
            Box::new(Sqlite::open(&path).await.unwrap()),
            NewAccount::passwordless("writer"),
        )
        .await
        .unwrap();
        let key = user.get_default_key().unwrap();
        let db = user.create_database(Doc::new(), &key).await.unwrap();
        for value in 0..100 {
            write_doc(&db, "subject", value).await;
        }
        db.root_id().clone()
    };
    let instance = Instance::open_backend(Box::new(Sqlite::open(&path).await.unwrap()))
        .await
        .unwrap();
    let user = instance.login_account("writer", "").await.unwrap();
    let db = user.open_database(&root).await.unwrap();
    let ((), loads) = count_attribution_entry_loads(write_doc(&db, "subject", 100)).await;
    assert!(loads <= 8, "cold SQLite write loaded {loads} Entries");
    let store = db.get_store_viewer::<DocStore>("subject").await.unwrap();
    assert_eq!(store.get("value").await.unwrap().as_int(), Some(100));
}

#[tokio::test]
async fn test_attribution_loads_are_bounded_with_sparse_index_history() {
    let (fixture, db) = setup_tree().await;
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<DocStore>("unrelated").await.unwrap();
    tx.get_store::<DocStore>("subject")
        .await
        .unwrap()
        .set("value", -1i64)
        .await
        .unwrap();
    tx.get_store::<S>("structured")
        .await
        .unwrap()
        .apply(events("seed"))
        .await
        .unwrap();
    tx.commit().await.unwrap();

    // Grow the main history without changing any declarations or subject data.
    for value in 0..1024 {
        write_doc(&db, "unrelated", value).await;
    }

    let root = db.root_id().clone();
    drop(db);
    let user = fixture._client.login_account("admin", "").await.unwrap();
    let db = user.open_database(&root).await.unwrap();
    let ((), cold) = count_attribution_entry_loads(write_doc(&db, "subject", 1)).await;
    let subject = db.get_store_viewer::<DocStore>("subject").await.unwrap();
    assert_eq!(subject.get("value").await.unwrap().as_int(), Some(1));

    let fork = db.snapshot().await.unwrap();
    let mut tips = Vec::new();
    for value in [1024i64, 1025] {
        let tx = db.new_transaction_at(&fork).await.unwrap();
        tx.get_store::<DocStore>("unrelated")
            .await
            .unwrap()
            .set("value", value)
            .await
            .unwrap();
        tips.push(tx.commit().await.unwrap());
    }
    let (joined, join) = count_attribution_entry_loads(async {
        let tx = db.new_transaction().await.unwrap();
        tx.get_store::<DocStore>("subject")
            .await
            .unwrap()
            .set("value", 2i64)
            .await
            .unwrap();
        tx.commit().await.unwrap()
    })
    .await;
    assert_eq!(
        Snapshot::from(db.get_entry(&joined).await.unwrap().parents().unwrap()),
        Snapshot::from(tips)
    );

    let ((), creation) = count_attribution_entry_loads(write_doc(&db, "created", 3)).await;
    for (name, expected) in [("subject", 2), ("created", 3)] {
        let store = db.get_store_viewer::<DocStore>(name).await.unwrap();
        assert_eq!(store.get("value").await.unwrap().as_int(), Some(expected));
    }

    let read_structured = async || {
        db.get_store_viewer::<S>("structured")
            .await
            .unwrap()
            .read()
            .await
            .unwrap()
            .into_value()
    };
    assert_eq!(read_structured().await, events("seed"));
    let (state, warm_read) = count_attribution_entry_loads(read_structured()).await;
    assert_eq!(state, events("seed"));

    // Allow a few loads for the sparse declaration history and recent tips,
    // not a walk through the unrelated data, even when there is no checkpoint.
    const MAX_LOADS: usize = 16;
    for (operation, loads) in [
        ("cold DocStore write", cold),
        ("multi-parent join", join),
        ("new Store creation", creation),
        ("warm StructuredStore read", warm_read),
    ] {
        assert!(
            loads <= MAX_LOADS,
            "{operation} loaded {loads} history Entries (limit: {MAX_LOADS})"
        );
    }
}

#[tokio::test]
async fn test_docstore_attribution_loads_are_incremental() {
    let (_fixture, db) = setup_tree().await;
    let mut writes = Vec::new();
    let mut settings = Vec::new();
    for round in 0..16 {
        let strategy = (round % 2 == 1).then_some(HeightStrategy::Incremental);
        write_doc(&db, "unrelated", round).await;
        if round < 8 {
            // Let both operations warm on this same handle before measuring.
            write_doc(&db, "subject", round).await;
            write_doc_settings(&db, strategy).await;
        } else {
            let ((), loads) = count_attribution_entry_loads(write_doc(&db, "subject", round)).await;
            writes.push(loads);
            let ((), loads) =
                count_attribution_entry_loads(write_doc_settings(&db, strategy)).await;
            settings.push(loads);
        }
    }

    assert_doc_attribution_values(&db).await;
    assert_warm_attribution_loads(&[("writes", &writes), ("settings", &settings)]);
}

async fn assert_doc_attribution_values(db: &Database) {
    let subject = db.get_store_viewer::<DocStore>("subject").await.unwrap();
    assert_eq!(subject.get("value").await.unwrap().as_int(), Some(15));
    assert_eq!(
        subject.get_height_strategy().await.unwrap(),
        Some(HeightStrategy::Incremental)
    );
}

fn assert_warm_attribution_loads(samples: &[(&str, &[usize])]) {
    // Allow a few recent entries per operation, not a scan of the warmed prefix.
    const MAX_LOADS: usize = 8;
    assert!(
        samples
            .iter()
            .all(|(_, loads)| loads.iter().all(|&n| n <= MAX_LOADS)),
        "expected at most {MAX_LOADS} history Entry loads per operation; {samples:?}"
    );
}

#[tokio::test]
async fn test_docstore_attribution_loads_are_incremental_across_account_opens() {
    // setup_tree runs the account operations through the daemon in service mode.
    let (fixture, db) = setup_tree().await;
    let root = db.root_id().clone();
    drop(db);
    let user = fixture._client.login_account("admin", "").await.unwrap();
    let mut writes = Vec::new();
    let mut settings = Vec::new();
    for round in 0..16 {
        let (db, write_loads) = count_attribution_entry_loads(async {
            let db = user.open_database(&root).await.unwrap();
            write_doc(&db, "subject", round).await;
            db
        })
        .await;
        write_doc(&db, "unrelated", round).await;
        drop(db);

        // Don't let the preceding write warm a per-handle cache for settings.
        let strategy = (round % 2 == 1).then_some(HeightStrategy::Incremental);
        let ((), settings_loads) = count_attribution_entry_loads(async {
            let db = user.open_database(&root).await.unwrap();
            write_doc_settings(&db, strategy).await;
        })
        .await;
        if round >= 8 {
            writes.push(write_loads);
            settings.push(settings_loads);
        }
    }

    assert_doc_attribution_values(&user.open_database(&root).await.unwrap()).await;
    assert_warm_attribution_loads(&[("writes", &writes), ("settings", &settings)]);
}

#[tokio::test]
async fn test_docstore_attribution_loads_are_incremental_across_sync_tree_opens() {
    let instance = crate::helpers::test_local_instance().await;
    let sync = eidetica::sync::Sync::new(instance.clone()).await.unwrap();
    let root = sync.sync_tree_root_id();
    let key = instance.signing_key().unwrap();
    let mut previous = sync.sync_tree().snapshot().await.unwrap();
    let mut writes = Vec::new();
    for round in 0..16 {
        // Like sync handlers, open with the device key and write at the current cut.
        let (id, loads) = count_attribution_entry_loads(async {
            let db = Database::open(&instance, root)
                .await
                .unwrap()
                .with_key(key.clone());
            let current = db.snapshot().await.unwrap();
            assert_eq!(current, previous);
            let tx = db.new_transaction_at(&current).await.unwrap();
            tx.get_store::<DocStore>("settings_map")
                .await
                .unwrap()
                .set("attribution_probe", round.to_string())
                .await
                .unwrap();
            tx.commit().await.unwrap()
        })
        .await;
        previous = Snapshot::from(vec![id]);
        if round >= 8 {
            writes.push(loads);
        }
    }

    assert_eq!(sync.sync_tree().snapshot().await.unwrap(), previous);
    assert_eq!(
        sync.get_setting("attribution_probe")
            .await
            .unwrap()
            .as_deref(),
        Some("15")
    );
    assert_warm_attribution_loads(&[("sync writes", &writes)]);
}

#[tokio::test]
async fn test_docstore_attribution_isolated_across_sessions() {
    let (fixture, db) = setup_tree().await;
    for value in 0..10 {
        write_doc(&db, "subject", value).await;
    }
    let ((), warm) = count_attribution_entry_loads(write_doc(&db, "subject", 10)).await;
    assert!(warm <= 2, "expected just tip and checkpoint, got {warm}");

    // Reauthentication replaces the service cache even for a retained handle.
    // Locally the original account session keeps its own warm checkpoint.
    let user = fixture._client.login_account("admin", "").await.unwrap();
    if std::env::var("TEST_BACKEND").as_deref() == Ok("service") {
        let ((), rebuilds) = count_attribution_rebuilds(write_doc(&db, "subject", 11)).await;
        assert!(rebuilds > 0, "reused pre-login checkpoint");
    } else {
        let ((), retained) = count_attribution_entry_loads(write_doc(&db, "subject", 11)).await;
        assert!(retained <= 2, "lost original checkpoint: {retained}");
    }

    // Same backend, root, signer and Type, but a new AccountSession.
    let reopened = user.open_database(db.root_id()).await.unwrap();
    let ((), rebuilds) = count_attribution_rebuilds(write_doc(&reopened, "subject", 12)).await;
    assert!(rebuilds > 0, "cross-session checkpoint hit");
    let ((), warm) = count_attribution_entry_loads(write_doc(&reopened, "subject", 13)).await;
    assert!(warm <= 2, "new session did not warm: {warm}");
}

#[tokio::test]
async fn test_docstore_attribution_isolated_on_account_database() {
    use eidetica::account::{AccountSession, AccountSigner};

    let (fixture, _) = setup_tree().await;
    let instance = &fixture._client;
    let login = instance.login_account("admin", "").await.unwrap();
    let root = login.account().id();
    let login_db = login.account().database();
    let signer = AccountSigner::new(root.clone(), fixture.key.clone());
    let first = AccountSession::from_signer(instance, signer.clone())
        .await
        .unwrap();
    let second = AccountSession::from_signer(instance, signer.clone())
        .await
        .unwrap();
    let first_db = first.account().database();
    let second_db = second.account().database();
    let key = signer.key_id();
    let standalone = signer.open_account(instance).await.unwrap();

    for value in 0..10 {
        write_doc(login_db, "subject", value).await;
    }
    let ((), login_warm) = count_attribution_entry_loads(write_doc(login_db, "subject", 10)).await;
    let ((), first_cold) = count_attribution_rebuilds(write_doc(first_db, "subject", 11)).await;
    let ((), first_warm) = count_attribution_entry_loads(write_doc(first_db, "subject", 12)).await;
    let ((), second_cold) = count_attribution_rebuilds(write_doc(second_db, "subject", 13)).await;
    let reopened = second
        .acting_as(&key, None)
        .unwrap()
        .open_account(instance)
        .await
        .unwrap();
    let ((), reopened_warm) =
        count_attribution_entry_loads(write_doc(reopened.database(), "subject", 14)).await;
    let ((), plain_cold) =
        count_attribution_rebuilds(write_doc(standalone.database(), "subject", 15)).await;
    let plain = if std::env::var("TEST_BACKEND").as_deref() == Ok("service") {
        signer.open_database(instance, root).await.unwrap()
    } else {
        Database::open(instance, root)
            .await
            .unwrap()
            .with_key(fixture.key.clone())
    };
    let ((), plain_warm) = count_attribution_entry_loads(write_doc(&plain, "subject", 16)).await;

    assert_eq!(
        plain
            .get_store_viewer::<DocStore>("subject")
            .await
            .unwrap()
            .get("value")
            .await
            .unwrap()
            .as_int(),
        Some(16)
    );
    assert!(
        first_cold > 0 && second_cold > 0 && plain_cold > 0,
        "checkpoint crossed scopes (rebuilds): first={first_cold}, second={second_cold}, standalone={plain_cold}"
    );
    assert_warm_attribution_loads(&[
        ("login", &[login_warm]),
        ("first", &[first_warm]),
        ("acting signer reopen", &[reopened_warm]),
        ("standalone reopen", &[plain_warm]),
    ]);
}

#[tokio::test]
async fn test_docstore_attribution_isolated_on_identity_opens() {
    use eidetica::{
        account::AccountSigner,
        auth::{Permission, types::PermissionBounds},
    };

    let (fixture, db) = setup_tree().await;
    let instance = &fixture._client;
    let mut user = instance.login_account("admin", "").await.unwrap();
    let key = user.get_default_key().unwrap();
    let identity = user.create_identity("writer", &key).await.unwrap();
    let tx = db.new_transaction().await.unwrap();
    tx.get_settings()
        .unwrap()
        .add_delegated_tree(
            identity
                .as_delegation(PermissionBounds {
                    max: Permission::Write(10),
                    min: None,
                })
                .await
                .unwrap(),
        )
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let identity_db = identity.open_database(db.root_id()).await.unwrap();
    for value in 0..10 {
        write_doc(&identity_db, "subject", value).await;
    }
    let reopened = identity.open_database(db.root_id()).await.unwrap();
    let ((), warm) = count_attribution_entry_loads(write_doc(&reopened, "subject", 10)).await;
    let standalone = AccountSigner::new(user.account().id().clone(), fixture.key.clone())
        .with_identity(identity.delegation_key().await.unwrap())
        .open_database(instance, db.root_id())
        .await
        .unwrap();
    let ((), rebuilds) = count_attribution_rebuilds(write_doc(&standalone, "subject", 11)).await;
    assert!(rebuilds > 0, "standalone signer reused Identity checkpoint");
    assert_warm_attribution_loads(&[("Identity reopen", &[warm])]);
}

#[tokio::test]
async fn test_docstore_attribution_refuses_changed_foreign_declaration() {
    let (_fixture, db) = setup_tree().await;
    for value in 0..3 {
        write_doc(&db, "subject", value).await;
    }
    let before = db.snapshot().await.unwrap();

    // The staged declaration, not the warmed parent declaration, owns these bytes.
    let tx = db.new_transaction().await.unwrap();
    DocStore::load(&tx, "subject".into())
        .await
        .unwrap()
        .set("value", 3i64)
        .await
        .unwrap();
    tx.get_index()
        .await
        .unwrap()
        .set_entry("subject", A::TYPE_ID, Doc::new())
        .await
        .unwrap();
    assert_foreign_write_refused(&db, tx, &before).await;

    // A declaration committed by itself must also invalidate the old answer.
    let tx = db.new_transaction().await.unwrap();
    tx.get_index()
        .await
        .unwrap()
        .set_entry("subject", A::TYPE_ID, Doc::new())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let before = db.snapshot().await.unwrap();
    let tx = db.new_transaction().await.unwrap();
    DocStore::load(&tx, "subject".into())
        .await
        .unwrap()
        .set("value", 3i64)
        .await
        .unwrap();
    assert_foreign_write_refused(&db, tx, &before).await;
}

#[tokio::test]
async fn test_structured_refuses_table_insert_without_a_matching_handle() {
    let (_fixture, db) = foreign_writer_fixture().await;
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<Table<String>>("native").await.unwrap();
    tx.commit().await.unwrap();
    let before = db.snapshot().await.unwrap();

    for mixed in [false, true] {
        let tx = db.new_transaction().await.unwrap();
        if mixed {
            stage_unrelated_write(&tx).await;
        }
        Table::<String>::load(&tx, "subject".into())
            .await
            .unwrap()
            .insert("row".into())
            .await
            .unwrap();
        assert_foreign_write_refused(&db, tx, &before).await;
        assert_subject_kept(&db).await;
    }

    // Neither handle marks a structured Store. The parent authorizes Table,
    // but the declaration that would actually accompany the row does not.
    let tx = db.new_transaction().await.unwrap();
    Table::<String>::load(&tx, "native".into())
        .await
        .unwrap()
        .set("k", "row".into())
        .await
        .unwrap();
    tx.get_index()
        .await
        .unwrap()
        .set_entry("native", A::TYPE_ID, Doc::new())
        .await
        .unwrap();
    assert_foreign_write_refused(&db, tx, &before).await;

    let tx = db.new_transaction().await.unwrap();
    stage_unrelated_write(&tx).await;
    let key = Table::<String>::load(&tx, "native".into())
        .await
        .unwrap()
        .insert("row".into())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let table = db
        .get_store_viewer::<Table<String>>("native")
        .await
        .unwrap();
    assert_eq!(table.get(&key).await.unwrap(), "row");
}

#[cfg(feature = "y-crdt")]
#[tokio::test]
async fn test_structured_refuses_ydoc_full_save_without_a_matching_handle() {
    use eidetica::store::YDoc;
    use yrs::{Text, Transact};

    let (_fixture, db) = foreign_writer_fixture().await;
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<YDoc>("native").await.unwrap();
    tx.commit().await.unwrap();
    let before = db.snapshot().await.unwrap();
    let doc = yrs::Doc::new();
    doc.get_or_insert_text("document")
        .insert(&mut doc.transact_mut(), 0, "content");

    for mixed in [false, true] {
        let tx = db.new_transaction().await.unwrap();
        if mixed {
            stage_unrelated_write(&tx).await;
        }
        YDoc::load(&tx, "subject".into())
            .await
            .unwrap()
            .save_doc_full(&doc)
            .await
            .unwrap();
        assert_foreign_write_refused(&db, tx, &before).await;
        assert_subject_kept(&db).await;
    }

    let tx = db.new_transaction().await.unwrap();
    stage_unrelated_write(&tx).await;
    YDoc::load(&tx, "native".into())
        .await
        .unwrap()
        .save_doc_full(&doc)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    super::helpers::assert_ydoc_text_content(&db, "native", "content").await;
}

#[cfg(feature = "y-crdt")]
#[tokio::test]
async fn test_structured_refuses_ydoc_update_without_a_matching_handle() {
    use eidetica::store::YDoc;
    use yrs::{GetString, Transact};

    let (_fixture, db) = foreign_writer_fixture().await;
    let tx = db.new_transaction().await.unwrap();
    // Applying an update reads the base state first. Commit A's declaration
    // without A bytes so the test reaches commit instead of failing to decode.
    tx.get_store::<S>("empty").await.unwrap();
    tx.get_store::<YDoc>("native").await.unwrap();
    tx.commit().await.unwrap();
    let before = db.snapshot().await.unwrap();
    let update = super::helpers::create_external_ydoc_update("content");

    for mixed in [false, true] {
        let tx = db.new_transaction().await.unwrap();
        if mixed {
            stage_unrelated_write(&tx).await;
        }
        YDoc::load(&tx, "empty".into())
            .await
            .unwrap()
            .apply_update(&update)
            .await
            .unwrap();
        assert_foreign_write_refused(&db, tx, &before).await;
        let viewer = db.get_store_viewer::<S>("empty").await.unwrap();
        assert!(!viewer.read().await.unwrap().has_source());
    }

    let tx = db.new_transaction().await.unwrap();
    stage_unrelated_write(&tx).await;
    YDoc::load(&tx, "native".into())
        .await
        .unwrap()
        .apply_update(&update)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let viewer = db.get_store_viewer::<YDoc>("native").await.unwrap();
    viewer
        .with_doc(|doc| {
            let text = doc.get_or_insert_text("shared_doc");
            assert_eq!(text.get_string(&doc.transact()), "content");
            Ok(())
        })
        .await
        .unwrap();
}

#[tokio::test]
async fn test_native_creation_requires_absent_history() {
    use eidetica::Registered;
    type Wrapped = PasswordStore<DocStore>;
    let (fixture, db) = setup_tree().await;
    let tx = db.new_transaction().await.unwrap();
    tx.get_store::<DocStore>("one").await.unwrap();
    let wrapped = tx.get_store::<Wrapped>("two").await.unwrap();
    assert!(!wrapped.is_initialized());
    let origin = tx.commit().await.unwrap();
    let parent = db.get_entry(&origin).await.unwrap();
    let delta = Doc::decode(parent.data("_index").unwrap()).unwrap();
    let mut deleted = Doc::new();
    for (name, expected) in [("one", DocStore::type_id()), ("two", Wrapped::type_id())] {
        let row = delta.get_literal(name).unwrap().as_doc().unwrap();
        assert_eq!(row.get("type").unwrap().as_text(), Some(expected));
        deleted.set_literal(name, Value::Deleted);
    }
    let gone = signed_entry(&fixture, &db, &[&parent], &[], None, Some(&deleted));
    let gone = receive(&fixture, &db, gone).await;
    let tx = tx_at(&db, &[&gone]).await;
    assert!(tx.get_store::<DocStore>("one").await.is_err());
    assert!(tx.get_store::<Wrapped>("two").await.is_err());
    let id = tx.commit().await.unwrap();
    assert!(db.get_entry(&id).await.unwrap().data("_index").is_err());
}

#[tokio::test]
async fn test_outer_patch_is_not_an_inner_declaration() {
    let (_fixture, db) = setup_tree().await;
    let tx = db.new_transaction().await.unwrap();
    let mut wrapper = tx.get_store::<E<Pa>>("secret").await.unwrap();
    wrapper
        .initialize("test-password", Doc::new())
        .await
        .unwrap();
    let origin = tx.commit().await.unwrap();
    let tx = tx_at(&db, &[&origin]).await;
    let wrapper = unlocked::<Pa>(&tx).await;
    let mut patch = Doc::new();
    patch.set("note", "outer-only");
    wrapper.set_config(patch).await.unwrap();
    wrapper
        .inner()
        .await
        .unwrap()
        .apply(Lww::Set(3))
        .await
        .unwrap();
    let id = tx.commit().await.unwrap();
    let tx = tx_at(&db, &[&id]).await;
    let wrapper = unlocked::<Pa>(&tx).await;
    let config = wrapper.get_config().await.unwrap();
    let actual = eidetica::store::PasswordStoreConfig::try_from(&config).unwrap();
    assert_eq!(
        actual.wrapped_config,
        public_config(&db, &origin).await.wrapped_config
    );
    let found = wrapper.inspect_contribution(&id).await.unwrap().unwrap();
    assert_eq!(found.type_id, Pa::TYPE_ID);
    assert_eq!(found.declared_by, vec![origin]);
}

#[tokio::test]
async fn test_refused_late_open_leaves_handle_locked() {
    let (_fixture, db) = setup_tree().await;
    let tx = db.new_transaction().await.unwrap();
    let mut wrapper = tx.get_store::<E<Pa>>("secret").await.unwrap();
    wrapper
        .initialize("test-password", Doc::new())
        .await
        .unwrap();
    let origin = tx.commit().await.unwrap();
    let tx = tx_at(&db, &[&origin]).await;
    let mut locked = tx.get_store::<E<Pa>>("secret").await.unwrap();
    assert!(!locked.is_open());
    let id = tx.commit().await.unwrap();
    assert!(locked.open("test-password").is_err());
    assert!(!locked.is_open());
    assert!(locked.inner().await.is_err());
    let entry = db.get_entry(&id).await.unwrap();
    assert!(entry.data("_index").is_err());
    assert!(entry.data("secret").is_err());
    let tx = tx_at(&db, &[&id]).await;
    assert!(unlocked::<Pa>(&tx).await.inner().await.is_ok());
}
