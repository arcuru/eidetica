//! Row operations through the public Store, transaction, and backend boundaries.

use std::sync::Arc;

use eidetica::{
    Result, Snapshot, Store,
    crdt::{CRDT, CRDTError, Doc, Lww, Map, dag_cbor},
    store::{
        CrdtTable, LwwTable, PasswordStore, Table,
        schema::{RowOperation, RowSchema},
    },
};
use serde::{Deserialize, Serialize};
use tokio::sync::Barrier;

use super::structured::setup_tree;
use crate::helpers::LocalBackendTestExt;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Row {
    value: u64,
}

impl RowSchema for Row {
    const SCHEMA_ID: &'static str = "test/crdt-table/row:v1";
}

#[tokio::test]
async fn test_lww_table_matches_map_and_retains_raw_operations() {
    let (_instance, db) = setup_tree().await;
    let tx = db.new_transaction().await.unwrap();
    let table = LwwTable::<Row>::open(&tx, "rows").await.unwrap();
    let raw = CrdtTable::<Lww<Row>>::open(&tx, "rows").await.unwrap();
    let mut expected = Map::new();

    // The empty key and dotted keys (including a prefix pair) are literal.
    for (key, value) in [
        ("", 1),
        ("a", 2),
        ("a.b", 3),
        ("a..b", 4),
        ("λ", 5),
        ("a", 6),
    ] {
        table.set(key, Row { value }).await.unwrap();
        expected
            .insert_delta(key.into(), Lww::Set(Row { value }))
            .unwrap();
    }
    assert!(table.delete("a.b").await.unwrap());
    assert!(!table.delete("a.b").await.unwrap());
    expected.insert_delta("a.b".into(), Lww::Delete).unwrap();

    for key in ["a", "noop-only"] {
        raw.apply(key, Lww::NoOp).await.unwrap();
        expected.insert_delta(key.into(), Lww::NoOp).unwrap();
    }
    table.set("a.b", Row { value: 8 }).await.unwrap();
    expected
        .insert_delta("a.b".into(), Lww::Set(Row { value: 8 }))
        .unwrap();
    assert!(!table.delete("never-set").await.unwrap());
    expected
        .insert_delta("never-set".into(), Lww::Delete)
        .unwrap();
    let key = table.insert(Row { value: 7 }).await.unwrap();
    assert!(expected.insert(key, Lww::Set(Row { value: 7 })).is_none());
    let operations: Vec<_> = expected
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let rows: Vec<_> = expected
        .iter()
        .filter_map(|(key, op)| match op {
            Lww::Set(row) => Some((key.clone(), row.clone())),
            Lww::Delete | Lww::NoOp => None,
        })
        .collect();

    assert_eq!(raw.scan_values().await.unwrap(), operations);
    assert_eq!(table.scan().await.unwrap(), rows);
    let id = tx.commit().await.unwrap();
    let entry = db.get_entry(&id).await.unwrap();
    assert_eq!(
        entry.data("rows").unwrap(),
        &dag_cbor::encode(&expected).unwrap()
    );

    let tx = db.new_transaction().await.unwrap();
    let table = LwwTable::<Row>::open(&tx, "rows").await.unwrap();
    let raw = CrdtTable::<Lww<Row>>::open(&tx, "rows").await.unwrap();
    assert_eq!(raw.scan_values().await.unwrap(), operations);
    assert_eq!(table.scan().await.unwrap(), rows);
    for (key, op) in operations {
        let row = match &op {
            Lww::Set(row) => Some(row.clone()),
            Lww::NoOp | Lww::Delete => None,
        };
        assert_eq!(raw.get_value(&key).await.unwrap(), Some(op));
        assert_eq!(table.get(&key).await.unwrap(), row);
    }
    assert_eq!(raw.get_value("missing").await.unwrap(), None);
    assert_eq!(table.get("missing").await.unwrap(), None);
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
struct Events(Vec<String>);

impl RowSchema for Events {
    const SCHEMA_ID: &'static str = "test/crdt-table/events:v1";
}

impl RowOperation for Events {
    type Schema = Self;
    const OPERATION_ID: &'static str = "concat:v1";
}

impl CRDT for Events {
    fn merge(&self, other: &Self) -> Result<Self> {
        Ok(Self(self.0.iter().chain(&other.0).cloned().collect()))
    }
}

fn events(values: &[&str]) -> Events {
    Events(values.iter().map(|s| (*s).to_owned()).collect())
}

#[tokio::test]
async fn test_crdt_table_composes_rows_and_keeps_fixed_snapshots() {
    let (fixture, db) = setup_tree().await;
    let tx = db.new_transaction().await.unwrap();
    let table = CrdtTable::<Events>::open(&tx, "events").await.unwrap();
    table.apply("a", events(&["first"])).await.unwrap();
    table.apply("b", events(&["independent"])).await.unwrap();
    table.apply("a", events(&["second"])).await.unwrap();
    let initial = vec![
        ("a".to_owned(), events(&["first", "second"])),
        ("b".to_owned(), events(&["independent"])),
    ];
    assert_eq!(table.scan_values().await.unwrap(), initial);
    let first = tx.commit().await.unwrap();

    let fixed = Snapshot::from(vec![first]);
    let old_tx = db.new_transaction_at(&fixed).await.unwrap();
    let old_table = CrdtTable::<Events>::open(&old_tx, "events").await.unwrap();
    let tx = db.new_transaction().await.unwrap();
    let table = CrdtTable::<Events>::open(&tx, "events").await.unwrap();
    table.apply("a", events(&["third"])).await.unwrap();
    table.apply("a", events(&["fourth"])).await.unwrap();
    let latest = vec![
        (
            "a".to_owned(),
            events(&["first", "second", "third", "fourth"]),
        ),
        ("b".to_owned(), events(&["independent"])),
    ];
    assert_eq!(table.scan_values().await.unwrap(), latest);
    assert_eq!(old_table.scan_values().await.unwrap(), initial);
    let second = tx.commit().await.unwrap();
    let entry = db.get_entry(&second).await.unwrap();
    let mut delta = Map::new();
    delta.insert("a".to_owned(), events(&["third", "fourth"]));
    assert_eq!(
        entry.data("events").unwrap(),
        &dag_cbor::encode(&delta).unwrap()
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
        let tx = db.new_transaction().await.unwrap();
        let table = CrdtTable::<Events>::open(&tx, "events").await.unwrap();
        assert_eq!(table.scan_values().await.unwrap(), latest);
        assert_eq!(old_table.scan_values().await.unwrap(), initial);
    }
    let tx = db.new_transaction_at(&fixed).await.unwrap();
    let table = CrdtTable::<Events>::open(&tx, "events").await.unwrap();
    assert_eq!(table.scan_values().await.unwrap(), initial);
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
struct Fields(Map<String, Lww<u64>>);

impl RowSchema for Fields {
    const SCHEMA_ID: &'static str = "test/crdt-table/fields:v1";
}

impl RowOperation for Fields {
    type Schema = Self;
    const OPERATION_ID: &'static str = "field-map:v1";
}

impl CRDT for Fields {
    fn merge(&self, other: &Self) -> Result<Self> {
        Ok(Self(self.0.merge(&other.0)?))
    }
}

fn fields(values: &[(&str, Lww<u64>)]) -> Fields {
    let mut map = Map::new();
    for (key, value) in values {
        map.insert((*key).into(), value.clone());
    }
    Fields(map)
}

#[tokio::test]
async fn test_crdt_table_merges_nested_map_fields() {
    let (_instance, db) = setup_tree().await;
    let tx = db.new_transaction().await.unwrap();
    let table = CrdtTable::<Fields>::open(&tx, "nested").await.unwrap();
    table
        .apply("r.1", fields(&[("x", Lww::Set(1)), ("y", Lww::Set(2))]))
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let tx = db.new_transaction().await.unwrap();
    let table = CrdtTable::<Fields>::open(&tx, "nested").await.unwrap();
    table
        .apply("r.1", fields(&[("x", Lww::Delete), ("z", Lww::Set(3))]))
        .await
        .unwrap();
    table
        .apply("r.1", fields(&[("z", Lww::Set(4))]))
        .await
        .unwrap();
    let expected = fields(&[("x", Lww::Delete), ("y", Lww::Set(2)), ("z", Lww::Set(4))]);
    assert_eq!(
        table.get_value("r.1").await.unwrap(),
        Some(expected.clone())
    );
    tx.commit().await.unwrap();

    let tx = db.new_transaction().await.unwrap();
    let table = CrdtTable::<Fields>::open(&tx, "nested").await.unwrap();
    assert_eq!(
        table.scan_values().await.unwrap(),
        vec![("r.1".to_owned(), expected)]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_crdt_table_clones_do_not_lose_concurrent_updates() {
    let (_instance, db) = setup_tree().await;
    let tx = db.new_transaction().await.unwrap();
    let table = CrdtTable::<Events>::open(&tx, "events").await.unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let write = |label: &'static str| {
        let table = table.clone();
        let barrier = barrier.clone();
        tokio::spawn(async move {
            barrier.wait().await;
            table.apply("shared", events(&[label])).await.unwrap();
            table.apply(label, events(&[label])).await.unwrap();
        })
    };
    let (left, right) = tokio::join!(write("left"), write("right"));
    left.unwrap();
    right.unwrap();

    let shared = table.get_value("shared").await.unwrap().unwrap();
    let mut unordered = shared.0.clone();
    unordered.sort();
    assert_eq!(unordered, events(&["left", "right"]).0);
    let expected = vec![
        ("left".to_owned(), events(&["left"])),
        ("right".to_owned(), events(&["right"])),
        ("shared".to_owned(), shared),
    ];
    assert_eq!(table.scan_values().await.unwrap(), expected);
    tx.commit().await.unwrap();
    let tx = db.new_transaction().await.unwrap();
    let table = CrdtTable::<Events>::open(&tx, "events").await.unwrap();
    assert_eq!(table.scan_values().await.unwrap(), expected);
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
struct Checked(#[serde(serialize_with = "serialize_checked")] u64);

thread_local! {
    // DAG-CBOR masks nested serializer messages. Record the rejected value to
    // distinguish a staged-encoding failure from an overlay-encoding failure.
    static REJECTED_ENCODING: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

fn serialize_checked<S: serde::Serializer>(
    value: &u64,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    match value {
        7 | 18 => {
            REJECTED_ENCODING.set(Some(*value));
            Err(serde::ser::Error::custom("refuse encoding"))
        }
        _ => serializer.serialize_u64(*value),
    }
}

impl RowSchema for Checked {
    const SCHEMA_ID: &'static str = "test/crdt-table/checked:v1";
}

impl RowOperation for Checked {
    type Schema = Self;
    const OPERATION_ID: &'static str = "checked-add:v1";
}

impl CRDT for Checked {
    fn merge(&self, other: &Self) -> Result<Self> {
        let reason = match (self.0, other.0) {
            (12, 9) => "refuse overlay merge",
            (2, 3) => "refuse staged merge",
            (10, 6) => "refuse preview merge",
            (left, right) => return Ok(Self(left + right)),
        };
        Err(CRDTError::MergeFailed {
            reason: reason.into(),
        }
        .into())
    }
}

#[tokio::test]
async fn test_crdt_table_failed_apply_preserves_staged_rows() {
    let (_instance, db) = setup_tree().await;
    let tx = db.new_transaction().await.unwrap();
    let table = CrdtTable::<Checked>::open(&tx, "checked").await.unwrap();
    table.apply("a", Checked(10)).await.unwrap();
    tx.commit().await.unwrap();

    let tx = db.new_transaction().await.unwrap();
    let table = CrdtTable::<Checked>::open(&tx, "checked").await.unwrap();
    table.apply("a", Checked(2)).await.unwrap();
    table.apply("b", Checked(20)).await.unwrap();
    let expected = vec![("a".to_owned(), Checked(12)), ("b".to_owned(), Checked(20))];
    // Each rejected operation is itself encodable. Some failures only occur
    // after composing with the staged value, others after adding history.
    for (value, reason) in [
        (9, "refuse overlay merge"),
        (3, "refuse staged merge"),
        (4, "refuse preview merge"),
    ] {
        let err = table.apply("a", Checked(value)).await.unwrap_err();
        assert!(
            err.is_crdt_merge_error() && err.to_string().contains(reason),
            "{err}"
        );
        assert_eq!(table.scan_values().await.unwrap(), expected);
    }
    for (value, rejected) in [(5, 7), (6, 18)] {
        let err = table.apply("a", Checked(value)).await.unwrap_err();
        assert!(err.is_crdt_serialization_error(), "{err}");
        assert_eq!(REJECTED_ENCODING.take(), Some(rejected));
        assert_eq!(table.scan_values().await.unwrap(), expected);
    }
    tx.commit().await.unwrap();
    let tx = db.new_transaction().await.unwrap();
    let table = CrdtTable::<Checked>::open(&tx, "checked").await.unwrap();
    assert_eq!(table.scan_values().await.unwrap(), expected);
}

#[derive(Clone, Serialize, Deserialize)]
struct OtherRow {
    value: u64,
}

impl RowSchema for OtherRow {
    const SCHEMA_ID: &'static str = "test/crdt-table/other-row:v1";
}

#[tokio::test]
async fn test_crdt_table_rejects_other_schema_operation_and_legacy_table() {
    let (_instance, db) = setup_tree().await;
    let tx = db.new_transaction().await.unwrap();
    let row = Row { value: 1 };
    LwwTable::<Row>::open(&tx, "rows")
        .await
        .unwrap()
        .set("key", row.clone())
        .await
        .unwrap();
    CrdtTable::<Events>::open(&tx, "events")
        .await
        .unwrap()
        .apply("key", events(&["event"]))
        .await
        .unwrap();
    Table::<Row>::open(&tx, "legacy")
        .await
        .unwrap()
        .set("key", row.clone())
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let tx = db.new_transaction().await.unwrap();
    assert_eq!(
        dag_cbor::encode(&row).unwrap(),
        dag_cbor::encode(&OtherRow { value: 1 }).unwrap()
    );
    assert!(
        LwwTable::<OtherRow>::open(&tx, "rows")
            .await
            .unwrap()
            .get("key")
            .await
            .is_err()
    );
    assert!(
        LwwTable::<Events>::open(&tx, "events")
            .await
            .unwrap()
            .get("key")
            .await
            .is_err()
    );
    assert!(LwwTable::<Row>::open(&tx, "legacy").await.is_err());
    assert!(Table::<Row>::open(&tx, "rows").await.is_err());
    assert_eq!(
        LwwTable::<Row>::open(&tx, "rows")
            .await
            .unwrap()
            .get("key")
            .await
            .unwrap(),
        Some(row.clone())
    );
    assert_eq!(
        Table::<Row>::open(&tx, "legacy")
            .await
            .unwrap()
            .get("key")
            .await
            .unwrap(),
        row
    );

    // The current declaration and identical wire shape cannot relabel the
    // contribution, even after the original reader populated the cache.
    tx.get_index()
        .await
        .unwrap()
        .set_entry("rows", "table:v0.1", LwwTable::<OtherRow>::default_config())
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let tx = db.new_transaction().await.unwrap();
    let changed = LwwTable::<OtherRow>::open(&tx, "rows").await.unwrap();
    assert!(changed.get("key").await.is_err());
    assert!(changed.delete("key").await.is_err());
    assert!(changed.local_data().unwrap().is_none());
}

#[tokio::test]
async fn test_crdt_table_structural_doc_and_literal_wire_keys() {
    use eidetica::crdt::Codec;
    let (_fixture, db) = setup_tree().await;
    let tx = db.new_transaction().await.unwrap();
    let table = LwwTable::<String>::open(&tx, "markers").await.unwrap();
    table.apply("aa", Lww::Delete).await.unwrap();
    table.apply("z", Lww::NoOp).await.unwrap();
    let mut doc = Doc::atomic();
    doc.set_literal("a.b", "literal");
    let json = doc.encode().unwrap();
    CrdtTable::<Doc>::open(&tx, "docs")
        .await
        .unwrap()
        .apply("", doc.clone())
        .await
        .unwrap();
    let id = tx.commit().await.unwrap();
    let entry = db.get_entry(&id).await.unwrap();
    let markers = entry.data("markers").unwrap();
    assert_eq!(markers.as_slice(), b"\xa2\x61z\x64NoOp\x62aa\x66Delete");
    let other = std::collections::HashMap::from([("aa", Lww::<String>::Delete), ("z", Lww::NoOp)]);
    assert_eq!(markers, &dag_cbor::encode(&other).unwrap());
    let docs = entry.data("docs").unwrap();
    assert_eq!(
        docs,
        &dag_cbor::encode(&std::collections::BTreeMap::from([("", &doc)])).unwrap()
    );
    let tx = db.new_transaction().await.unwrap();
    let found = CrdtTable::<Doc>::open(&tx, "docs")
        .await
        .unwrap()
        .get_value("")
        .await
        .unwrap()
        .unwrap();
    assert!(found.is_atomic());
    assert_eq!(found, doc);
    assert_eq!(Doc::decode(&json).unwrap(), found);
}

#[tokio::test]
async fn test_crdt_table_password_round_trip() {
    type Wrapped = PasswordStore<CrdtTable<Events>>;
    let (_instance, db) = setup_tree().await;
    let tx = db.new_transaction().await.unwrap();
    let mut wrapped = tx.get_store::<Wrapped>("secret").await.unwrap();
    wrapped
        .initialize("test-password", CrdtTable::<Events>::default_config())
        .await
        .unwrap();
    let table = wrapped.inner().await.unwrap();
    let value = events(&["first", "second"]);
    table.apply("secret.key", events(&["first"])).await.unwrap();
    table
        .apply("secret.key", events(&["second"]))
        .await
        .unwrap();
    assert_eq!(
        table.get_value("secret.key").await.unwrap(),
        Some(value.clone())
    );
    let id = tx.commit().await.unwrap();
    let entry = db.get_entry(&id).await.unwrap();
    let mut plain = Map::new();
    plain.insert("secret.key".to_owned(), value.clone());
    assert_ne!(
        entry.data("secret").unwrap(),
        &dag_cbor::encode(&plain).unwrap()
    );

    let tx = db.new_transaction().await.unwrap();
    assert!(CrdtTable::<Events>::open(&tx, "secret").await.is_err());
    let mut wrapped = tx.get_store::<Wrapped>("secret").await.unwrap();
    assert!(wrapped.inner().await.is_err());
    assert!(wrapped.open("wrong-password").is_err());
    assert!(wrapped.inner().await.is_err());
    wrapped.open("test-password").unwrap();
    let table = wrapped.inner().await.unwrap();
    assert_eq!(
        table.scan_values().await.unwrap(),
        vec![("secret.key".to_owned(), value)]
    );
}
