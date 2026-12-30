//! List replacement and positional edits through public Store APIs.

use eidetica::{
    Error, Snapshot, Store,
    crdt::{
        Doc, ListDelta, dag_cbor,
        doc::{List, Value, list::Position},
    },
    store::{DocStore, ListStore, StoreError},
};

use crate::helpers::setup_tree;

#[tokio::test]
async fn test_list_store_replace_and_edit() {
    let (_instance, db) = setup_tree().await;
    let first = Position::new(1, 1);
    let middle = Position::new(2, 1);
    let last = Position::new(3, 1);
    let mut initial = List::new();
    initial.insert_at_position(first.clone(), "old");
    initial.insert_at_position(last, "trailing");

    let tx = db.new_transaction().await.unwrap();
    let store = ListStore::open(&tx, "items").await.unwrap();
    assert_eq!(store.list().await.unwrap(), None);
    store.replace(initial.clone()).await.unwrap();
    let id = tx.commit().await.unwrap();

    let tx = db.new_transaction().await.unwrap();
    let found = tx
        .inspect_contribution("items", &id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.type_id, "liststore:v0.1");
    assert_eq!(found.declared_by, [id]);
    // A raw v0 viewer bypasses registration. It must not silently read the
    // new contribution as a positional Doc patch.
    let legacy = db.get_store_viewer::<DocStore>("items").await.unwrap();
    assert!(legacy.get_all().await.is_err());
    let store = ListStore::open(&tx, "items").await.unwrap();
    assert_eq!(store.list().await.unwrap(), Some(initial));

    let mut expected = List::new();
    expected.insert_at_position(first.clone(), "retained");
    store.replace(expected.clone()).await.unwrap();
    assert_eq!(store.list().await.unwrap().as_ref(), Some(&expected));
    let mut patch = List::new();
    patch.insert_at_position(middle.clone(), "added");
    store.edit(patch).await.unwrap();
    expected.insert_at_position(middle, "added");
    assert_eq!(store.list().await.unwrap().as_ref(), Some(&expected));
    let id = tx.commit().await.unwrap();

    let entry = db.get_entry(&id).await.unwrap();
    let delta = dag_cbor::decode::<ListDelta>(entry.data("items").unwrap()).unwrap();
    let ListDelta::Replace(written) = delta else {
        panic!("editing a staged replacement must preserve its reset in signed bytes");
    };
    assert_eq!(written, expected);
    assert!(db.verify_entry_signature(&id).await.unwrap());

    let tx = db.new_transaction().await.unwrap();
    let store = ListStore::open(&tx, "items").await.unwrap();
    assert_eq!(store.list().await.unwrap().as_ref(), Some(&expected));
    let mut tombstone = List::new();
    tombstone.insert_at_position(first.clone(), Value::Deleted);
    store.edit(tombstone).await.unwrap();
    expected.insert_at_position(first, Value::Deleted);
    assert_eq!(store.list().await.unwrap().as_ref(), Some(&expected));
    tx.commit().await.unwrap();

    let tx = db.new_transaction().await.unwrap();
    let store = ListStore::open(&tx, "items").await.unwrap();
    assert_eq!(store.list().await.unwrap().as_ref(), Some(&expected));
    store.edit(List::new()).await.unwrap();
    assert_eq!(store.list().await.unwrap().as_ref(), Some(&expected));
    tx.commit().await.unwrap();

    let tx = db.new_transaction().await.unwrap();
    let store = ListStore::open(&tx, "items").await.unwrap();
    assert_eq!(store.list().await.unwrap(), Some(expected));
    store.replace(List::new()).await.unwrap();
    assert_eq!(store.list().await.unwrap(), Some(List::new()));
    tx.commit().await.unwrap();

    let tx = db.new_transaction().await.unwrap();
    let store = ListStore::open(&tx, "items").await.unwrap();
    assert_eq!(store.list().await.unwrap(), Some(List::new()));
}

#[tokio::test]
async fn test_list_store_redeclaration_refuses_docstore_history() {
    let (_instance, db) = setup_tree().await;
    let first = Position::new(1, 1);
    let mut expected = List::new();
    expected.insert_at_position(first.clone(), "old");
    expected.insert_at_position(Position::new(2, 1), "trailing");
    let tx = db.new_transaction().await.unwrap();
    let store = DocStore::open(&tx, "legacy").await.unwrap();
    store.set_list("items", expected.clone()).await.unwrap();
    tx.commit().await.unwrap();

    // v0 merges by position: neither a shorter list nor an empty one resets it.
    let mut shorter = List::new();
    shorter.insert_at_position(first.clone(), "updated");
    expected.insert_at_position(first, "updated");
    for patch in [shorter, List::new()] {
        let tx = db.new_transaction().await.unwrap();
        let store = DocStore::open(&tx, "legacy").await.unwrap();
        store.set_list("items", patch).await.unwrap();
        tx.commit().await.unwrap();
        let tx = db.new_transaction().await.unwrap();
        let store = DocStore::open(&tx, "legacy").await.unwrap();
        assert_eq!(store.get_as::<List>("items").await.unwrap(), expected);
    }

    let cut = db.snapshot().await.unwrap();
    let [id] = cut.tips() else {
        panic!("single legacy tip")
    };
    let original = db.get_entry(id).await.unwrap();
    let bytes = original.canonical_bytes().unwrap();
    let tx = db.new_transaction_at(&cut).await.unwrap();
    ListStore::declare(&tx, "legacy", Doc::new()).await.unwrap();
    let declared = tx.commit().await.unwrap();

    let tx = db
        .new_transaction_at(&Snapshot::from([declared]))
        .await
        .unwrap();
    let found = tx
        .inspect_contribution("legacy", id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.type_id, "docstore:v0");
    let store = ListStore::open(&tx, "legacy").await.unwrap();
    for error in [
        store.list().await.unwrap_err(),
        store.replace(List::new()).await.unwrap_err(),
        store.edit(expected.clone()).await.unwrap_err(),
    ] {
        assert!(
            matches!(&error, Error::Store(e) if matches!(&**e,
                StoreError::UnresolvedType { reason, .. } if reason.contains("unsupported Type"))),
            "{error}"
        );
    }

    let after = db.get_entry(id).await.unwrap();
    assert_eq!(after.id_ref(), id);
    assert_eq!(after.canonical_bytes().unwrap(), bytes);
    assert_eq!(after.auth(), original.auth());
    assert!(db.verify_entry_signature(id).await.unwrap());
    let tx = db.new_transaction_at(&cut).await.unwrap();
    let store = DocStore::open(&tx, "legacy").await.unwrap();
    assert_eq!(store.get_as::<List>("items").await.unwrap(), expected);
}
