//! Signed list replacement and sparse edits must replay in canonical Store order.

use eidetica::{Cluster, Database, ID, Result, Store, crdt::doc::List, store::ListStore};

use super::helpers::cluster_shared_database;

const ITEMS: &str = "items";

#[tokio::test]
async fn test_list_store_concurrent_clear_first() -> Result<()> {
    check_clear_vs_edit(true).await
}

#[tokio::test]
async fn test_list_store_concurrent_clear_last() -> Result<()> {
    check_clear_vs_edit(false).await
}

async fn check_clear_vs_edit(clear_first: bool) -> Result<()> {
    let mut net = Cluster::builder().peers(2).build().await?;
    let (root, dbs) = cluster_shared_database(&mut net, "list-sync").await?;

    let mut list = List::new();
    list.push("a");
    list.push("b");
    let (b_pos, _) = list.iter_with_positions().nth(1).unwrap();
    let mut patch = List::new();
    patch.insert_at_position(b_pos.clone(), "B");

    let tx = dbs[0].new_transaction().await?;
    ListStore::open(&tx, ITEMS).await?.replace(list).await?;
    let baseline = tx.commit().await?;
    let original_baseline = dbs[0].get_entry(&baseline).await?;
    net.exchange(0, 1, &root).await?;

    // Structured replay sorts by (Store height, Entry ID). Extend only the
    // second peer's items history so the decisive writes never use the ID tie.
    let tx = dbs[1].new_transaction().await?;
    ListStore::open(&tx, ITEMS).await?.edit(List::new()).await?;
    let padding = tx.commit().await?;
    assert_eq!(
        dbs[1].get_entry(&padding).await?.subtree_parents(ITEMS)?,
        std::slice::from_ref(&baseline)
    );

    let first = write_fork(&dbs[0], clear_first, patch.clone()).await?;
    let last = write_fork(&dbs[1], !clear_first, patch.clone()).await?;
    let original_first = dbs[0].get_entry(&first).await?;
    let original_last = dbs[1].get_entry(&last).await?;
    assert_eq!(original_first.subtree_parents(ITEMS)?, [baseline]);
    assert_eq!(original_last.subtree_parents(ITEMS)?, [padding]);
    assert!(original_first.subtree_height(ITEMS)? < original_last.subtree_height(ITEMS)?);

    assert!(net.converge(&root).await?);
    let expected = Some(if clear_first { patch } else { List::new() });
    for db in &dbs {
        let store = db.get_store_viewer::<ListStore>(ITEMS).await?;
        assert_eq!(store.list().await?, expected);
        assert_eq!(store.list().await?, expected, "warm replay");
        db.backend()?.clear_derived_store_state().await?;
        let cold = db.get_store_viewer::<ListStore>(ITEMS).await?;
        assert_eq!(cold.list().await?, expected, "cold replay");
    }

    for (peer, original) in [
        (1, original_baseline),
        (1, original_first),
        (0, original_last),
    ] {
        let id = original.id();
        let received = dbs[peer].get_entry(&id).await?;
        assert_eq!(received.id(), id);
        assert_eq!(received.to_dagcbor()?, original.to_dagcbor()?);
        assert!(received.auth().signature.is_some());
        assert!(dbs[peer].verify_entry_signature(&id).await?);
    }
    Ok(())
}

async fn write_fork(db: &Database, clear: bool, patch: List) -> Result<ID> {
    let tx = db.new_transaction().await?;
    let store = ListStore::open(&tx, ITEMS).await?;
    if clear {
        store.replace(List::new()).await?;
    } else {
        store.edit(patch).await?;
    }
    tx.commit().await
}
