use std::collections::HashSet;

use eidetica::{
    Snapshot,
    backend::{BackendImpl, VerificationStatus, database::InMemory},
    constants::SETTINGS,
    entry::{Entry, ID},
};

use super::helpers::test_backend;
use crate::helpers::TestVerify;

const DATA: &str = "data";

/// Enumerate the full main cut using only point reads of immutable entries.
/// This oracle never reads a backend tree/Store traversal or tip index.
async fn assert_store_cut(backend: &dyn BackendImpl, tree: &ID, cut: &Snapshot, phase: &str) {
    let mut pending = cut.tips().to_vec();
    let mut visited = HashSet::new();
    let mut reachable = Vec::new();
    while let Some(id) = pending.pop() {
        if visited.insert(id.clone()) {
            let entry = backend.get(&id).await.unwrap();
            assert!(entry.in_tree(tree), "{phase}: fixture entry in wrong tree");
            pending.extend(entry.parents().unwrap());
            reachable.push(entry);
        }
    }

    for store in [DATA, SETTINGS, "absent"] {
        let mut participants = HashSet::new();
        let mut consumed = HashSet::new();
        for entry in &reachable {
            // An empty parent list still means the named Store is present.
            if let Ok(parents) = entry.subtree_parents(store) {
                participants.insert(entry.id());
                consumed.extend(parents);
            }
        }
        let expected = Snapshot::new(participants.difference(&consumed).cloned().collect());
        assert_eq!(
            backend.store_snapshot_at(tree, store, cut).await.unwrap(),
            expected,
            "{phase}: tree {tree}, Store {store}, main cut {cut:?}"
        );
    }
}

async fn assert_verified_cut(backend: &dyn BackendImpl, tree: &ID, expected: &[ID], phase: &str) {
    let cut = backend.verified_snapshot(tree).await.unwrap();
    assert_eq!(cut, Snapshot::from(expected), "{phase}: verified main cut");
    assert_store_cut(backend, tree, &cut, phase).await;
}

#[tokio::test]
async fn test_store_snapshot_at_matches_full_cut_through_verification_changes() {
    // Raw status mutation is local-only. In service mode test_backend supplies
    // InMemory; this scenario does not claim RPC coverage.
    let backend = test_backend().await;
    let backend = &*backend;
    let walks = || {
        if let Some(memory) = backend.as_any().downcast_ref::<InMemory>() {
            return memory.main_history_read_counts().1;
        }
        #[cfg(any(feature = "sqlite", feature = "postgres"))]
        if let Some(sql) = backend
            .as_any()
            .downcast_ref::<eidetica::backend::database::SqlxBackend>()
        {
            return sql.main_ancestry_walks();
        }
        unreachable!("unexpected backend")
    };
    let root = Entry::root_builder()
        .set_subtree_data(DATA, b"first tree")
        .set_subtree_data(SETTINGS, b"initial settings")
        .build()
        .unwrap();
    let tree = root.id();
    let root_cut = Snapshot::from([tree.clone()]);
    let other_root = Entry::root_builder()
        .set_subtree_data(DATA, b"second tree")
        .build()
        .unwrap();
    let other_tree = other_root.id();
    let other_cut = Snapshot::from([other_tree.clone()]);

    let left = Entry::builder(tree.clone())
        .add_parent(tree.clone())
        .set_height(1)
        .set_subtree_data(DATA, b"left")
        .add_subtree_parent(DATA, tree.clone())
        .build()
        .unwrap();
    let right = Entry::builder(tree.clone())
        .add_parent(tree.clone())
        .set_height(1)
        .set_subtree_data(DATA, b"right")
        .add_subtree_parent(DATA, tree.clone())
        .set_subtree_data(SETTINGS, b"right settings")
        .add_subtree_parent(SETTINGS, tree.clone())
        .build()
        .unwrap();
    let left_id = left.id();
    let right_id = right.id();
    let siblings = Snapshot::from([left_id.clone(), right_id.clone()]);

    // The join observes both siblings but consumes only left (plus its
    // redundant ancestor) in DATA. Having no payload doesn't exempt it from
    // either participating or consuming. It does not participate in SETTINGS.
    let join = Entry::builder(tree.clone())
        .set_parents(vec![tree.clone(), left_id.clone(), right_id.clone()])
        .set_height(2)
        .set_subtree_parents(DATA, vec![tree.clone(), left_id.clone()])
        .build()
        .unwrap();
    assert!(join.in_subtree(DATA) && join.data(DATA).is_err());
    let join_id = join.id();
    let join_cut = Snapshot::from([join_id.clone()]);

    backend.put_verified(root).await.unwrap();
    backend.put_verified(other_root).await.unwrap();
    assert_verified_cut(backend, &tree, root_cut.tips(), "genesis").await;
    assert_verified_cut(backend, &other_tree, other_cut.tips(), "second genesis").await;

    backend.put(join.clone()).await.unwrap();
    backend.put(join.clone()).await.unwrap();
    assert!(
        backend
            .update_verification_status(&join_id, VerificationStatus::Verified)
            .await
            .is_err(),
        "an out-of-order join cannot be promoted before its missing parents"
    );
    assert_verified_cut(backend, &tree, root_cut.tips(), "join pending").await;

    backend.put_verified(right).await.unwrap();
    backend.put(left).await.unwrap();
    let right_cut = Snapshot::from([right_id.clone()]);
    assert_verified_cut(backend, &tree, right_cut.tips(), "left still pending").await;
    assert_eq!(backend.snapshot(&tree).await.unwrap(), join_cut);
    assert_store_cut(
        backend,
        &tree,
        &join_cut,
        "complete raw cut before promotion",
    )
    .await;

    backend
        .update_verification_status(&left_id, VerificationStatus::Verified)
        .await
        .unwrap();
    assert_verified_cut(backend, &tree, siblings.tips(), "both siblings verified").await;
    let before = walks();
    assert_store_cut(backend, &tree, &right_cut, "proper subset of siblings").await;
    assert_eq!(
        walks(),
        before,
        "the old Verified cut was warm while raw join was pending"
    );
    backend.put_verified(join).await.unwrap();
    assert_verified_cut(backend, &tree, join_cut.tips(), "join verified").await;
    let repair = backend.repair_verification(&tree).await.unwrap();
    assert_eq!(repair.demoted, 0);
    assert_verified_cut(backend, &tree, join_cut.tips(), "explicit repair").await;

    for (label, cut) in [
        ("old root", root_cut),
        ("left subset", Snapshot::from([left_id.clone()])),
        ("right subset", right_cut.clone()),
        ("old sibling frontier", siblings.clone()),
        (
            "redundant main cut",
            Snapshot::from([tree.clone(), join_id.clone()]),
        ),
    ] {
        assert_store_cut(backend, &tree, &cut, label).await;
    }

    backend
        .update_verification_status(&left_id, VerificationStatus::Unverified)
        .await
        .unwrap();
    assert_verified_cut(backend, &tree, right_cut.tips(), "join demoted with left").await;
    assert_store_cut(
        backend,
        &tree,
        &join_cut,
        "explicit join cut after demotion",
    )
    .await;
    assert_verified_cut(
        backend,
        &other_tree,
        other_cut.tips(),
        "other tree unaffected",
    )
    .await;

    // The last Verified consumer disappears, but both raw children remain.
    backend
        .update_verification_status(&right_id, VerificationStatus::Failed)
        .await
        .unwrap();
    let before = walks();
    assert_store_cut(backend, &tree, &right_cut, "old right cut after failure").await;
    assert!(walks() > before, "a failed cut needs full traversal");
    assert_verified_cut(
        backend,
        &tree,
        std::slice::from_ref(&tree),
        "consumed Store tips restored",
    )
    .await;
    backend.reset_local_verification().await.unwrap();
    assert_verified_cut(backend, &tree, &[], "trust reset").await;
    assert_verified_cut(backend, &other_tree, &[], "trust reset in second tree").await;
    assert_store_cut(backend, &tree, &join_cut, "explicit join cut after reset").await;
    assert_store_cut(
        backend,
        &other_tree,
        &other_cut,
        "second tree raw cut after reset",
    )
    .await;

    let promote = |id| backend.update_verification_status(id, VerificationStatus::Verified);
    promote(&tree).await.unwrap();
    assert_verified_cut(
        backend,
        &tree,
        std::slice::from_ref(&tree),
        "root reverified",
    )
    .await;
    tokio::try_join!(promote(&left_id), promote(&right_id)).unwrap();
    assert_verified_cut(backend, &tree, siblings.tips(), "concurrent siblings").await;
    promote(&join_id).await.unwrap();
    assert_verified_cut(backend, &tree, join_cut.tips(), "join reverified").await;
}

#[tokio::test]
async fn test_store_snapshot_at_promotes_entry_with_repeated_store_name() {
    let backend = test_backend().await;
    let root = Entry::root_builder()
        .set_subtree_data(DATA, b"root")
        .build()
        .unwrap();
    let tree = root.id();
    backend.put_verified(root).await.unwrap();

    let child = Entry::builder(tree.clone())
        .add_parent(tree.clone())
        .set_height(1)
        .set_subtree_data(DATA, b"child")
        .add_subtree_parent(DATA, tree.clone())
        .set_subtree_data(SETTINGS, b"settings")
        .build()
        .unwrap();
    // The builder emits one node per Store, but the wire Entry holds a list.
    let mut wire = serde_json::to_value(&child).unwrap();
    let stores = wire["subtrees"].as_array_mut().unwrap();
    stores.insert(0, stores[1].clone());
    let child: Entry = serde_json::from_value(wire).unwrap();
    assert_eq!(child.subtrees(), [DATA, SETTINGS, DATA]);
    child
        .validate()
        .expect("repeated Store fixture must validate");

    let tips = [child.id()];
    backend.put_verified(child).await.unwrap();
    assert_verified_cut(&*backend, &tree, &tips, "after promotion").await;

    let repair = backend.repair_verification(&tree).await.unwrap();
    assert_eq!(repair.demoted, 0);
    assert_verified_cut(&*backend, &tree, &tips, "after repair").await;
}
