//! Retained verified tips and ancestor-closed status tests.
//!
//! The default read view (`verified_snapshot`) must equal a cold full
//! rebuild after every insertion and promotion order, on every backend.
//! `Database::snapshot()` must serve the settled state without rescanning
//! history; service selected reads and watches inherit the retained path.

use std::{
    any::Any,
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use eidetica::{
    Error, Instance, NewAccount, Snapshot,
    backend::{
        BackendError, BackendImpl, InstanceMetadata, InstanceSecrets, RecordMutations, RecordPage,
        RecordRange, RecordView, SplitBackend, StagingToken, StoreStateRequest, VerificationStatus,
        database::InMemory,
    },
    crdt::Doc,
    entry::{Entry, ID},
    store::DocStore,
};

use super::helpers::test_backend;
use crate::helpers::{TestVerify, create_account};

/// Promote each entry to `Verified`, in order.
async fn promote(backend: &dyn BackendImpl, ids: &[ID]) {
    for id in ids {
        backend
            .update_verification_status(id, VerificationStatus::Verified)
            .await
            .unwrap();
    }
}

/// Independent read-only reconstruction: repeated closure expansion, not the
/// production Kahn repair. Never mutates labels/tips before comparing them.
async fn oracle(backend: &dyn BackendImpl, tree: &ID) -> Snapshot {
    let entries = backend.get_tree(tree).await.unwrap();
    let mut verified = HashSet::new();
    for entry in &entries {
        if backend.get_verification_status(&entry.id()).await.unwrap()
            == VerificationStatus::Verified
        {
            verified.insert(entry.id());
        }
    }
    let mut accepted = HashSet::new();
    loop {
        let before = accepted.len();
        for entry in &entries {
            if entry.in_tree(tree)
                && verified.contains(&entry.id())
                && entry
                    .parents()
                    .unwrap()
                    .iter()
                    .all(|id| accepted.contains(id))
            {
                accepted.insert(entry.id());
            }
        }
        if before == accepted.len() {
            break;
        }
    }
    // All persisted Verified labels, not just selected tips, must be closed.
    assert_eq!(
        verified, accepted,
        "Verified labels must have complete Verified ancestry"
    );
    let mut tips = accepted.clone();
    for entry in &entries {
        if accepted.contains(&entry.id()) {
            for parent in entry.parents().unwrap() {
                tips.remove(&parent);
            }
        }
    }
    Snapshot::new(tips.into_iter().collect())
}

/// Assert the retained frontier equals `expected` AND a cold full rebuild —
/// the incremental promotion path must match the oracle after every order.
async fn assert_verified(backend: &dyn BackendImpl, tree: &ID, expected: &[ID]) {
    let retained = backend.verified_snapshot(tree).await.unwrap();
    assert_eq!(
        retained.tips().iter().collect::<HashSet<_>>(),
        expected.iter().collect::<HashSet<_>>(),
        "retained verified frontier mismatch"
    );
    let rebuilt = oracle(backend, tree).await;
    assert_eq!(
        retained, rebuilt,
        "incremental verified state must equal a cold full rebuild"
    );
}

/// Assert only the retained frontier (no rebuild): for intermediate steps
/// where the rebuild comparison happens at the end.
async fn assert_retained(backend: &dyn BackendImpl, tree: &ID, expected: &[ID]) {
    let retained = backend.verified_snapshot(tree).await.unwrap();
    assert_eq!(
        retained.tips().iter().collect::<HashSet<_>>(),
        expected.iter().collect::<HashSet<_>>(),
        "retained verified frontier mismatch"
    );
}

fn root_entry() -> Entry {
    Entry::root_builder().build().expect("root builds")
}

/// Build a child entry with distinguishing content and an explicit height.
///
/// `tag` must be unique per entry within a tree: entries are
/// content-addressed, so two children with identical parents and payloads
/// would be the *same* entry. `height` mirrors what the commit path assigns
/// (one above the highest parent).
fn child_entry(tree: &ID, parents: &[ID], tag: &str, height: u64) -> Entry {
    let mut builder = Entry::builder(tree.clone()).set_height(height);
    for p in parents {
        builder = builder.add_parent(p.clone());
    }
    builder
        .set_subtree_data("test", tag.as_bytes())
        .build()
        .expect("child builds")
}

#[tokio::test]
async fn verified_snapshot_empty_until_root_verified() {
    let backend = test_backend().await;
    let root = root_entry();
    let root_id = root.id();
    backend.put(root).await.unwrap();

    assert_retained(&*backend, &root_id, &[]).await;
    backend
        .update_verification_status(&root_id, VerificationStatus::Verified)
        .await
        .unwrap();
    assert_verified(&*backend, &root_id, std::slice::from_ref(&root_id)).await;
}

#[tokio::test]
async fn bounded_verified_snapshot_counts_only_verified_tips() {
    let primary = test_backend().await;
    let root = root_entry();
    let tree = root.id();
    primary.put(root).await.unwrap();
    let split = SplitBackend::new(primary, Box::new(InMemory::new()));
    let backends = [split.primary(), &split as &dyn BackendImpl];
    for backend in backends {
        assert_eq!(
            backend.verified_snapshot_bounded(&tree, 0).await.unwrap(),
            Snapshot::EMPTY
        );
    }

    let parents = std::slice::from_ref(&tree);
    let a = child_entry(&tree, parents, "a", 1);
    let b = child_entry(&tree, parents, "b", 1);
    let unverified = child_entry(&tree, parents, "unverified", 1);
    let expected = Snapshot::new(vec![a.id(), b.id()]);
    let raw = Snapshot::new(vec![a.id(), b.id(), unverified.id()]);
    promote(&split, parents).await;
    split.primary().put_verified(a).await.unwrap();
    split.primary().put_verified(b).await.unwrap();
    split.put(unverified).await.unwrap();
    assert_eq!(split.snapshot(&tree).await.unwrap(), raw);

    for backend in backends {
        for cap in [2, usize::MAX] {
            assert_eq!(
                backend.verified_snapshot_bounded(&tree, cap).await.unwrap(),
                expected
            );
        }
        for cap in [0, 1] {
            assert!(matches!(
                backend.verified_snapshot_bounded(&tree, cap).await,
                Err(Error::Backend(err))
                    if matches!(*err, BackendError::VerifiedFrontierTooLarge { max_tips } if max_tips == cap)
            ));
        }
    }
}

#[tokio::test]
async fn bounded_verified_store_boundary_caps_each_frontier() {
    let split = SplitBackend::new(test_backend().await, Box::new(InMemory::new()));
    let backends = [split.primary(), &split as &dyn BackendImpl];
    let root = root_entry();
    let tree = root.id();
    assert_store_boundary(&backends, &tree, "test", 0, 0, None).await;
    split.primary().put(root).await.unwrap();

    let a = child_entry(&tree, std::slice::from_ref(&tree), "a", 1);
    let b = child_entry(&tree, std::slice::from_ref(&tree), "b", 1);
    let fork = [a.id(), b.id()];
    split.primary().put(a).await.unwrap();
    split.primary().put(b).await.unwrap();

    // Only the raw main frontier is oversized; no verified state or named Store.
    assert_store_boundary_overflow(&backends, &tree, "missing", 1).await;
    assert_store_boundary(&backends, &tree, "test", 4, 4, None).await;

    promote(&split, std::slice::from_ref(&tree)).await;
    promote(&split, &fork).await;
    let store_tips = Snapshot::from(fork.clone());
    let expected = Some((store_tips.clone(), store_tips.clone()));
    assert_store_boundary_overflow(&backends, &tree, "test", 5).await;
    assert_store_boundary(&backends, &tree, "test", 6, 6, expected.clone()).await;
    assert_store_boundary(&backends, &tree, "test", usize::MAX, 6, expected).await;
    assert_store_boundary(&backends, &tree, "missing", 4, 4, None).await;

    let join = Entry::builder(tree.clone())
        .add_parent(fork[0].clone())
        .add_parent(fork[1].clone())
        .set_height(2)
        .build()
        .unwrap();
    let joined = join.id();
    split.primary().put(join).await.unwrap();
    // The unverified join narrows raw main only. Verified main still overflows.
    assert_store_boundary_overflow(&backends, &tree, "missing", 1).await;
    assert_store_boundary(&backends, &tree, "test", 5, 5, None).await;

    promote(&split, std::slice::from_ref(&joined)).await;
    // Both main frontiers now fit; the Store still has its two unconsumed tips.
    assert_store_boundary_overflow(&backends, &tree, "test", 3).await;
    assert_store_boundary_overflow(&backends, &tree, "test", 0).await;
    let expected = Some((Snapshot::from([joined.clone()]), store_tips));
    assert_store_boundary(&backends, &tree, "test", 4, 4, expected).await;
    assert_store_boundary(&backends, &tree, "missing", 2, 2, None).await;
    assert_store_boundary(&backends, &joined, "test", 0, 0, None).await;

    let pending = child_entry(&tree, &[joined], "pending", 3);
    split.primary().put(pending).await.unwrap();
    // The main frontiers have equal widths but different IDs. The pending
    // write adds a third raw Store tip, so even the miss costs 1 + 1 + 3.
    for backend in backends {
        let mut remaining = 6;
        assert_eq!(
            backend
                .try_verified_store_boundary_budgeted(&tree, "test", &mut remaining)
                .await
                .unwrap(),
            None
        );
        assert_eq!(remaining, 1);
        assert!(matches!(
            backend.try_verified_store_boundary_budgeted(&tree, "test", &mut remaining).await,
            Err(Error::Backend(err))
                if matches!(*err, BackendError::VerifiedFrontierTooLarge { max_tips: 1 })
        ));
    }
}

async fn assert_store_boundary(
    backends: &[&dyn BackendImpl],
    tree: &ID,
    store: &str,
    cap: usize,
    debited: usize,
    expected: Option<(Snapshot, Snapshot)>,
) {
    for backend in backends {
        let mut remaining = cap;
        assert_eq!(
            backend
                .try_verified_store_boundary_budgeted(tree, store, &mut remaining)
                .await
                .unwrap(),
            expected
        );
        assert_eq!(remaining, cap - debited, "{store} frontier debit");
        assert_eq!(
            backend
                .try_verified_store_boundary(tree, store)
                .await
                .unwrap(),
            expected
        );
    }
}

async fn assert_store_boundary_overflow(
    backends: &[&dyn BackendImpl],
    tree: &ID,
    store: &str,
    cap: usize,
) {
    for backend in backends {
        let mut remaining = cap;
        assert!(matches!(
            backend.try_verified_store_boundary_budgeted(tree, store, &mut remaining).await,
            Err(Error::Backend(err))
                if matches!(*err, BackendError::VerifiedFrontierTooLarge { max_tips } if max_tips == cap)
        ));
    }
}

#[tokio::test]
async fn linear_chain_in_order_promotion() {
    let backend = test_backend().await;
    let root = root_entry();
    let root_id = root.id();
    backend.put(root).await.unwrap();
    let a = child_entry(&root_id, std::slice::from_ref(&root_id), "a", 1);
    let a_id = a.id();
    backend.put(a).await.unwrap();
    let b = child_entry(&root_id, std::slice::from_ref(&a_id), "b", 2);
    let b_id = b.id();
    backend.put(b).await.unwrap();

    promote(&*backend, std::slice::from_ref(&root_id)).await;
    assert_verified(&*backend, &root_id, std::slice::from_ref(&root_id)).await;
    promote(&*backend, std::slice::from_ref(&a_id)).await;
    assert_verified(&*backend, &root_id, std::slice::from_ref(&a_id)).await;
    promote(&*backend, std::slice::from_ref(&b_id)).await;
    assert_verified(&*backend, &root_id, std::slice::from_ref(&b_id)).await;
}

#[tokio::test]
async fn child_before_parent_storage() {
    let backend = test_backend().await;
    let root = root_entry();
    let root_id = root.id();
    backend.put(root).await.unwrap();
    let a = child_entry(&root_id, std::slice::from_ref(&root_id), "a", 1);
    let a_id = a.id();
    let b = child_entry(&root_id, std::slice::from_ref(&a_id), "b", 2);
    let b_id = b.id();
    // Store the child before its parent, as sync ingest routinely does.
    backend.put(b).await.unwrap();
    backend.put(a).await.unwrap();

    promote(&*backend, &[root_id.clone(), a_id.clone(), b_id.clone()]).await;
    assert_verified(&*backend, &root_id, std::slice::from_ref(&b_id)).await;
}

#[tokio::test]
async fn child_before_parent_promotion() {
    let backend = test_backend().await;
    let root = root_entry();
    let root_id = root.id();
    backend.put(root).await.unwrap();
    let a = child_entry(&root_id, std::slice::from_ref(&root_id), "a", 1);
    let a_id = a.id();
    backend.put(a).await.unwrap();
    let b = child_entry(&root_id, std::slice::from_ref(&a_id), "b", 2);
    let b_id = b.id();
    backend.put(b).await.unwrap();

    for id in [&b_id, &a_id] {
        assert!(
            backend
                .update_verification_status(id, VerificationStatus::Verified)
                .await
                .is_err()
        );
        assert_eq!(
            backend.get_verification_status(id).await.unwrap(),
            VerificationStatus::Unverified
        );
    }
    assert_verified(&*backend, &root_id, &[]).await;
    promote(&*backend, std::slice::from_ref(&root_id)).await;
    assert_verified(&*backend, &root_id, std::slice::from_ref(&root_id)).await;
    // Only validator retries may promote the descendants, in causal order.
    promote(&*backend, &[a_id, b_id.clone()]).await;
    assert_verified(&*backend, &root_id, &[b_id]).await;
}

#[tokio::test]
async fn diamond_converges_regardless_of_promotion_order() {
    for order in [0u8, 1u8] {
        let backend = test_backend().await;
        let root = root_entry();
        let root_id = root.id();
        backend.put(root).await.unwrap();
        let left = child_entry(&root_id, std::slice::from_ref(&root_id), "left", 1);
        let left_id = left.id();
        backend.put(left).await.unwrap();
        let right = child_entry(&root_id, std::slice::from_ref(&root_id), "right", 1);
        let right_id = right.id();
        backend.put(right).await.unwrap();
        let merge = child_entry(&root_id, &[left_id.clone(), right_id.clone()], "merge", 2);
        let merge_id = merge.id();
        backend.put(merge).await.unwrap();

        if order == 0 {
            promote(
                &*backend,
                &[
                    root_id.clone(),
                    left_id.clone(),
                    right_id.clone(),
                    merge_id.clone(),
                ],
            )
            .await;
        } else {
            assert!(
                backend
                    .update_verification_status(&merge_id, VerificationStatus::Verified)
                    .await
                    .is_err()
            );
            promote(
                &*backend,
                &[
                    root_id.clone(),
                    right_id.clone(),
                    left_id.clone(),
                    merge_id.clone(),
                ],
            )
            .await;
        }
        assert_verified(&*backend, &root_id, std::slice::from_ref(&merge_id)).await;
    }
}

#[tokio::test]
async fn multi_tip_fork_keeps_both_frontier_tips() {
    let backend = test_backend().await;
    let root = root_entry();
    let root_id = root.id();
    backend.put(root).await.unwrap();
    let a = child_entry(&root_id, std::slice::from_ref(&root_id), "a", 1);
    let a_id = a.id();
    backend.put(a).await.unwrap();
    let b = child_entry(&root_id, std::slice::from_ref(&root_id), "b", 1);
    let b_id = b.id();
    backend.put(b).await.unwrap();

    promote(&*backend, &[root_id.clone(), a_id.clone(), b_id.clone()]).await;
    assert_verified(&*backend, &root_id, &[a_id.clone(), b_id.clone()]).await;
}

#[tokio::test]
async fn failed_ancestor_blocks_verified_descendant() {
    let backend = test_backend().await;
    let root = root_entry();
    let root_id = root.id();
    backend.put(root).await.unwrap();
    let bad = child_entry(&root_id, std::slice::from_ref(&root_id), "bad", 1);
    let bad_id = bad.id();
    backend.put(bad).await.unwrap();
    let grandchild = child_entry(&root_id, std::slice::from_ref(&bad_id), "grandchild", 2);
    let grandchild_id = grandchild.id();
    backend.put(grandchild).await.unwrap();

    promote(&*backend, std::slice::from_ref(&root_id)).await;
    backend
        .update_verification_status(&bad_id, VerificationStatus::Failed)
        .await
        .unwrap();
    assert!(
        backend
            .update_verification_status(&grandchild_id, VerificationStatus::Verified)
            .await
            .is_err()
    );
    assert_verified(&*backend, &root_id, std::slice::from_ref(&root_id)).await;
}

#[tokio::test]
async fn failed_tip_drops_out_of_frontier() {
    let backend = test_backend().await;
    let root = root_entry();
    let root_id = root.id();
    backend.put_verified(root).await.unwrap();
    let a = child_entry(&root_id, std::slice::from_ref(&root_id), "a", 1);
    let a_id = a.id();
    backend.put_verified(a).await.unwrap();
    assert_verified(&*backend, &root_id, std::slice::from_ref(&a_id)).await;

    let b = child_entry(&root_id, std::slice::from_ref(&a_id), "b", 2);
    let b_id = b.id();
    backend.put(b).await.unwrap();
    backend
        .update_verification_status(&b_id, VerificationStatus::Failed)
        .await
        .unwrap();
    assert_verified(&*backend, &root_id, std::slice::from_ref(&a_id)).await;
}

#[tokio::test]
async fn idempotent_promotion_is_harmless() {
    let backend = test_backend().await;
    let root = root_entry();
    let root_id = root.id();
    backend.put(root).await.unwrap();
    promote(&*backend, std::slice::from_ref(&root_id)).await;
    promote(&*backend, std::slice::from_ref(&root_id)).await;
    assert_verified(&*backend, &root_id, std::slice::from_ref(&root_id)).await;
}

#[tokio::test]
async fn unverified_insertion_advances_raw_only() {
    let backend = test_backend().await;
    let root = root_entry();
    let root_id = root.id();
    backend.put_verified(root).await.unwrap();
    let a = child_entry(&root_id, std::slice::from_ref(&root_id), "a", 1);
    let a_id = a.id();
    backend.put_verified(a).await.unwrap();
    assert_verified(&*backend, &root_id, std::slice::from_ref(&a_id)).await;

    // A new Unverified insertion moves the raw frontier but must not move
    // (or invalidate) the retained verified frontier.
    let b = child_entry(&root_id, std::slice::from_ref(&a_id), "b", 2);
    let b_id = b.id();
    backend.put(b).await.unwrap();
    assert_retained(&*backend, &root_id, std::slice::from_ref(&a_id)).await;
    let raw = backend.snapshot(&root_id).await.unwrap();
    assert_eq!(raw.tips(), &[b_id]);
}

#[tokio::test]
async fn demotion_rebuilds_and_repromotion_recovers() {
    let backend = test_backend().await;
    let root = root_entry();
    let root_id = root.id();
    backend.put_verified(root).await.unwrap();
    let a = child_entry(&root_id, std::slice::from_ref(&root_id), "a", 1);
    let a_id = a.id();
    backend.put_verified(a).await.unwrap();
    let b = child_entry(&root_id, std::slice::from_ref(&a_id), "b", 2);
    let b_id = b.id();
    backend.put_verified(b).await.unwrap();
    assert_verified(&*backend, &root_id, std::slice::from_ref(&b_id)).await;

    // Demoting out of Verified funnels into the expensive per-tree rebuild.
    backend
        .update_verification_status(&a_id, VerificationStatus::Unverified)
        .await
        .unwrap();
    assert_verified(&*backend, &root_id, std::slice::from_ref(&root_id)).await;

    assert_eq!(
        backend.get_verification_status(&b_id).await.unwrap(),
        VerificationStatus::Unverified
    );
    promote(&*backend, std::slice::from_ref(&a_id)).await;
    assert_verified(&*backend, &root_id, std::slice::from_ref(&a_id)).await;
    promote(&*backend, std::slice::from_ref(&b_id)).await;
    assert_verified(&*backend, &root_id, std::slice::from_ref(&b_id)).await;
}

/// Build `root ← a ← b` plus a fork `root ← c`, all promoted to Verified.
async fn verified_fork(backend: &dyn BackendImpl) -> (ID, ID, ID, ID) {
    let root = root_entry();
    let root_id = root.id();
    backend.put_verified(root).await.unwrap();
    let a = child_entry(&root_id, std::slice::from_ref(&root_id), "a", 1);
    let a_id = a.id();
    backend.put_verified(a).await.unwrap();
    let b = child_entry(&root_id, std::slice::from_ref(&a_id), "b", 2);
    let b_id = b.id();
    backend.put_verified(b).await.unwrap();
    let c = child_entry(&root_id, std::slice::from_ref(&root_id), "c", 1);
    let c_id = c.id();
    backend.put_verified(c).await.unwrap();
    assert_verified(backend, &root_id, &[b_id.clone(), c_id.clone()]).await;
    (root_id, a_id, b_id, c_id)
}

/// The offline trust reset clears the retained frontier atomically with the
/// status reset (a stale retained frontier would keep serving tips nothing
/// vouches for), and re-verification then rebuilds it incrementally: valid
/// ancestors become visible while a dependent suffix is still excluded.
#[tokio::test]
async fn trust_reset_clears_retained_frontier_and_reverify_recovers() {
    let backend = test_backend().await;
    let (root_id, a_id, b_id, c_id) = verified_fork(&*backend).await;

    backend.reset_local_verification().await.unwrap();
    // Retained state first (no rebuild masking a stale frontier), then oracle.
    assert_retained(&*backend, &root_id, &[]).await;
    assert_verified(&*backend, &root_id, &[]).await;

    // Re-verify a prefix; `b` stays Unverified and `c` fails.
    promote(&*backend, &[root_id.clone(), a_id.clone()]).await;
    backend
        .update_verification_status(&c_id, VerificationStatus::Failed)
        .await
        .unwrap();
    assert_retained(&*backend, &root_id, std::slice::from_ref(&a_id)).await;
    assert_verified(&*backend, &root_id, std::slice::from_ref(&a_id)).await;

    promote(&*backend, std::slice::from_ref(&b_id)).await;
    assert_verified(&*backend, &root_id, std::slice::from_ref(&b_id)).await;
}

/// SQLite: a reset frontier stays cleared across reopen (the durable rows
/// were deleted in the reset transaction), and re-verification after reopen
/// publishes durably again.
#[cfg(feature = "sqlite")]
#[tokio::test]
async fn sqlite_trust_reset_frontier_survives_reopen() {
    use eidetica::backend::database::Sqlite;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("eidetica.db");
    let backend = Sqlite::open(&path).await.unwrap();
    let (root_id, a_id, _b_id, _c_id) = verified_fork(&backend).await;
    backend.reset_local_verification().await.unwrap();
    drop(backend);

    let reopened = Sqlite::open(&path).await.unwrap();
    assert_retained(&reopened, &root_id, &[]).await;
    promote(&reopened, &[root_id.clone(), a_id.clone()]).await;
    drop(reopened);

    let reopened = Sqlite::open(&path).await.unwrap();
    assert_retained(&reopened, &root_id, std::slice::from_ref(&a_id)).await;
    assert_verified(&reopened, &root_id, std::slice::from_ref(&a_id)).await;
}

/// InMemory file persistence: a saved reset does not resurrect the retained
/// frontier on load, and re-verification after load persists again.
#[tokio::test]
#[cfg_attr(miri, ignore)] // file I/O not available with Miri isolation enabled
async fn in_memory_trust_reset_frontier_survives_save_load() {
    use eidetica::backend::database::InMemory;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("eidetica.json");
    let backend = InMemory::new();
    let (root_id, a_id, _b_id, _c_id) = verified_fork(&backend).await;
    backend.reset_local_verification().await.unwrap();
    backend.save_to_file(&path).unwrap();

    let loaded = InMemory::try_load_from_file(&path).await.unwrap().unwrap();
    assert_retained(&loaded, &root_id, &[]).await;
    promote(&loaded, &[root_id.clone(), a_id.clone()]).await;
    loaded.save_to_file(&path).unwrap();

    let reopened = InMemory::try_load_from_file(&path).await.unwrap().unwrap();
    assert_retained(&reopened, &root_id, std::slice::from_ref(&a_id)).await;
    assert_verified(&reopened, &root_id, std::slice::from_ref(&a_id)).await;
}

/// Deterministic PRNG (LCG) — no extra dev-dependency for property coverage.
struct Lcg(u64);

impl Lcg {
    fn below(&mut self, bound: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        ((self.0 >> 33) as usize) % bound
    }
}

#[tokio::test]
async fn shuffled_orders_equal_cold_rebuild() {
    let backend = test_backend().await;
    let mut rng = Lcg(0x5EED_C0DE_1234_5678);

    // Random DAG: entry i takes 1-2 distinct parents from earlier entries.
    let root = root_entry();
    let root_id = root.id();
    let mut ids = vec![root_id.clone()];
    let mut entries = vec![root];
    let mut heights = vec![0u64];
    for i in 1..40 {
        // Never ask for more distinct parents than exist yet.
        let parent_count = 1 + rng.below(ids.len().min(2));
        let mut parents = Vec::new();
        let mut parent_heights = Vec::new();
        while parents.len() < parent_count {
            let k = rng.below(ids.len());
            let p = ids[k].clone();
            if !parents.contains(&p) {
                parents.push(p);
                parent_heights.push(heights[k]);
            }
        }
        let height = parent_heights.into_iter().max().unwrap_or(0) + 1;
        let entry = child_entry(&root_id, &parents, &format!("entry-{i}"), height);
        ids.push(entry.id());
        heights.push(height);
        entries.push(entry);
    }

    // Random storage order (child-before-parent included).
    let mut stored: Vec<usize> = (0..entries.len()).collect();
    for i in (1..stored.len()).rev() {
        let j = rng.below(i + 1);
        stored.swap(i, j);
    }
    for &i in &stored {
        backend.put(entries[i].clone()).await.unwrap();
    }

    // Random promotion order; a fixed pseudo-random subset Fails instead.
    let mut order: Vec<usize> = (0..ids.len()).collect();
    for i in (1..order.len()).rev() {
        let j = rng.below(i + 1);
        order.swap(i, j);
    }
    let failed: HashSet<usize> = order.iter().step_by(7).copied().collect();
    for &i in &order {
        let status = if failed.contains(&i) {
            VerificationStatus::Failed
        } else {
            VerificationStatus::Verified
        };
        let eligible = status != VerificationStatus::Verified || {
            let mut all_verified = true;
            for parent in entries[i].parents().unwrap() {
                all_verified &= backend.get_verification_status(&parent).await.unwrap()
                    == VerificationStatus::Verified;
            }
            all_verified
        };
        let result = backend.update_verification_status(&ids[i], status).await;
        assert_eq!(result.is_ok(), eligible);
        if !eligible {
            assert_eq!(
                backend.get_verification_status(&ids[i]).await.unwrap(),
                VerificationStatus::Unverified
            );
        }
        let retained = backend.verified_snapshot(&root_id).await.unwrap();
        let rebuilt = oracle(&*backend, &root_id).await;
        assert_eq!(
            retained, rebuilt,
            "incremental diverged from cold rebuild after promoting entry {i}"
        );
    }
}

/// Shared hot-path counters. Held behind an `Arc` so the test keeps
/// observing them after the `Instance` takes ownership of the engine.
#[derive(Default)]
struct HotPathCounters {
    get_tree_calls: AtomicUsize,
    status_calls: AtomicUsize,
}

impl HotPathCounters {
    fn counts(&self) -> (usize, usize) {
        (
            self.get_tree_calls.load(Ordering::Relaxed),
            self.status_calls.load(Ordering::Relaxed),
        )
    }

    fn reset(&self) {
        self.get_tree_calls.store(0, Ordering::Relaxed);
        self.status_calls.store(0, Ordering::Relaxed);
    }
}

/// Backend wrapper counting full-tree loads and per-entry status reads —
/// the two operations the settled hot path must never perform.
struct Counting {
    inner: Box<dyn BackendImpl>,
    counters: Arc<HotPathCounters>,
}

#[async_trait::async_trait]
impl BackendImpl for Counting {
    async fn local_account_record(&self, name: &str) -> eidetica::Result<Option<Vec<u8>>> {
        self.inner.local_account_record(name).await
    }
    async fn local_account_names(&self) -> eidetica::Result<Vec<String>> {
        self.inner.local_account_names().await
    }
    async fn compare_exchange_local_account_record(
        &self,
        name: &str,
        expected: Option<&[u8]>,
        replacement: &[u8],
    ) -> eidetica::Result<bool> {
        self.inner
            .compare_exchange_local_account_record(name, expected, replacement)
            .await
    }

    async fn get(&self, id: &ID) -> eidetica::Result<Entry> {
        self.inner.get(id).await
    }

    async fn get_verification_status(&self, id: &ID) -> eidetica::Result<VerificationStatus> {
        self.counters.status_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.get_verification_status(id).await
    }

    async fn put(&self, entry: Entry) -> eidetica::Result<()> {
        self.inner.put(entry).await
    }

    async fn update_verification_status(
        &self,
        id: &ID,
        verification_status: VerificationStatus,
    ) -> eidetica::Result<()> {
        self.inner
            .update_verification_status(id, verification_status)
            .await
    }

    async fn get_entries_by_verification_status(
        &self,
        status: VerificationStatus,
    ) -> eidetica::Result<Vec<ID>> {
        self.inner.get_entries_by_verification_status(status).await
    }

    async fn snapshot(&self, tree: &ID) -> eidetica::Result<Snapshot> {
        self.inner.snapshot(tree).await
    }

    async fn non_failed_snapshot(&self, tree: &ID) -> eidetica::Result<Snapshot> {
        self.inner.non_failed_snapshot(tree).await
    }

    async fn verified_snapshot(&self, tree: &ID) -> eidetica::Result<Snapshot> {
        self.inner.verified_snapshot(tree).await
    }

    async fn repair_verification(
        &self,
        tree: &ID,
    ) -> eidetica::Result<eidetica::backend::VerificationRepair> {
        self.inner.repair_verification(tree).await
    }

    async fn store_snapshot(&self, tree: &ID, store: &str) -> eidetica::Result<Snapshot> {
        self.inner.store_snapshot(tree, store).await
    }

    async fn store_snapshot_at(
        &self,
        tree: &ID,
        store: &str,
        main_snapshot: &Snapshot,
    ) -> eidetica::Result<Snapshot> {
        self.inner
            .store_snapshot_at(tree, store, main_snapshot)
            .await
    }

    async fn all_roots(&self) -> eidetica::Result<Vec<ID>> {
        self.inner.all_roots().await
    }

    async fn find_merge_base(
        &self,
        tree: &ID,
        store: &str,
        entry_ids: &[ID],
    ) -> eidetica::Result<Option<ID>> {
        self.inner.find_merge_base(tree, store, entry_ids).await
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    async fn get_tree(&self, tree: &ID) -> eidetica::Result<Vec<Entry>> {
        self.counters.get_tree_calls.fetch_add(1, Ordering::Relaxed);
        self.inner.get_tree(tree).await
    }

    async fn get_store(&self, tree: &ID, store: &str) -> eidetica::Result<Vec<Entry>> {
        self.inner.get_store(tree, store).await
    }

    async fn get_tree_from_tips(&self, tree: &ID, tips: &[ID]) -> eidetica::Result<Vec<Entry>> {
        self.inner.get_tree_from_tips(tree, tips).await
    }

    async fn store_at(
        &self,
        tree: &ID,
        store: &str,
        snapshot: &Snapshot,
    ) -> eidetica::Result<Vec<Entry>> {
        self.inner.store_at(tree, store, snapshot).await
    }

    async fn get_sorted_store_parents(
        &self,
        tree_id: &ID,
        entry_id: &ID,
        store: &str,
    ) -> eidetica::Result<Vec<ID>> {
        self.inner
            .get_sorted_store_parents(tree_id, entry_id, store)
            .await
    }

    async fn get_path_from_to(
        &self,
        tree_id: &ID,
        store: &str,
        from_id: Option<&ID>,
        to_ids: &[ID],
    ) -> eidetica::Result<Vec<ID>> {
        self.inner
            .get_path_from_to(tree_id, store, from_id, to_ids)
            .await
    }

    async fn get_instance_metadata(&self) -> eidetica::Result<Option<InstanceMetadata>> {
        self.inner.get_instance_metadata().await
    }

    async fn set_instance_metadata(&self, metadata: &InstanceMetadata) -> eidetica::Result<()> {
        self.inner.set_instance_metadata(metadata).await
    }

    async fn get_instance_secrets(&self) -> eidetica::Result<Option<InstanceSecrets>> {
        self.inner.get_instance_secrets().await
    }

    async fn set_instance_secrets(&self, secrets: &InstanceSecrets) -> eidetica::Result<()> {
        self.inner.set_instance_secrets(secrets).await
    }

    async fn resolve_store_state(
        &self,
        request: &StoreStateRequest,
    ) -> eidetica::Result<Option<RecordView>> {
        self.inner.resolve_store_state(request).await
    }

    async fn begin_store_state_staging(
        &self,
        request: StoreStateRequest,
    ) -> eidetica::Result<StagingToken> {
        self.inner.begin_store_state_staging(request).await
    }

    async fn stage_store_state_records(
        &self,
        token: &StagingToken,
        records: RecordMutations,
    ) -> eidetica::Result<()> {
        self.inner.stage_store_state_records(token, records).await
    }

    async fn publish_store_state(&self, token: StagingToken) -> eidetica::Result<RecordView> {
        self.inner.publish_store_state(token).await
    }

    async fn abort_store_state(&self, token: StagingToken) -> eidetica::Result<()> {
        self.inner.abort_store_state(token).await
    }

    async fn store_state_record_get(
        &self,
        view: &RecordView,
        key: &[u8],
    ) -> eidetica::Result<Option<Vec<u8>>> {
        self.inner.store_state_record_get(view, key).await
    }

    async fn store_state_record_scan(
        &self,
        view: &RecordView,
        range: &RecordRange,
        after: Option<&[u8]>,
        limit: usize,
    ) -> eidetica::Result<RecordPage> {
        self.inner
            .store_state_record_scan(view, range, after, limit)
            .await
    }

    async fn clear_derived_store_state(&self) -> eidetica::Result<()> {
        self.inner.clear_derived_store_state().await
    }
}

/// The settled hot path through the real `Database::snapshot()` entry
/// point: after creating a user, database, and committed transaction, a
/// final `verify()` settles every entry, and repeated `snapshot()` calls
/// must then perform zero full-tree loads and zero per-entry status reads.
#[tokio::test]
async fn settled_snapshot_reads_are_scan_free() {
    let counters = Arc::new(HotPathCounters::default());
    let (instance, _admin) = Instance::create_backend(
        Box::new(Counting {
            inner: test_backend().await,
            counters: counters.clone(),
        }),
        NewAccount::passwordless("admin"),
    )
    .await
    .unwrap();
    create_account(&instance, "reader", "").await.unwrap();
    let mut user = instance.login_account("reader", "").await.unwrap();
    let key = user.get_default_key().expect("default key");

    let mut settings = Doc::new();
    settings.set("name", "scan_free");
    let database = user.create_database(settings, &key).await.unwrap();

    let tx = database.new_transaction().await.unwrap();
    let store = tx.get_store::<DocStore>("data").await.unwrap();
    store.set("k", "v").await.unwrap();
    tx.commit().await.unwrap();
    database.verify().await.unwrap();

    // Settle: one read through whatever path applies, then observe.
    let first = database.snapshot().await.unwrap();
    assert!(!first.is_empty(), "settled database must expose tips");
    counters.reset();

    let second = database.snapshot().await.unwrap();
    let third = database.snapshot().await.unwrap();
    assert_eq!(first, second);
    assert_eq!(second, third);
    assert_eq!(
        counters.counts(),
        (0, 0),
        "settled snapshots must perform no full-tree load and no per-entry status read"
    );
}

/// Registration and accepted-write fan-out use only retained frontiers, even
/// with both views and a long history. No per-commit history/status walk.
#[tokio::test]
async fn snapshot_watch_selected_registration_and_write_fanout_are_scan_free() {
    let counters = Arc::new(HotPathCounters::default());
    let (instance, _) = Instance::create_backend(
        Box::new(Counting {
            inner: test_backend().await,
            counters: counters.clone(),
        }),
        NewAccount::passwordless("watch"),
    )
    .await
    .unwrap();
    let root = root_entry();
    let tree = root.id();
    instance
        .put_entry(
            &tree,
            VerificationStatus::Verified,
            root,
            eidetica::WriteSource::Local,
        )
        .await
        .unwrap();
    let mut tip = tree.clone();
    for height in 1..=256 {
        let entry = child_entry(
            &tree,
            std::slice::from_ref(&tip),
            &height.to_string(),
            height,
        );
        tip = entry.id();
        instance
            .put_entry(
                &tree,
                VerificationStatus::Verified,
                entry,
                eidetica::WriteSource::Local,
            )
            .await
            .unwrap();
    }
    let db = eidetica::Database::open(&instance, &tree).await.unwrap();
    counters.reset();
    let _verified = db.on_write(|_, _| async { Ok(()) }).await.unwrap();
    let _opted = db
        .clone()
        .allow_unverified()
        .on_write(|_, _| async { Ok(()) })
        .await
        .unwrap();
    assert_eq!(counters.counts(), (0, 0));
    for height in 257..=264 {
        let entry = child_entry(&tree, &[tip], &height.to_string(), height);
        tip = entry.id();
        instance
            .put_entry(
                &tree,
                VerificationStatus::Verified,
                entry,
                eidetica::WriteSource::Local,
            )
            .await
            .unwrap();
    }
    assert_eq!(
        counters.counts(),
        (0, 0),
        "watch fan-out scanned history or probed per-entry status"
    );
}

/// Rejected promotion must not leave a waiting Verified label behind.
#[tokio::test]
async fn promotion_rejects_unverified_missing_and_foreign_parents_atomically() {
    let backend = test_backend().await;
    let root = root_entry();
    let tree = root.id();
    backend.put(root).await.unwrap();
    let missing = child_entry(&tree, std::slice::from_ref(&tree), "missing", 1);
    let foreign = Entry::root_builder()
        .set_subtree_data("test", b"foreign")
        .build()
        .unwrap();
    let foreign_id = foreign.id();
    backend.put_verified(foreign).await.unwrap();
    for parent in [tree.clone(), missing.id(), foreign_id] {
        let child = child_entry(&tree, &[parent], "rejected", 2);
        let id = child.id();
        backend.put(child).await.unwrap();
        assert!(
            backend
                .update_verification_status(&id, VerificationStatus::Verified)
                .await
                .is_err()
        );
        assert_eq!(
            backend.get_verification_status(&id).await.unwrap(),
            VerificationStatus::Unverified
        );
        assert_retained(&*backend, &tree, &[]).await;
    }
}

#[tokio::test]
async fn demotion_cascades_across_join_without_forgiving_failed_entries() {
    let backend = test_backend().await;
    let (tree, a, b, c) = verified_fork(&*backend).await;
    let join = child_entry(&tree, &[b.clone(), c.clone()], "join", 3);
    let join_id = join.id();
    backend.put_verified(join).await.unwrap();
    let failed = child_entry(&tree, std::slice::from_ref(&a), "failed", 2);
    let failed_id = failed.id();
    backend.put(failed).await.unwrap();
    backend
        .update_verification_status(&failed_id, VerificationStatus::Failed)
        .await
        .unwrap();
    backend
        .update_verification_status(&a, VerificationStatus::Unverified)
        .await
        .unwrap();
    for id in [&a, &b, &join_id] {
        assert_eq!(
            backend.get_verification_status(id).await.unwrap(),
            VerificationStatus::Unverified
        );
    }
    assert_eq!(
        backend.get_verification_status(&failed_id).await.unwrap(),
        VerificationStatus::Failed
    );
    assert_retained(&*backend, &tree, &[c]).await;
    assert!(
        backend
            .update_verification_status(&failed_id, VerificationStatus::Verified)
            .await
            .is_err()
    );
    assert!(
        backend
            .update_verification_status(&failed_id, VerificationStatus::Unverified)
            .await
            .is_err()
    );
}

/// A non-root ID is not a second verification namespace for that Entry.
#[tokio::test]
async fn repair_nonroot_id_preserves_real_tree_status_and_frontier() {
    let backend = test_backend().await;
    let (tree, a, b, c) = verified_fork(&*backend).await;
    let before = backend.verified_snapshot(&tree).await.unwrap();
    let repair = backend.repair_verification(&b).await.unwrap();
    assert_eq!(repair.demoted, 0, "repair must not change another tree");
    assert!(repair.snapshot.is_empty());
    for id in [&tree, &a, &b, &c] {
        assert_eq!(
            backend.get_verification_status(id).await.unwrap(),
            VerificationStatus::Verified
        );
    }
    assert_eq!(backend.verified_snapshot(&tree).await.unwrap(), before);
    assert_verified(&*backend, &tree, &[b, c]).await;
}

/// An Entry belongs to its declared root, not to a tree named after itself.
#[tokio::test]
async fn promotion_rejects_nonroot_parent_used_as_tree_root() {
    let backend = test_backend().await;
    let (tree, a, b, c) = verified_fork(&*backend).await;
    let foreign = child_entry(&a, std::slice::from_ref(&a), "false-root", 2);
    let foreign_id = foreign.id();
    backend.put(foreign).await.unwrap();
    assert!(
        backend
            .update_verification_status(&foreign_id, VerificationStatus::Verified)
            .await
            .is_err(),
        "a parent's ID does not make it a root of a new tree"
    );
    assert_eq!(
        backend.get_verification_status(&foreign_id).await.unwrap(),
        VerificationStatus::Unverified
    );
    assert_retained(&*backend, &a, &[]).await;
    assert_verified(&*backend, &tree, &[b, c]).await;
}

/// A retained frontier read plus incremental outgoing enumeration must not
/// load history. The peer's previous cut stops the walk after one new entry.
#[tokio::test]
async fn verified_sync_retained_frontier_and_delta_do_not_scan_history() {
    let counters = Arc::new(HotPathCounters::default());
    let backend: Box<dyn BackendImpl> = Box::new(Counting {
        inner: test_backend().await,
        counters: Arc::clone(&counters),
    });
    let root = root_entry();
    let tree = root.id();
    backend.put_verified(root).await.unwrap();
    let mut tip = tree.clone();
    for height in 1..=256 {
        let entry = child_entry(
            &tree,
            std::slice::from_ref(&tip),
            &height.to_string(),
            height,
        );
        tip = entry.id();
        backend.put_verified(entry).await.unwrap();
    }
    let previous = Snapshot::new(vec![tip.clone()]);
    let next = child_entry(&tree, &[tip], "next", 257);
    backend.put_verified(next.clone()).await.unwrap();
    counters.reset();
    let latest = backend.verified_snapshot(&tree).await.unwrap();
    let sent = eidetica::sync::utils::collect_ancestors_to_send(
        backend.as_ref(),
        latest.tips(),
        previous.tips(),
    )
    .await
    .unwrap();
    assert_eq!(
        sent.iter().map(Entry::id).collect::<Vec<_>>(),
        vec![next.id()]
    );
    assert_eq!(
        counters.counts(),
        (0, 1),
        "one delta status read, no history load"
    );
}
