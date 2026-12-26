//! Convergence under a scrambled delivery schedule, checked with full invariants.
//!
//! This is the payoff of the controllable [`SimTransport`]: a real socket
//! transport delivers in wired order, so it can never answer "does the cluster
//! still converge if the network reorders entry pushes?". Here the test owns the
//! wire — it captures every push and releases them child-before-parent — then
//! asserts not just tip-set equality but the stronger full-history invariants
//! ([`Cluster::assert_no_lost_entries`], [`assert_all_present`], `assert_all_signed`).
//!
//! [`assert_all_present`]: eidetica::Cluster::assert_all_present

use std::{collections::HashSet, slice, sync::Arc};

use eidetica::{
    Cluster, Database, Result, Snapshot,
    backend::VerificationStatus,
    entry::ID,
    store::DocStore,
    testing::{SimLoopback, SimNetwork},
};

use super::helpers::{cluster_get, cluster_put, cluster_shared_database};

/// Cross the missing-parent window with a default commit, and inspect the
/// retained frontier before either a duplicate push or an ordinary read can
/// retry verification.
#[tokio::test(start_paused = true)]
async fn test_child_first_delivery_preserves_verified_fork() -> Result<()> {
    for (case, copy_before_local_write) in [("early copy", true), ("late copy", false)] {
        let fabric = SimNetwork::new();
        let mut net = Cluster::builder()
            .peers(2)
            .transport(Arc::new(SimLoopback::new(fabric.clone())))
            .build()
            .await?;
        let (room, dbs) = cluster_shared_database(&mut net, "verified-fork").await?;
        let sender = net.peer(0);
        let receiver = net.peer(1);
        assert_ne!(
            sender.key_id(),
            receiver.key_id(),
            "{case}: distinct writers"
        );
        let source = sender.instance().backend().local_engine().unwrap();
        let target = receiver.instance().backend().local_engine().unwrap();

        let base = commit_fork_value(&dbs[0], "base", "shared").await?;
        sender
            .sync()
            .send_entries([source.get(&base).await?], receiver.address())
            .await?;
        for engine in [&source, &target] {
            assert_eq!(
                engine.verified_snapshot(&room).await?,
                Snapshot::new(vec![base.clone()]),
                "{case}: shared Verified base"
            );
        }
        let mut expected_ids = net.entry_ids(0, &room).await?;

        fabric.set_manual_delivery(true);
        assert!(fabric.pending().is_empty(), "{case}: initial queue");
        let capture = async |from: usize, id: &ID, step: &str| -> Result<usize> {
            let engine = if from == 0 { &source } else { &target };
            let before = fabric.pending();
            net.peer(from)
                .sync()
                .send_entries([engine.get(id).await?], net.peer(1 - from).address())
                .await?;
            let after = fabric.pending();
            assert_eq!(after.len(), before.len() + 1, "{case}: capture {step}");
            let delta: Vec<_> = after
                .into_iter()
                .filter(|seq| !before.contains(seq))
                .collect();
            assert_eq!(delta.len(), 1, "{case}: new handle for {step}");
            Ok(delta[0])
        };
        let deliver = async |seq, step: &str| {
            assert!(fabric.deliver(seq).await, "{case}: deliver {step}");
        };

        let parent = commit_fork_value(&dbs[0], "parent", "sender first").await?;
        let parent_push = capture(0, &parent, "P").await?;
        let child = commit_fork_value(&dbs[0], "child", "sender second").await?;
        let child_push = capture(0, &child, "C").await?;
        assert_eq!(
            source.get(&parent).await?.parents()?.as_slice(),
            slice::from_ref(&base),
            "{case}: P parents"
        );
        assert_eq!(
            source.get(&child).await?.parents()?.as_slice(),
            slice::from_ref(&parent),
            "{case}: C parents"
        );
        let copy = fabric.duplicate(child_push).expect("captured child push");

        let assert_gap = async |tip: &ID, step: &str| -> Result<()> {
            let ids = net.entry_ids(1, &room).await?;
            assert!(ids.contains(&child), "{case}: {step}: C is stored");
            assert!(!ids.contains(&parent), "{case}: {step}: P is absent");
            assert_eq!(
                target.get_verification_status(&child).await?,
                VerificationStatus::Unverified,
                "{case}: {step}: C is pending"
            );
            assert_eq!(
                target.verified_snapshot(&room).await?,
                Snapshot::new(vec![tip.clone()]),
                "{case}: {step}: retained frontier"
            );
            Ok(())
        };

        deliver(child_push, "C").await;
        assert_gap(&base, "after C").await?;
        if copy_before_local_write {
            deliver(copy, "C copy before L").await;
            assert_gap(&base, "after early C copy").await?;
        }

        let local = commit_fork_value(&dbs[1], "local", "receiver write").await?;
        assert_eq!(
            target.get(&local).await?.parents()?.as_slice(),
            slice::from_ref(&base),
            "{case}: default L extends only B"
        );
        assert_eq!(
            HashSet::from([&base, &parent, &child, &local]).len(),
            4,
            "{case}: distinct commits"
        );
        assert_gap(&local, "after L commit").await?;
        let local_push = capture(1, &local, "L").await?;
        deliver(local_push, "L to sender").await;

        let fork = Snapshot::new(vec![child.clone(), local.clone()]);
        let assert_fork = async |step: &str| -> Result<()> {
            for (label, id) in [("P", &parent), ("C", &child)] {
                assert_eq!(
                    target.get_verification_status(id).await?,
                    VerificationStatus::Verified,
                    "{case}: {step}: {label} is Verified"
                );
            }
            assert_eq!(
                target.verified_snapshot(&room).await?,
                fork,
                "{case}: {step}: retained fork"
            );
            Ok(())
        };
        deliver(parent_push, "P").await;
        assert_fork("after P, before any further delivery or read").await?;
        if !copy_before_local_write {
            deliver(copy, "C copy after P").await;
            assert_fork("after late C copy").await?;
        }
        assert!(fabric.pending().is_empty(), "{case}: no undelivered pushes");

        expected_ids.extend([parent, child, local]);
        expected_ids.sort();
        for (peer, engine) in [&source, &target].into_iter().enumerate() {
            assert_eq!(
                engine.verified_snapshot(&room).await?,
                fork,
                "{case}: peer {peer} settled Verified tips"
            );
            assert_eq!(
                net.snapshot(peer, &room).await?,
                fork,
                "{case}: peer {peer} settled raw tips"
            );
            assert_eq!(
                net.entry_ids(peer, &room).await?,
                expected_ids,
                "{case}: peer {peer} settled IDs"
            );
        }
        for (peer, db) in dbs.iter().enumerate() {
            for (key, value) in [
                ("base", "shared"),
                ("parent", "sender first"),
                ("child", "sender second"),
                ("local", "receiver write"),
            ] {
                assert_eq!(
                    cluster_get(db, key).await?,
                    value,
                    "{case}: peer {peer} value for {key}"
                );
            }
        }
    }
    Ok(())
}

async fn commit_fork_value(db: &Database, key: &str, value: &str) -> Result<ID> {
    let tx = db.new_transaction().await?;
    tx.get_store::<DocStore>("data")
        .await?
        .set_string(key, value)
        .await?;
    tx.commit().await
}

/// Peer 0 makes two causally-ordered writes that fan out to peers 1 and 2 over
/// auto-sync. Every push is captured and then delivered in reverse send order,
/// so each receiver sees the second write before the first. The cluster must
/// still converge, lose no entries, and hold every write everywhere — signed.
#[tokio::test]
async fn test_reordered_delivery_converges_with_invariants() {
    let fabric = SimNetwork::new();
    let mut net = Cluster::builder()
        .peers(3)
        .transport(Arc::new(SimLoopback::new(fabric.clone())))
        .build()
        .await
        .unwrap();
    let (room, dbs) = cluster_shared_database(&mut net, "reorder").await.unwrap();

    // Peer 0 pushes to both other peers automatically.
    net.auto_sync(0, 1, &room).await.unwrap();
    net.auto_sync(0, 2, &room).await.unwrap();

    // Capture from here: every flushed push is held on the wire, not delivered.
    fabric.set_manual_delivery(true);

    // Two causally-ordered writes, each its own flush so each is a distinct push
    // (per destination). The second write descends from the first.
    let mut written: Vec<eidetica::entry::ID> = Vec::new();
    for (k, v) in [("first", "1"), ("second", "2")] {
        cluster_put(&dbs[0], k, v).await.unwrap();
        net.flush(0).await.unwrap();
        written.extend(net.snapshot(0, &room).await.unwrap().into_tips());
    }

    // Two writes × two destinations = four messages still in flight.
    let pending = fabric.pending();
    assert_eq!(
        pending.len(),
        4,
        "two writes fanned out to two peers should capture four pushes"
    );

    // Release them back-to-front: every receiver gets a child before its parent.
    for &seq in pending.iter().rev() {
        assert!(fabric.deliver(seq).await, "message {seq} should deliver");
    }

    let all = [0, 1, 2];

    // Tip equality first — the baseline the old tests stop at...
    assert!(
        net.converged(&all, &room).await.unwrap(),
        "cluster must converge despite child-before-parent delivery"
    );

    // ...then the stronger invariants the harness adds.
    net.assert_no_lost_entries(&all, &room).await.unwrap();
    net.assert_all_present(&all, &room, &written).await.unwrap();
    for &p in &all {
        net.assert_all_signed(p, &room).await.unwrap();
    }

    // And the data is actually readable on the peers that received it reordered.
    for db in &dbs[1..] {
        assert_eq!(cluster_get(db, "first").await.unwrap(), "1");
        assert_eq!(cluster_get(db, "second").await.unwrap(), "2");
    }
}
