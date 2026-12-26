//! Order-independence as a property, fuzzed from fixed seeds.
//!
//! The reorder test ([`super::sim_delivery_control_tests`]) proves one hand-picked
//! delivery order converges. This generalises it: a tiny seeded PRNG drives a
//! random interleaving of writes and message deliveries over the controllable
//! [`SimNetwork`] queue, and every seed must land the cluster on an identical,
//! complete, signed state. A real socket transport can't be steered like this —
//! it delivers in wired order — so this property is only testable because the
//! fabric lets the test own the schedule.
//!
//! Two properties live here:
//! - **Reordering alone always converges** — a lossless but arbitrarily-ordered
//!   wire still lands every peer on the same complete state.
//! - **Duplication is idempotent under fuzzing** — reorder *and* redeliver
//!   messages at random, and convergence still holds with no repair. This is the
//!   chaz gateway-redelivery bug class, fuzzed.
//!
//! Not modelled here: a *permanent* in-band drop. This fabric reports an
//! optimistic `Ack` the moment it captures a push, so a dropped message is lost
//! with no resend — but real eidetica auto-sync retries failed sends from its
//! retry queue, so a genuine network drop is redelivered, never permanently
//! lost. Modelling drop as permanent loss would let a peer hold a child without
//! its parent (an orphan tip that tip-based anti-entropy won't backfill) — a
//! state the retry path prevents, not an engine bug. Transient loss-then-resend
//! is already covered by reordering (a delayed message is just a late delivery)
//! and, at the link level, by the partition/heal test.
//!
//! With matching writes and logical pending queues, a seed replays the same
//! choices even if fanout captures different links in a different order. The
//! seed does not control Tokio, clocks, or generated keys and entry IDs.

use std::{fmt, sync::Arc};

use eidetica::{
    Cluster, Database,
    entry::ID,
    testing::{SimLoopback, SimNetwork},
};

use super::helpers::{Prng, cluster_get, cluster_put, cluster_shared_database};

const WRITES: [(usize, &str, &str); 6] = [
    (0, "a", "0a"),
    (1, "b", "1b"),
    (2, "c", "2c"),
    (0, "d", "0d"),
    (1, "e", "1e"),
    (2, "f", "2f"),
];

/// Wire every peer to every other for `tree` (so each write fans out to all),
/// drain the setup pushes inline, then switch to manual delivery with an empty
/// queue — the clean slate the schedule runs against.
async fn full_mesh_manual(name: &str) -> (Cluster, SimNetwork, ID, Vec<Database>) {
    let fabric = SimNetwork::new();
    let mut net = Cluster::builder()
        .peers(3)
        .transport(Arc::new(SimLoopback::new(fabric.clone())))
        .build()
        .await
        .unwrap();
    let (room, dbs) = cluster_shared_database(&mut net, name).await.unwrap();
    net.auto_sync_all(&room).await.unwrap();
    // Any push auto-sync setup produced delivers inline here; then capture.
    net.flush_all().await.unwrap();
    fabric.set_manual_delivery(true);
    fabric.drop_all();
    (net, fabric, room, dbs)
}

struct ScheduleTrace {
    seed: u64,
    steps: Vec<String>,
}

impl fmt::Display for ScheduleTrace {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "seed {}: {}", self.seed, self.steps.join(" "))
    }
}

struct ScheduleRun {
    written: Vec<ID>,
    duplicated: usize,
    trace: ScheduleTrace,
}

/// Interleave [`WRITES`] with deliveries of pending messages, choosing at each
/// step — by the `seed`-derived schedule — whether to perform the next write
/// (flushing its push onto the wire) or deliver one random in-flight message.
/// A nonzero `dup_budget` also allows duplicating rather than delivering the
/// selected message. The budget guarantees the queue still drains.
async fn run_schedule(
    net: &Cluster,
    fabric: &SimNetwork,
    room: &ID,
    dbs: &[Database],
    seed: u64,
    mut dup_budget: usize,
) -> ScheduleRun {
    let mut prng = Prng::new(seed);
    let mut run = ScheduleRun {
        written: Vec::new(),
        duplicated: 0,
        trace: ScheduleTrace {
            seed,
            steps: vec![],
        },
    };
    let mut next = 0;

    loop {
        let pending = fabric.pending_in_route_order();
        let more_writes = next < WRITES.len();
        if !more_writes && pending.is_empty() {
            break;
        }

        // Write when there's one to do and either nothing is in flight or the
        // coin says so — this keeps both writes and deliveries interleaving
        // rather than draining one phase fully before the other.
        if more_writes && (pending.is_empty() || prng.coin()) {
            let (peer, key, value) = WRITES[next];
            run.trace.steps.push(format!("write{next}@{peer}"));
            let snapshot = async {
                cluster_put(&dbs[peer], key, value).await?;
                net.flush(peer).await?;
                net.snapshot(peer, room).await
            }
            .await
            .unwrap_or_else(|err| panic!("{}: write/flush/snapshot failed: {err}", run.trace));
            // Capture the writer's current tips. Usually that's just the entry it
            // committed, but if deliveries have already landed others' writes here
            // the tip is a merge — still a real entry that must survive everywhere,
            // so it belongs in the presence set either way.
            run.written.extend(snapshot.into_tips());
            next += 1;
            continue;
        }

        let push = &pending[prng.below(pending.len())];
        // 1-in-4 duplicate (budget permitting), else deliver. Duplicate queues a
        // copy without removing the original, so both get delivered later.
        let duplicate = dup_budget > 0 && prng.below(4) == 0;
        let action = if duplicate { "duplicate" } else { "deliver" };
        run.trace.steps.push(format!(
            "{action}({}>{}#{})",
            push.from, push.to, push.ordinal
        ));
        if duplicate {
            assert!(
                fabric.duplicate(push.seq).is_some(),
                "{}: duplicate failed",
                run.trace
            );
            dup_budget -= 1;
            run.duplicated += 1;
        } else {
            assert!(
                fabric.deliver(push.seq).await,
                "{}: delivery failed",
                run.trace
            );
        }
    }

    run
}

#[tokio::test(start_paused = true)]
async fn test_seed_zero_replays_logical_choices_across_fresh_clusters() {
    const SEED: u64 = 0;
    async fn fresh_run(dup_budget: usize) -> ScheduleRun {
        let (net, fabric, room, dbs) = full_mesh_manual("replay").await;
        run_schedule(&net, &fabric, &room, &dbs, SEED, dup_budget).await
    }

    for dup_budget in [0, WRITES.len()] {
        let first = fresh_run(dup_budget).await;
        let replay = fresh_run(dup_budget).await;
        assert!(
            first.trace.steps.len() > WRITES.len(),
            "{}: no wire choices",
            first.trace
        );
        assert!(
            dup_budget == 0 || first.duplicated > 0,
            "{}: no duplication",
            first.trace
        );
        assert_eq!(
            first.trace.steps, replay.trace.steps,
            "seed {SEED}, duplicate budget {dup_budget}"
        );
    }
}

/// Across a spread of seeds: three peers each write two distinct keys in an
/// interleaved order, the network delivers under a random per-seed schedule, and
/// every run must converge onto the same complete, signed state — every key
/// readable on every peer. This is the order-independence guarantee, fuzzed.
#[tokio::test]
async fn test_randomized_delivery_schedules_all_converge() {
    for seed in 0..16u64 {
        let (net, fabric, room, dbs) = full_mesh_manual("fuzz").await;
        let run = run_schedule(&net, &fabric, &room, &dbs, seed, 0).await;
        // Captured by nextest on failure, including panics inside the invariants.
        eprintln!("{}", run.trace);

        let all: Vec<usize> = (0..net.len()).collect();
        assert!(
            net.converged_all(&room).await.unwrap(),
            "seed {seed}: cluster must converge after the schedule drains"
        );
        net.assert_no_lost_entries(&all, &room).await.unwrap();
        net.assert_all_present(&all, &room, &run.written)
            .await
            .unwrap();

        for (peer, db) in dbs.iter().enumerate() {
            net.assert_all_signed(peer, &room).await.unwrap();
            // Every write is readable everywhere, regardless of arrival order.
            for (_, key, value) in &WRITES {
                assert_eq!(
                    cluster_get(db, key).await.unwrap(),
                    *value,
                    "seed {seed}: peer {peer} should read {key}={value}"
                );
            }
        }
    }
}

/// The same fan-out, but the random schedule also *duplicates* messages in
/// flight — some entries arrive twice, in a seed-determined order. Sync must be
/// idempotent: the redeliveries are no-ops and the cluster still converges onto
/// the same complete, signed state with no repair. The duplicate count is
/// tallied across seeds and asserted non-zero, so the test can't pass by never
/// injecting one.
#[tokio::test]
async fn test_randomized_duplicate_delivery_is_idempotent() {
    let mut total_duplicated = 0;

    for seed in 0..16u64 {
        let (net, fabric, room, dbs) = full_mesh_manual("dup").await;
        let run = run_schedule(&net, &fabric, &room, &dbs, seed, WRITES.len()).await;
        eprintln!("{}", run.trace);
        total_duplicated += run.duplicated;

        let all: Vec<usize> = (0..net.len()).collect();
        assert!(
            net.converged_all(&room).await.unwrap(),
            "seed {seed}: cluster must converge despite duplicate delivery"
        );
        net.assert_no_lost_entries(&all, &room).await.unwrap();
        net.assert_all_present(&all, &room, &run.written)
            .await
            .unwrap();
        for (peer, db) in dbs.iter().enumerate() {
            net.assert_all_signed(peer, &room).await.unwrap();
            for (_, key, value) in &WRITES {
                assert_eq!(
                    cluster_get(db, key).await.unwrap(),
                    *value,
                    "seed {seed}: peer {peer} should read {key}={value}"
                );
            }
        }
    }

    // Guard against a vacuous pass: the schedule must have actually duplicated.
    assert!(
        total_duplicated > 0,
        "fuzzer never duplicated a message across any seed"
    );
}
