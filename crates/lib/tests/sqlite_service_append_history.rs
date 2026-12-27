//! Tiny appends should not reread unrelated history when Store edges or main tips diverge.
#![cfg(all(unix, feature = "service", feature = "sqlite"))]

use std::{
    collections::BTreeMap,
    os::unix::fs::PermissionsExt,
    sync::{Arc, Mutex},
};

use eidetica::{
    Database, ID, Instance, NewAccount, Result, Snapshot, Transaction,
    backend::database::SqlxBackend, crdt::Doc, service::ServiceServer, store::Table,
};
use tracing::field::{Field, Visit};
use tracing_subscriber::{Layer, filter::filter_fn, layer::Context, prelude::*};

#[derive(Clone, Copy, Debug, Default)]
struct Counts {
    queries: u64,
    cbor_point: u64,
    status_point: u64,
    recursive_rows: u64,
}

#[derive(Clone, Default)]
struct SqlTrace(Arc<Mutex<Counts>>);

impl SqlTrace {
    fn take(&self) -> Counts {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

impl<S: tracing::Subscriber> Layer<S> for SqlTrace {
    fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
        let mut counts = self.0.lock().unwrap();
        counts.queries += 1;
        let mut query = Query {
            counts: &mut counts,
            main_walk: false,
            rows: 0,
        };
        event.record(&mut query);
        if query.main_walk {
            query.counts.recursive_rows += query.rows;
        }
    }
}

struct Query<'a> {
    counts: &'a mut Counts,
    main_walk: bool,
    rows: u64,
}

impl Visit for Query<'_> {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() != "db.statement" {
            return;
        }
        if value.contains("SELECT entry_cbor FROM entries WHERE id = $1") {
            self.counts.cbor_point += 1;
        }
        if value.contains("SELECT verification_status FROM entries WHERE id = $1") {
            self.counts.status_point += 1;
        }
        self.main_walk = value.contains("SELECT a.id, e.entry_cbor, e.height");
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        if field.name() == "rows_returned" {
            self.rows = value;
        }
    }

    fn record_debug(&mut self, _: &Field, _: &dyn std::fmt::Debug) {}
}

async fn stage(db: &Database, stores: &[&str], key: &str, value: &str) -> Result<Transaction> {
    let tx = db.new_transaction().await?;
    for &store in stores {
        tx.get_store::<Table<String>>(store)
            .await?
            .set(key, value.to_owned())
            .await?;
    }
    Ok(tx)
}

async fn put(db: &Database, stores: &[&str], key: &str, value: &str) -> Result<ID> {
    stage(db, stores, key, value).await?.commit().await
}

async fn read_back(db: &Database, stores: &[&str], key: &str, value: &str) -> Result<()> {
    for &store in stores {
        let table = db.get_store_viewer::<Table<String>>(store).await?;
        assert_eq!(table.get(key).await?, value, "{store}/{key}");
    }
    Ok(())
}

type Samples = BTreeMap<(&'static str, usize, &'static str), Counts>;

struct Round<'a> {
    trace: &'a SqlTrace,
    samples: &'a mut Samples,
    old: usize,
    mode: &'static str,
    index: usize,
}

impl Round<'_> {
    async fn commit(
        &mut self,
        case: &'static str,
        owner: &Database,
        tx: Transaction,
        other_tips: &[ID],
    ) -> Result<ID> {
        self.trace.take();
        let id = tx.commit().await?;
        let commit = self.trace.take();
        let frontier = owner.snapshot().await?;
        let (old, mode, round) = (self.old, self.mode, self.index);
        eprintln!("SQLX old={old} mode={mode} round={round} case={case} commit={commit:?}");
        self.samples.insert((mode, round, case), commit);
        let mut expected = other_tips.to_vec();
        expected.push(id.clone());
        assert_eq!(frontier, Snapshot::new(expected), "{mode}/{round}/{case}");
        Ok(id)
    }

    async fn exercise(&mut self, writer: &Database, owner: &Database) -> Result<()> {
        // With c at the main tip, a and b point to one shared or two distinct older entries.
        for (case, split) in [("co-seeded", false), ("split", true)] {
            let key = format!("{}-{case}-{}", self.mode, self.index);
            let (a, b) = if split {
                let a = put(writer, &["a"], "seed", "A").await?;
                let b = put(writer, &["b"], "seed", "B").await?;
                (a, b)
            } else {
                let both = put(writer, &["a", "b"], "seed", "AB").await?;
                (both.clone(), both)
            };
            let tail = put(writer, &["c"], "tail", "C").await?;
            let staged = stage(writer, &["a", "b"], &key, &key).await?;
            let id = self.commit(case, owner, staged, &[]).await?;
            let entry = owner.get_entry(&id).await?;
            assert_eq!(entry.parents()?, [tail]);
            assert_eq!(entry.subtree_parents("a")?, [a]);
            assert_eq!(entry.subtree_parents("b")?, [b]);
            read_back(owner, &["a", "b"], &key, &key).await?;
        }

        let key = format!("{}-fork-{}", self.mode, self.index);
        let base = owner.snapshot().await?;
        let left = stage(writer, &["left"], &key, &key).await?;
        let right = stage(writer, &["right"], &key, &key).await?;
        let first = self.commit("first", owner, left, &[]).await?;
        let sibling = self
            .commit("sibling", owner, right, std::slice::from_ref(&first))
            .await?;
        for id in [&first, &sibling] {
            assert_eq!(
                owner.get_entry(id).await?.parents()?.as_slice(),
                base.tips()
            );
        }
        let join = stage(writer, &["joined"], &key, &key).await?;
        let joined = self.commit("join", owner, join, &[]).await?;
        assert_eq!(
            Snapshot::new(owner.get_entry(&joined).await?.parents()?),
            Snapshot::from([first, sibling])
        );
        assert_eq!(writer.snapshot().await?, Snapshot::from([joined]));
        read_back(owner, &["left", "right", "joined"], &key, &key).await?;
        if self.mode == "uds" {
            read_back(writer, &["left", "right", "joined"], &key, &key).await?;
        }
        Ok(())
    }
}

async fn sample(old: usize, trace: &SqlTrace) -> Result<Samples> {
    let dir = tempfile::tempdir()?;
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
    let backend = SqlxBackend::open_sqlite(dir.path().join("history.sqlite")).await?;
    let (instance, mut user) = Instance::create_backend(
        Box::new(backend),
        NewAccount::with_password("history", "test-password"),
    )
    .await?;
    let key = user.get_default_key()?;
    let db = user.create_database(Doc::new(), &key).await?;

    let payload = "x".repeat(64 * 1024);
    for i in 0..old {
        put(&db, &["entries"], &format!("old-{i}"), &payload).await?;
    }
    put(&db, &["small"], "tail", "tail").await?;

    let socket = dir.path().join("db.sock");
    let server = ServiceServer::bind(instance, &socket).await?;
    let (stop, rx) = tokio::sync::watch::channel(());
    let task = tokio::spawn(server.run(rx));
    let client = Instance::connect(format!("unix://{}", socket.display())).await?;
    let login = client.login_account("history", "test-password").await?;
    let remote = login.open_database(db.root_id()).await?;

    let mut samples = Samples::new();
    for (mode, writer) in [("uds", &remote), ("embedded", &db)] {
        read_back(writer, &["small"], "tail", "tail").await?;
        for index in 0..3 {
            Round {
                trace,
                samples: &mut samples,
                old,
                mode,
                index,
            }
            .exercise(writer, &db)
            .await?;
        }
    }
    read_back(&db, &["entries"], "old-0", &payload).await?;
    drop(stop);
    task.await.expect("SQLite service task panicked")?;
    Ok(samples)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sqlite_service_append_history() -> Result<()> {
    // A standalone test binary lets this subscriber see the SQLx worker and service tasks.
    let trace = SqlTrace::default();
    tracing::subscriber::set_global_default(
        tracing_subscriber::registry().with(
            trace
                .clone()
                .with_filter(filter_fn(|metadata| metadata.target() == "sqlx::query")),
        ),
    )
    .expect("install SQLx query counter");

    let short = Box::pin(sample(1, &trace)).await?;
    let long = Box::pin(sample(256, &trace)).await?;
    assert_eq!(short.len(), 2 * 3 * 5);
    assert_eq!(short.len(), long.len());
    let mut slopes = Vec::new();
    for (case, a) in short {
        let b = long[&case];
        assert!(
            a.cbor_point > 0 && a.status_point > 0 && b.cbor_point > 0 && b.status_point > 0,
            "missing SQLx point traces for {case:?}"
        );
        // Allow small statement-count variation, not a walk over the 255 extra old rows.
        const SLACK: u64 = 32;
        if b.queries > a.queries + SLACK
            || b.cbor_point > a.cbor_point + SLACK
            || b.status_point > a.status_point + SLACK
            || b.recursive_rows != 0
            || a.recursive_rows != 0
        {
            slopes.push(format!("{case:?}: {a:?} -> {b:?}"));
        }
    }
    assert!(
        slopes.is_empty(),
        "commit work grew with old history:\n{}",
        slopes.join("\n")
    );
    Ok(())
}
