//! Timing at fixed Store history, varying the number of commits to another
//! Store in the same Database. Cold refers to Eidetica caches, not the OS page
//! cache. Only capture includes client open and login. Fixture copies, daemon
//! startup and teardown are never timed.

use std::{
    hint::black_box,
    path::Path,
    time::{Duration, Instant},
};

use criterion::{BenchmarkId, Criterion, SamplingMode, criterion_group, criterion_main};
use eidetica::{
    Database, Instance, NewAccount, Snapshot, Transaction,
    backend::database::Sqlite,
    crdt::Doc,
    entry::ID,
    store::{DocStore, Table, YDoc},
};
use yrs::{Doc as YrsDoc, Map, Transact};

#[cfg(unix)]
use {eidetica::service::ServiceServer, std::os::unix::fs::PermissionsExt, tokio::sync::watch};

const USER: &str = "history-bench";
const BRANCH_DEPTH: usize = 32;

#[derive(Clone, Copy)]
enum Write {
    Doc,
    Table,
    Capture,
    YDoc,
    FirstStore,
    Join,
}

impl Write {
    const CASES: [Self; 6] = [
        Self::Capture,
        Self::Doc,
        Self::Table,
        Self::YDoc,
        Self::FirstStore,
        Self::Join,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Doc => "cold_doc_write",
            Self::Table => "cold_table_write",
            Self::Capture => "cold_capture",
            Self::YDoc => "cold_ydoc_write",
            Self::FirstStore => "first_store",
            Self::Join => "deep_two_parent_join",
        }
    }

    async fn stage(self, tx: &Transaction, value: &str) {
        match self {
            Self::Doc | Self::Join | Self::FirstStore => {
                let name = if matches!(self, Self::FirstStore) {
                    "new"
                } else {
                    "doc"
                };
                tx.get_store::<DocStore>(name)
                    .await
                    .unwrap()
                    .set_string("value", value)
                    .await
                    .unwrap();
            }
            Self::Capture => {
                tx.get_store::<Table<String>>("table")
                    .await
                    .unwrap()
                    .insert(value.to_owned())
                    .await
                    .unwrap();
            }
            Self::Table => {
                tx.get_store::<Table<String>>("table")
                    .await
                    .unwrap()
                    .set("value", value.to_owned())
                    .await
                    .unwrap();
            }
            Self::YDoc => {
                tx.get_store::<YDoc>("ydoc")
                    .await
                    .unwrap()
                    .with_doc_mut(|doc: &YrsDoc| {
                        let map = doc.get_or_insert_map("data");
                        map.insert(&mut doc.transact_mut(), "value", value);
                        Ok(())
                    })
                    .await
                    .unwrap();
            }
        }
    }
}

async fn sqlite(path: &Path) -> Instance {
    Instance::open_backend(Box::new(Sqlite::open(path).await.unwrap()))
        .await
        .unwrap()
}

async fn open_database(instance: &Instance, root: &ID) -> Database {
    instance
        .login_account(USER, "")
        .await
        .unwrap()
        .open_database(root)
        .await
        .unwrap()
}

async fn checkpoint(path: &Path) {
    // Copy only the history file, never the disposable cache or WAL. Explicitly
    // checkpoint under the storage owner rather than relying on pool Drop.
    let mut backend = Sqlite::open(path).await.unwrap();
    let report = backend.maintain_sqlite_offline(false).await.unwrap();
    assert!(
        report.truncated,
        "failed to checkpoint benchmark seed: {report:?}"
    );
}

async fn seed_linear(path: &Path, unrelated: usize) -> ID {
    let root = {
        let (_instance, mut user) = Instance::create_backend(
            Box::new(Sqlite::open(path).await.unwrap()),
            NewAccount::passwordless(USER),
        )
        .await
        .unwrap();
        let key = user.get_default_key().unwrap();
        let db = user.create_database(Doc::new(), &key).await.unwrap();
        let tx = db.new_transaction().await.unwrap();
        for write in [Write::Doc, Write::Table, Write::YDoc] {
            write.stage(&tx, "seed").await;
        }
        let mut tip = Snapshot::from([tx.commit().await.unwrap()]);

        for i in 0..unrelated {
            let tx = db.new_transaction_at(&tip).await.unwrap();
            tx.get_store::<DocStore>("unrelated")
                .await
                .unwrap()
                .set_string("value", format!("{i:04}"))
                .await
                .unwrap();
            tip = Snapshot::from([tx.commit().await.unwrap()]);
        }
        assert_eq!(db.snapshot().await.unwrap(), tip);
        db.root_id().clone()
    };
    checkpoint(path).await;
    root
}

async fn seed_join(path: &Path, root: &ID) {
    {
        let instance = sqlite(path).await;
        let db = open_database(&instance, root).await;
        let base = db.snapshot().await.unwrap();
        let mut tips = Vec::new();
        for branch in ["left", "right"] {
            let mut tip = base.clone();
            for i in 0..BRANCH_DEPTH {
                let tx = db.new_transaction_at(&tip).await.unwrap();
                tx.get_store::<DocStore>("doc")
                    .await
                    .unwrap()
                    .set_string(format!("{branch}-{i}"), "branch")
                    .await
                    .unwrap();
                tip = Snapshot::from([tx.commit().await.unwrap()]);
            }
            tips.extend(tip.into_tips());
        }
        assert_eq!(db.snapshot().await.unwrap(), Snapshot::new(tips));
    }
    checkpoint(path).await;
}

#[derive(Clone, Copy)]
enum Mode {
    Sqlite,
    #[cfg(unix)]
    Service,
}

impl Mode {
    const ALL: &'static [Self] = &[
        Self::Sqlite,
        #[cfg(unix)]
        Self::Service,
    ];

    fn name(self) -> &'static str {
        match self {
            Self::Sqlite => "sqlite",
            #[cfg(unix)]
            Self::Service => "unix_service",
        }
    }
}

#[cfg(unix)]
type Daemon = (
    watch::Sender<()>,
    tokio::task::JoinHandle<eidetica::Result<()>>,
);

// Each write gets a fresh owner; service mode also gets a new socket client.
// Keep the daemon and its files alive until the last operation has finished.
struct Fixture {
    client_start: Instant,
    db: Database,
    instance: Instance,
    #[cfg(unix)]
    daemon: Option<Daemon>,
    _dir: tempfile::TempDir,
}

impl Fixture {
    async fn open(mode: Mode, seed: &Path, root: &ID) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("history.db");
        std::fs::copy(seed, &path).unwrap();
        let open_start = Instant::now();
        let owner = sqlite(&path).await;
        #[cfg(unix)]
        let mut daemon = None;
        let (client_start, instance) = match mode {
            Mode::Sqlite => (open_start, owner),
            #[cfg(unix)]
            Mode::Service => {
                std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
                    .unwrap();
                let socket = dir.path().join("s");
                let server = ServiceServer::bind(owner, &socket).await.unwrap();
                let (stop, shutdown) = watch::channel(());
                daemon = Some((stop, tokio::spawn(server.run(shutdown))));
                let start = Instant::now();
                let client = Instance::connect(format!("unix://{}", socket.display()))
                    .await
                    .unwrap();
                (start, client)
            }
        };
        let db = open_database(&instance, root).await;
        Self {
            client_start,
            db,
            instance,
            #[cfg(unix)]
            daemon,
            _dir: dir,
        }
    }

    async fn close(self) {
        drop(self.db);
        drop(self.instance);
        #[cfg(unix)]
        if let Some((stop, task)) = self.daemon {
            drop(stop);
            tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
    }
}

async fn read(db: &Database, table: bool) -> String {
    if table {
        db.get_store_viewer::<Table<String>>("table")
            .await
            .unwrap()
            .get("value")
            .await
            .unwrap()
    } else {
        db.get_store_viewer::<DocStore>("doc")
            .await
            .unwrap()
            .get_string("value")
            .await
            .unwrap()
    }
}

fn bench_history(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut group = c.benchmark_group("history");
    group
        .sample_size(10)
        .sampling_mode(SamplingMode::Flat)
        .warm_up_time(Duration::from_millis(100))
        .measurement_time(Duration::from_secs(1));

    for unrelated in [16, 1024] {
        let linear = dir.path().join(format!("linear-{unrelated}.db"));
        let join = dir.path().join(format!("join-{unrelated}.db"));
        let root = rt.block_on(seed_linear(&linear, unrelated));
        std::fs::copy(&linear, &join).unwrap();
        rt.block_on(seed_join(&join, &root));
        for &mode in Mode::ALL {
            for write in Write::CASES {
                let seed = if matches!(write, Write::Join) {
                    &join
                } else {
                    &linear
                };
                let id = BenchmarkId::new(format!("{}/{}", mode.name(), write.name()), unrelated);
                group.bench_function(id, |b| {
                    b.iter_custom(|iters| {
                        rt.block_on(async {
                            let mut total = Duration::ZERO;
                            for _ in 0..iters {
                                let fixture = Fixture::open(mode, seed, &root).await;
                                let start = if matches!(write, Write::Capture) {
                                    fixture.client_start
                                } else {
                                    Instant::now()
                                };
                                let tx = fixture.db.new_transaction().await.unwrap();
                                write.stage(&tx, "timed").await;
                                let id = tx.commit().await.unwrap();
                                total += start.elapsed();
                                black_box(id);
                                fixture.close().await;
                            }
                            total
                        })
                    });
                });
            }

            // DocStore is this API's structured document Store. Reopen the
            // viewer on every read so the warm measurement crosses transactions.
            for (case, table) in [("warm_structured_read", false), ("warm_table_read", true)] {
                let id = BenchmarkId::new(format!("{}/{case}", mode.name()), unrelated);
                group.bench_function(id, |b| {
                    let fixture = rt.block_on(Fixture::open(mode, &linear, &root));
                    assert_eq!(rt.block_on(read(&fixture.db, table)), "seed");
                    b.iter(|| black_box(rt.block_on(read(&fixture.db, table))));
                    rt.block_on(fixture.close());
                });
            }
        }
    }
    group.finish();
}

criterion_group!(benches, bench_history);
criterion_main!(benches);
