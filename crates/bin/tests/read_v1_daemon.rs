#![cfg(feature = "service-read-v1")]

use std::{
    fs,
    future::{Future, poll_fn},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    task::Poll,
    time::Duration,
};

use eidetica::{
    Database, DatabaseKey, ID, Instance, NewAccount, PrivateKey,
    backend::database::SqlxBackend,
    crdt::Doc,
    service::read_v1::{ReadClient, ReadError},
    state::{ReadScope, StateReader},
    store::DocStore,
};
use tokio::{
    process::{Child, Command},
    time::{sleep, timeout},
};

const RPC_TIMEOUT: Duration = Duration::from_secs(5);

fn daemon(dir: &Path, socket: &Path) -> Command {
    // Nextest archives may relocate the executable.
    let mut command = Command::new(
        std::env::var_os("NEXTEST_BIN_EXE_eidetica")
            .unwrap_or_else(|| env!("CARGO_BIN_EXE_eidetica").into()),
    );
    command
        .args(["daemon", "--backend", "sqlite", "--data-dir"])
        .arg(dir)
        .args(["--cache-backend", "inmemory", "--socket"])
        .arg(socket)
        .env_remove("EIDETICA_DEVICE_KEY_DIR")
        .env_remove("EIDETICA_DASHBOARD")
        .env_remove("EIDETICA_HTTP_SYNC_BIND")
        .env_remove("EIDETICA_SYNC_TICKETS")
        .kill_on_drop(true);
    command
}

struct Daemon {
    child: Child,
    log: PathBuf,
}

impl Daemon {
    async fn start(dir: &Path, socket: &Path, read_v1: bool) -> Self {
        let log = dir.join("daemon.log");
        let output = fs::File::create(&log).unwrap();
        let mut command = daemon(dir, socket);
        if read_v1 {
            command.arg("--read-v1");
        }
        let mut child = command
            .stdout(output.try_clone().unwrap())
            .stderr(Stdio::from(output))
            .spawn()
            .unwrap();
        let banner = if read_v1 {
            "Eidetica read v1 daemon listening on"
        } else {
            "Eidetica daemon listening on"
        };
        timeout(Duration::from_secs(15), async {
            loop {
                let contents = fs::read_to_string(&log).unwrap();
                assert!(child.try_wait().unwrap().is_none(), "{contents}");
                if contents.contains(banner) {
                    break;
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("daemon not ready: {}", fs::read_to_string(&log).unwrap()));
        Self { child, log }
    }

    async fn terminate(mut self, socket: &Path) {
        assert!(
            Command::new("kill")
                .args(["-TERM", &self.child.id().unwrap().to_string()])
                .status()
                .await
                .unwrap()
                .success()
        );
        let status = timeout(Duration::from_secs(15), self.child.wait())
            .await
            .expect("SIGTERM must drain within a bound")
            .unwrap();
        let log = fs::read_to_string(self.log).unwrap();
        assert!(status.success(), "daemon exited {status}: {log}");
        assert!(log.contains("Daemon shut down"), "{log}");
        assert!(!socket.exists(), "daemon left its socket behind");
    }
}

#[tokio::test]
async fn daemon_read_v1_capture_blob_and_restart() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path();
    let socket = data.join("run/service.sock");
    let key = DatabaseKey::new(PrivateKey::generate());
    let (id, database, expected, cid) = {
        let backend = SqlxBackend::open_sqlite_with_memory_cache(
            &data.join("eidetica.db"),
            Default::default(),
        )
        .await
        .unwrap();
        let (instance, _) =
            Instance::create_backend(Box::new(backend), NewAccount::passwordless("fixture-admin"))
                .await
                .unwrap();
        let db = Database::create(&instance, key.clone(), Doc::new())
            .await
            .unwrap();
        let tx = db.new_transaction().await.unwrap();
        tx.get_store::<DocStore>("fixture")
            .await
            .unwrap()
            .set_string("message", "persistent synthetic data")
            .await
            .unwrap();
        tx.commit().await.unwrap();
        let database = db.root_id().clone();
        let expected = StateReader::new(&instance, &key)
            .capture(&database, ReadScope::Verified)
            .await
            .unwrap();
        let cid = instance.put_blob(b"fixture blob").await.unwrap();
        (instance.id(), database, expected, cid)
    };
    let daemon = Daemon::start(data, &socket, true).await;
    assert_eq!(
        fs::metadata(socket.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&socket).unwrap().permissions().mode() & 0o777,
        0o660
    );
    let client = timeout(RPC_TIMEOUT, ReadClient::connect(&socket))
        .await
        .unwrap()
        .unwrap();
    let wrong_key = DatabaseKey::new(PrivateKey::generate());
    assert!(matches!(
        timeout(RPC_TIMEOUT, client.capture(&wrong_key, &database))
            .await
            .unwrap(),
        Err(ReadError::Denied)
    ));

    assert!(matches!(
        timeout(
            RPC_TIMEOUT,
            client.fetch_blob_range(&wrong_key, &database, &cid, 0..0),
        )
        .await
        .unwrap(),
        Err(ReadError::Denied)
    ));
    assert_eq!(
        timeout(
            RPC_TIMEOUT,
            client.fetch_blob_range(&key, &database, &cid, 8..12),
        )
        .await
        .unwrap()
        .unwrap(),
        Some(b"blob".to_vec())
    );
    let missing = ID::from_bytes(b"missing blob");
    assert!(matches!(
        timeout(
            RPC_TIMEOUT,
            client.fetch_blob_range(&key, &database, &missing, 0..1),
        )
        .await
        .unwrap(),
        Err(ReadError::BlobSyncDisabled)
    ));

    // Drop an SDK call after it first yields, then reuse the same connection.
    {
        let mut pending = std::pin::pin!(client.capture(&key, &database));
        poll_fn(|cx| {
            assert!(pending.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
    }
    let source = timeout(RPC_TIMEOUT, client.capture(&key, &database))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(source.at, expected);
    daemon.terminate(&socket).await;

    let daemon = Daemon::start(data, &socket, true).await;
    assert!(matches!(
        timeout(
            RPC_TIMEOUT,
            client.fetch_blob_range(&key, &database, &cid, 8..12),
        )
        .await
        .unwrap(),
        Err(ReadError::Incomplete)
    ));
    assert!(matches!(
        timeout(RPC_TIMEOUT, client.capture(&key, &database))
            .await
            .unwrap(),
        Err(ReadError::Incomplete)
    ));
    let new_client = timeout(RPC_TIMEOUT, ReadClient::connect(&socket))
        .await
        .unwrap()
        .unwrap();
    let restarted = timeout(RPC_TIMEOUT, new_client.capture(&key, &database))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(restarted.at, expected);
    assert_ne!(restarted.producer, source.producer);
    daemon.terminate(&socket).await;

    let daemon = Daemon::start(data, &socket, false).await;
    let legacy = timeout(
        RPC_TIMEOUT,
        Instance::connect(format!("unix://{}", socket.display())),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(legacy.id(), id);
    drop(legacy);
    daemon.terminate(&socket).await;
}

#[tokio::test]
async fn daemon_read_v1_rejects_other_modes() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("service.sock");
    for (args, conflict) in [
        (&["--dashboard"][..], "--dashboard"),
        (&["--http-sync-bind", "127.0.0.1:0"][..], "--http-sync-bind"),
        (&["--sync-ticket", "unused"][..], "--sync-ticket"),
        (
            &["init", "--username", "fixture", "--passwordless"][..],
            "daemon init",
        ),
    ] {
        let output = timeout(
            RPC_TIMEOUT,
            daemon(dir.path(), &socket)
                .arg("--read-v1")
                .args(args)
                .output(),
        )
        .await
        .unwrap()
        .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success() && stderr.contains("--read-v1") && stderr.contains(conflict),
            "{stderr}"
        );
        assert!(!socket.exists());
        assert!(!dir.path().join("eidetica.db").exists());
    }
}
