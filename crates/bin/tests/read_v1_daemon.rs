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
    Database, DatabaseKey, Instance, NewAccount, PrivateKey,
    auth::{AuthKey, Permission},
    backend::database::SqlxBackend,
    crdt::Doc,
    service::read_v1::{ReadClient, ReadError},
    state::{ReadScope, StateReader},
    store::{DocStore, Table},
};
use tokio::{
    io::{self, AsyncReadExt},
    net::{UnixListener, UnixStream},
    process::{Child, Command},
    sync::oneshot,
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
    async fn start(dir: &Path, socket: &Path, flags: &[&str]) -> Self {
        let log = dir.join("daemon.log");
        let output = fs::File::create(&log).unwrap();
        let mut child = daemon(dir, socket)
            .args(flags)
            .stdout(output.try_clone().unwrap())
            .stderr(Stdio::from(output))
            .spawn()
            .unwrap();
        let banner = if flags.contains(&"--read-v1") {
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
async fn daemon_read_v1_capture_and_restart() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path();
    let socket = data.join("run/service.sock");
    let key = DatabaseKey::new(PrivateKey::generate());
    let (id, database, expected) = {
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
        (instance.id(), database, expected)
    };
    let daemon = Daemon::start(data, &socket, &["--read-v1"]).await;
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
    assert!(matches!(
        timeout(
            RPC_TIMEOUT,
            client.read_state(&key, &source.at, "fixture", 4096),
        )
        .await
        .unwrap(),
        Err(ReadError::Unsupported)
    ));
    daemon.terminate(&socket).await;

    let daemon = Daemon::start(data, &socket, &["--read-v1"]).await;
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

    let daemon = Daemon::start(data, &socket, &[]).await;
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
async fn daemon_read_v1_state_fixed_cuts_and_stalled_shutdown() {
    const FLAGS: &[&str] = &["--read-v1", "--read-v1-state"];
    const MAX_BYTES: usize = 2 * 1024 * 1024;

    let dir = tempfile::tempdir().unwrap();
    let data = dir.path();
    let socket = data.join("run/service.sock");
    let owner = DatabaseKey::new(PrivateKey::generate());
    let reader = DatabaseKey::new(PrivateKey::generate());
    let (database, a, b) = {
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
        let db = Database::create(&instance, owner, Doc::new())
            .await
            .unwrap();
        let read_key = reader.public_key();
        db.with_transaction(|tx| async move {
            tx.get_settings()?
                .set_auth_key(&read_key, AuthKey::active(None, Permission::Read))
                .await?;
            let rows = tx.get_store::<Table<String>>("transcript").await?;
            rows.set("z-last", "unchanged".into()).await?;
            rows.set("a-first", "old".into()).await?;
            tx.get_store::<DocStore>("large")
                .await?
                .set_string("body", "x".repeat(1024 * 1024))
                .await
        })
        .await
        .unwrap();
        let database = db.root_id().clone();
        let oracle = StateReader::new(&instance, &reader);
        let a = oracle
            .capture(&database, ReadScope::Verified)
            .await
            .unwrap();
        db.with_transaction(|tx| async move {
            tx.get_store::<DocStore>("unrelated").await?;
            tx.get_store::<Table<String>>("transcript")
                .await?
                .set("a-first", "new".into())
                .await
        })
        .await
        .unwrap();
        let b = oracle
            .capture(&database, ReadScope::Verified)
            .await
            .unwrap();
        assert_ne!(a, b);
        (database, a, b)
    };

    let daemon = Daemon::start(data, &socket, FLAGS).await;
    let (client, captured) = timeout(RPC_TIMEOUT, async {
        let client = ReadClient::connect(&socket).await.unwrap();
        let captured = client.capture(&reader, &database).await.unwrap();
        assert_eq!(captured.at, b);
        for (at, first) in [(&a, "old"), (&b, "new"), (&a, "old")] {
            let state = client
                .read_state(&reader, at, "transcript", MAX_BYTES)
                .await
                .unwrap();
            assert_eq!(&state.source.at, at);
            assert_eq!(state.source.producer, captured.producer);
            assert_eq!(
                state.table_rows::<String>().unwrap(),
                [
                    ("a-first".into(), first.into()),
                    ("z-last".into(), "unchanged".into())
                ]
            );
        }
        let wrong_key = DatabaseKey::new(PrivateKey::generate());
        assert!(matches!(
            client
                .read_state(&wrong_key, &a, "transcript", MAX_BYTES)
                .await,
            Err(ReadError::Denied)
        ));
        (client, captured)
    })
    .await
    .unwrap();

    // Forward enough for a provisional State chunk, then stop reading the daemon
    // during delivery. No completion can cross this relay until it is released.
    let relay_path = data.join("relay.sock");
    let relay = UnixListener::bind(&relay_path).unwrap();
    let (stalled, wait_stalled) = oneshot::channel();
    let (release, wait_release) = oneshot::channel();
    let target = socket.clone();
    let relay_task = tokio::spawn(async move {
        let (sk, _) = relay.accept().await.unwrap();
        let (mut request, mut response) = sk.into_split();
        let (mut server_response, mut server_request) =
            UnixStream::connect(target).await.unwrap().into_split();
        let read = async {
            const PREFIX: u64 = 96 * 1024;
            let n = io::copy(&mut (&mut server_response).take(PREFIX), &mut response)
                .await
                .unwrap();
            assert_eq!(n, PREFIX, "State ended before the relay could stall it");
            stalled.send(()).unwrap();
            wait_release.await.unwrap();
            // Drop the connection without forwarding the rest of the response.
        };
        tokio::select! {
            () = read => {}
            result = io::copy(&mut request, &mut server_request) => {
                panic!("SDK disconnected before the stalled response was dropped: {result:?}");
            }
        }
    });
    let stalled_client = timeout(RPC_TIMEOUT, ReadClient::connect(&relay_path))
        .await
        .unwrap()
        .unwrap();
    let mut pending = std::pin::pin!(stalled_client.read_state(&reader, &a, "large", MAX_BYTES));
    timeout(RPC_TIMEOUT, async {
        tokio::select! {
            ready = wait_stalled => ready.unwrap(),
            result = &mut pending => panic!("State did not stall: {result:?}"),
        }
    })
    .await
    .unwrap();
    // The client remains connected and the relay is still stalled during SIGTERM.
    daemon.terminate(&socket).await;
    release.send(()).unwrap();
    timeout(RPC_TIMEOUT, relay_task).await.unwrap().unwrap();
    assert!(matches!(
        timeout(RPC_TIMEOUT, pending).await.unwrap(),
        Err(ReadError::Incomplete)
    ));

    let daemon = Daemon::start(data, &socket, FLAGS).await;
    timeout(RPC_TIMEOUT, async {
        assert!(matches!(
            client
                .read_state(&reader, &a, "transcript", MAX_BYTES)
                .await,
            Err(ReadError::Incomplete)
        ));
        let fresh = ReadClient::connect(&socket).await.unwrap();
        let state = fresh
            .read_state(&reader, &a, "transcript", MAX_BYTES)
            .await
            .unwrap();
        assert_eq!(state.source.at, a);
        assert_ne!(state.source.producer, captured.producer);
    })
    .await
    .unwrap();
    daemon.terminate(&socket).await;
}

#[tokio::test]
async fn daemon_read_v1_rejects_other_modes() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("service.sock");
    for (args, conflict) in [
        (&["--read-v1", "--dashboard"][..], "--dashboard"),
        (
            &["--read-v1", "--http-sync-bind", "127.0.0.1:0"][..],
            "--http-sync-bind",
        ),
        (
            &["--read-v1", "--sync-ticket", "unused"][..],
            "--sync-ticket",
        ),
        (
            &[
                "--read-v1",
                "init",
                "--username",
                "fixture",
                "--passwordless",
            ][..],
            "daemon init",
        ),
        (&["--read-v1-state"][..], "required arguments"),
        (
            &[
                "--read-v1-state",
                "init",
                "--username",
                "fixture",
                "--passwordless",
            ][..],
            "required arguments",
        ),
        (
            &[
                "--read-v1",
                "--read-v1-state",
                "init",
                "--username",
                "fixture",
                "--passwordless",
            ][..],
            "daemon init",
        ),
    ] {
        let output = timeout(RPC_TIMEOUT, daemon(dir.path(), &socket).args(args).output())
            .await
            .unwrap()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !output.status.success()
                && stderr
                    .split_whitespace()
                    .any(|word| word.trim_matches('"') == "--read-v1")
                && stderr.contains(conflict),
            "{stderr}"
        );
        assert!(!socket.exists());
        assert!(!dir.path().join("eidetica.db").exists());
    }
}
