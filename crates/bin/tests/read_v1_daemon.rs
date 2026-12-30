#![cfg(feature = "service-read-v1")]

use std::{
    fs,
    future::{Future, poll_fn},
    net::SocketAddr,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    task::Poll,
    time::Duration,
};

use eidetica::{
    Database, DatabaseKey, Instance, NewAccount, PrivateKey, PublicKey,
    backend::database::{InMemory, SqlxBackend},
    crdt::Doc,
    service::read_v1::{ReadClient, ReadError, Source},
    state::{ReadScope, StateReader},
    store::DocStore,
    sync::{
        Address,
        protocol::{SyncRequest, SyncResponse},
        transports::http::HttpTransport,
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy, copy_bidirectional},
    net::{UnixListener, UnixStream},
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
    async fn start(dir: &Path, socket: &Path, read_v1: bool, peer: Option<SocketAddr>) -> Self {
        let log = dir.join("daemon.log");
        let output = fs::File::create(&log).unwrap();
        let mut command = daemon(dir, socket);
        if read_v1 {
            command.arg("--read-v1");
        }
        if let Some(bind) = peer {
            command.arg("--read-v1-peer-bind").arg(bind.to_string());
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
async fn daemon_read_v1_capture_and_restart() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path();
    let socket = data.join("run/service.sock");
    let local_key = DatabaseKey::new(PrivateKey::generate());
    let (id, key, database, expected, local_only) = {
        let backend = SqlxBackend::open_sqlite_with_memory_cache(
            &data.join("eidetica.db"),
            Default::default(),
        )
        .await
        .unwrap();
        let (instance, mut admin) =
            Instance::create_backend(Box::new(backend), NewAccount::passwordless("fixture-admin"))
                .await
                .unwrap();
        instance.enable_sync().await.unwrap();
        let signer = admin.get_default_key().unwrap();
        let key = DatabaseKey::new(admin.get_signing_key(&signer).unwrap());
        let db = admin.create_database(Doc::new(), &signer).await.unwrap();
        admin
            .set_sync_preferences(db.root_id(), true, false, None)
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
        let local = Database::create(&instance, local_key.clone(), Doc::new())
            .await
            .unwrap();
        instance.flush_sync().await.unwrap();
        (
            instance.id(),
            key,
            database,
            expected,
            local.root_id().clone(),
        )
    };
    let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bind = occupied.local_addr().unwrap();
    let failed = timeout(
        RPC_TIMEOUT,
        daemon(data, &socket)
            .args(["--read-v1", "--read-v1-peer-bind"])
            .arg(bind.to_string())
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains(&bind.to_string()));
    assert!(!String::from_utf8_lossy(&failed.stdout).contains("daemon listening"));
    assert!(!socket.exists());
    drop(occupied);

    let daemon = Daemon::start(data, &socket, true, Some(bind)).await;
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
    assert_eq!(client.advertised_read_operations(), ["capture"]);
    assert!(matches!(
        timeout(RPC_TIMEOUT, client.capture(&local_key, &database))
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

    timeout(
        RPC_TIMEOUT,
        check_peer(bind, &id, &client, &source, &key, &local_key, &local_only),
    )
    .await
    .unwrap();
    shutdown_with_stalled_capture(daemon, &socket, &key, &source).await;

    let daemon = Daemon::start(data, &socket, true, Some(bind)).await;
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

    let daemon = Daemon::start(data, &socket, true, None).await;
    let _unused = tokio::net::TcpListener::bind(bind).await.unwrap();
    timeout(RPC_TIMEOUT, async {
        let plain = ReadClient::connect(&socket).await.unwrap();
        assert_eq!(plain.advertised_read_operations(), ["capture"]);
        assert_eq!(plain.capture(&key, &database).await.unwrap().at, expected);
    })
    .await
    .unwrap();
    daemon.terminate(&socket).await;

    let daemon = Daemon::start(data, &socket, false, None).await;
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

// Pull exactly the cut returned over the Unix socket from the pinned device.
async fn check_peer(
    bind: SocketAddr,
    id: &PublicKey,
    client: &ReadClient,
    source: &Source,
    key: &DatabaseKey,
    local_key: &DatabaseKey,
    local_only: &eidetica::ID,
) {
    let database = source.database();
    let (replica, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless("fixture-peer"),
    )
    .await
    .unwrap();
    replica.enable_sync().await.unwrap();
    let sync = replica.sync().unwrap();
    sync.register_transport("http", HttpTransport::builder())
        .await
        .unwrap();
    sync.register_peer(id, None).await.unwrap();
    sync.add_peer_address(id, Address::http(bind.to_string()))
        .await
        .unwrap();
    // Even a valid Capture signer cannot pull an untracked database.
    let local = client.capture(local_key, local_only).await.unwrap();
    let untracked = sync
        .sync_tree_snapshot_with_peer_as(
            id,
            local_only,
            local.at.snapshot(),
            Some(local_key.signing_key()),
        )
        .await;
    assert!(untracked.is_err());
    assert!(Database::open(&replica, local_only).await.is_err());

    let snapshot = source.at.snapshot();
    let denied = sync
        .sync_tree_snapshot_with_peer_as(id, database, snapshot, Some(local_key.signing_key()))
        .await;
    assert!(denied.is_err());
    assert!(Database::open(&replica, database).await.is_err());
    let (pull, capture) = tokio::join!(
        sync.sync_tree_snapshot_with_peer_as(id, database, snapshot, Some(key.signing_key())),
        client.capture(key, database),
    );
    pull.unwrap();
    assert_eq!(&capture.unwrap(), source);
    let db = Database::open(&replica, database).await.unwrap();
    assert_eq!(&db.snapshot().await.unwrap(), source.at.snapshot());
    assert_eq!(
        db.get_store_viewer::<DocStore>("fixture")
            .await
            .unwrap()
            .get_string("message")
            .await
            .unwrap(),
        "persistent synthetic data"
    );
    // The peer route still accepts incoming Entries. Replay the known root
    // without advancing the Verified cut used by the restart check.
    let http = reqwest::Client::new();
    let root = db.get_entry(database).await.unwrap();
    let response = http
        .post(format!("http://{bind}/api/v0"))
        .json(&SyncRequest::SendEntries(vec![root]))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert!(matches!(
        response.json::<SyncResponse>().await.unwrap(),
        SyncResponse::Ack
    ));
    for path in [
        "login",
        "eidetica.service.v1.Reads/GetCapabilities",
        "eidetica.service.v1.Reads/Read",
    ] {
        let response = http
            .post(format!("http://{bind}/{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::NOT_FOUND);
    }
}

async fn shutdown_with_stalled_capture(
    daemon: Daemon,
    socket: &Path,
    key: &DatabaseKey,
    source: &Source,
) {
    // Relay the capability exchange, then hold the response to Capture until
    // we see this daemon's producer in the challenge. The SDK cannot sign yet.
    let path = socket.with_file_name("relay.sock");
    let relay = UnixListener::bind(&path).unwrap();
    let (reader, mut downstream, mut upstream) = timeout(RPC_TIMEOUT, async {
        let mut connect = std::pin::pin!(ReadClient::connect(&path));
        let (mut downstream, _) = tokio::select! {
            incoming = relay.accept() => incoming.unwrap(),
            result = &mut connect => panic!("unexpected connect result: {:?}", result.err()),
        };
        let mut upstream = UnixStream::connect(socket).await.unwrap();
        let reader = tokio::select! {
            result = &mut connect => result.unwrap(),
            _ = copy_bidirectional(&mut downstream, &mut upstream) => panic!("relay closed"),
        };
        (reader, downstream, upstream)
    })
    .await
    .unwrap();
    let mut stalled = std::pin::pin!(reader.capture(key, source.database()));
    let mut response = Vec::new();
    timeout(RPC_TIMEOUT, async {
        let (mut input, _) = downstream.split();
        let (mut output, mut send) = upstream.split();
        tokio::select! {
            result = &mut stalled => panic!("unexpected Capture result: {result:?}"),
            _ = copy(&mut input, &mut send) => panic!("reader disconnected"),
            _ = async {
                while !response.windows(16).any(|bytes| bytes == source.producer) {
                    assert_ne!(output.read_buf(&mut response).await.unwrap(), 0);
                }
            } => {}
        }
    })
    .await
    .unwrap();
    // Let HTTP/2 drain, but leave the SDK future unpolled through SIGTERM.
    downstream.write_all(&response).await.unwrap();
    let drain = async {
        let _ = copy_bidirectional(&mut downstream, &mut upstream).await;
    };
    timeout(Duration::from_secs(20), async {
        tokio::join!(daemon.terminate(socket), drain)
    })
    .await
    .unwrap();
    assert!(matches!(
        timeout(RPC_TIMEOUT, stalled).await.unwrap(),
        Err(ReadError::Incomplete)
    ));
}

#[tokio::test]
async fn daemon_read_v1_rejects_other_modes() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("service.sock");
    let missing_mode = timeout(
        RPC_TIMEOUT,
        daemon(dir.path(), &socket)
            .args(["--read-v1-peer-bind", "127.0.0.1:0"])
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        missing_mode.status.code(),
        Some(2),
        "expected CLI rejection"
    );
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
