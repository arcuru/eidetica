//! The service integration derivation sets EIDETICA_EXTERNAL_SOCKET to exercise
//! the *external* daemon binary; ordinary unit runs have no external daemon.

use axum::{Json, Router, routing::post};
use eidetica::{
    Instance, NewAccount,
    account::SyncSettings,
    auth::{AuthKey, Permission},
    backend::database::InMemory,
    crdt::Doc,
    store::DocStore,
    sync::{
        Address, DatabaseTicket,
        handler::{SyncHandler, SyncHandlerImpl},
        protocol::{RequestContext, SyncRequest, SyncResponse, SyncTreeRequest},
        transports::http::HttpTransport,
    },
};
use std::{
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Notify, Semaphore};

#[tokio::test]
async fn socket_write_visible_to_dashboard() {
    let Ok(socket) = std::env::var("EIDETICA_EXTERNAL_SOCKET") else {
        return;
    };
    let instance = eidetica::Instance::connect(format!("unix://{socket}"))
        .await
        .expect("connect to real daemon");
    let mut admin = instance.login_account("admin", "").await.expect("login");
    let mut settings = eidetica::crdt::Doc::new();
    settings.set("name", "socket_written_database");
    let key = admin.get_default_key().expect("default key");
    let db = admin
        .create_database(settings, &key)
        .await
        .expect("write over socket");
    std::fs::write(
        std::env::var("EIDETICA_EXTERNAL_DB_ID_FILE").expect("result path"),
        db.root_id().to_string(),
    )
    .expect("record ID for dashboard assertion");
}

async fn public_database(instance: &Instance, username: &str) -> eidetica::Database {
    let mut user = instance.login_account(username, "").await.unwrap();
    let key = user.get_default_key().unwrap();
    let db = user.create_database(Doc::new(), &key).await.unwrap();
    let tx = db.new_transaction().await.unwrap();
    tx.get_settings()
        .unwrap()
        .set_global_auth_key(AuthKey::active(None, Permission::Read))
        .await
        .unwrap();
    tx.get_settings()
        .unwrap()
        .set_auth_key(
            &instance.id(),
            AuthKey::active(Some("device"), Permission::Admin(0)),
        )
        .await
        .unwrap();
    tx.get_store::<DocStore>("data")
        .await
        .unwrap()
        .set_string("marker", "daemon HTTP sync")
        .await
        .unwrap();
    tx.commit().await.unwrap();
    db.share().await.unwrap();
    db
}

#[tokio::test]
async fn daemon_http_inbound_sync() {
    let Ok(socket) = std::env::var("EIDETICA_EXTERNAL_SOCKET") else {
        return;
    };
    let address = std::env::var("EIDETICA_EXTERNAL_HTTP_BIND").expect("HTTP bind for integration");
    tokio::time::timeout(Duration::from_secs(10), async {
        let daemon = Instance::connect(format!("unix://{socket}")).await.unwrap();
        let mut admin = daemon.login_account("admin", "").await.unwrap();
        let private = admin
            .create_database(Doc::new(), &admin.get_default_key().unwrap())
            .await
            .unwrap();
        private.share().await.unwrap();
        let denied = reqwest::Client::new()
            .post(format!("http://{address}/api/v0"))
            .json(&SyncRequest::SyncTree(SyncTreeRequest {
                tree_id: private.root_id().clone(),
                our_tips: Vec::new().into(),
                peer_pubkey: None,
                requesting_key: None,
                requesting_key_name: None,
                requested_permission: None,
                metadata: None,
                auth: None,
                dependency_path: Vec::new(),
                bounds: None,
            }))
            .send()
            .await
            .unwrap()
            .json::<SyncResponse>()
            .await
            .unwrap();
        assert!(
            matches!(&denied, SyncResponse::Error(message) if message.starts_with("Authentication required:")),
            "private database must refuse anonymous HTTP sync: {denied:?}"
        );
        let db = public_database(&daemon, "admin").await;
        let (peer, _) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("peer"))
                .await
                .unwrap();
        peer.enable_sync().await.unwrap();
        let sync = peer.sync().unwrap();
        sync.register_transport("http", HttpTransport::builder())
            .await
            .unwrap();
        sync.sync_with_peer(&Address::http(address), Some(db.root_id()))
            .await
            .unwrap();
        let copied = eidetica::Database::open(&peer, db.root_id()).await.unwrap();
        assert_eq!(
            copied
                .get_store_viewer::<DocStore>("data")
                .await
                .unwrap()
                .get_string("marker")
                .await
                .unwrap(),
            "daemon HTTP sync"
        );
        assert_eq!(
            copied.snapshot().await.unwrap(),
            db.snapshot().await.unwrap()
        );
    })
    .await
    .expect("inbound daemon HTTP sync must complete within a bound");
}

struct DaemonChild {
    process: Child,
    socket: PathBuf,
    log_path: PathBuf,
    dir: tempfile::TempDir,
}

impl DaemonChild {
    fn spawn(binary: &str, ticket: &DatabaseTicket, args: &[&str]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        assert!(
            Command::new(binary)
                .args(["daemon", "--data-dir"])
                .arg(&data)
                .args(["init", "--username", "admin", "--passwordless"])
                .status()
                .unwrap()
                .success()
        );
        let ticket = ticket.to_string();
        let mut startup = vec!["--sync-ticket", ticket.as_str()];
        startup.extend_from_slice(args);
        Self::start(binary, dir, &startup)
    }

    fn start(binary: &str, dir: tempfile::TempDir, args: &[&str]) -> Self {
        let socket = dir.path().join("service.sock");
        let log_path = dir.path().join("daemon.log");
        let process = Self::launch(binary, dir.path(), args);
        Self {
            process,
            socket,
            log_path,
            dir,
        }
    }

    fn launch(binary: &str, dir: &Path, args: &[&str]) -> Child {
        let log = std::fs::File::create(dir.join("daemon.log")).unwrap();
        Command::new(binary)
            .args(["daemon", "--data-dir"])
            .arg(dir.join("data"))
            .arg("--socket")
            .arg(dir.join("service.sock"))
            .args(args)
            .stdout(log.try_clone().unwrap())
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap()
    }

    fn log(&self) -> String {
        std::fs::read_to_string(&self.log_path).unwrap()
    }

    fn assert_running(&mut self) {
        if let Some(status) = self.process.try_wait().unwrap() {
            panic!("daemon exited {status}: {}", self.log());
        }
    }

    async fn connect(&mut self) -> Instance {
        loop {
            self.assert_running();
            if let Ok(client) = Instance::connect(format!("unix://{}", self.socket.display())).await
            {
                return client;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    fn terminate(&self) {
        assert!(
            Command::new("kill")
                .args(["-TERM", &self.process.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
    }

    async fn exit_status(&mut self) -> ExitStatus {
        loop {
            if let Some(status) = self.process.try_wait().unwrap() {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn wait(&mut self) {
        assert!(self.exit_status().await.success(), "{}", self.log());
    }

    async fn restart(&mut self, binary: &str, args: &[&str]) -> Instance {
        self.terminate();
        self.wait().await;
        self.process = Self::launch(binary, self.dir.path(), args);
        self.connect().await
    }
}

impl Drop for DaemonChild {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

async fn seed_inmemory_daemon() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("data");
    std::fs::create_dir(&data).unwrap();
    let (instance, _admin) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
            .await
            .unwrap();
    instance
        .backend()
        .local_engine()
        .unwrap()
        .as_any()
        .downcast_ref::<InMemory>()
        .unwrap()
        .save_to_file(data.join("eidetica.json"))
        .unwrap();
    dir
}

#[tokio::test]
async fn daemon_inmemory_blob_put_and_gc_survive_restart() {
    let binary = std::env::var("NEXTEST_BIN_EXE_eidetica")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_eidetica").into());
    tokio::time::timeout(Duration::from_secs(45), async {
        let args = ["--backend", "inmemory", "--cache-backend", "inmemory"];
        let mut daemon = DaemonChild::start(&binary, seed_inmemory_daemon().await, &args);
        let bytes = b"persisted blob".to_vec();
        let client = daemon.connect().await;
        let _admin = client.login_account("admin", "").await.unwrap();
        let cid = client.put_blob(bytes.clone()).await.unwrap();

        let client = daemon.restart(&binary, &args).await;
        let _admin = client.login_account("admin", "").await.unwrap();
        assert_eq!(client.get_blob(&cid).await.unwrap(), Some(bytes));
        let report = client
            .gc_blobs(eidetica::GcOptions {
                min_age_ms: 0,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(report.evicted_count, 1);

        let client = daemon.restart(&binary, &args).await;
        let _admin = client.login_account("admin", "").await.unwrap();
        assert!(client.get_blob(&cid).await.unwrap().is_none());
        daemon.terminate();
        daemon.wait().await;
    })
    .await
    .expect("in-memory daemon restart must be bounded");
}

#[tokio::test]
async fn daemon_inmemory_blob_restart_with_backpressured_shared_http() {
    use eidetica::sync::protocol::BlobRangeRequest;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let binary = std::env::var("EIDETICA_BIN")
        .or_else(|_| std::env::var("NEXTEST_BIN_EXE_eidetica"))
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_eidetica").into());
    tokio::time::timeout(Duration::from_secs(90), async {
        let args = ["--backend", "inmemory", "--cache-backend", "inmemory", "--dashboard", "--dashboard-port", "0", "--http-sync-bind", "127.0.0.1:0"];
        let mut daemon = DaemonChild::start(&binary, seed_inmemory_daemon().await, &args);
        let client = daemon.connect().await;
        let _admin = client.login_account("admin", "").await.unwrap();
        assert!(daemon.log().contains("shared dashboard listener"));
        let addr = daemon.log().lines().find_map(|line| line.strip_prefix("Dashboard listening on http://")).unwrap().parse().unwrap();
        let len = 8 * 1024 * 1024;
        let cid = client.put_blob(vec![7; len]).await.unwrap();
        let request = serde_json::to_string(&BlobRangeRequest { cid, start: 0, end: len as u64 }).unwrap();
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(8192).unwrap();
        let mut peer = socket.connect(addr).await.unwrap();
        peer.write_all(format!("POST /api/v0/blob HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{request}", request.len()).as_bytes()).await.unwrap();
        let mut peer = BufReader::new(peer);
        let mut status = String::new();
        peer.read_line(&mut status).await.unwrap();
        assert!(status.starts_with("HTTP/1.1 200 "), "{status}");
        let bytes = b"acknowledged while HTTP is blocked".to_vec();
        let saved = client.put_blob(bytes.clone()).await.unwrap();
        let reopened = daemon.restart(&binary, &args).await;
        let _admin = reopened.login_account("admin", "").await.unwrap();
        assert_eq!(reopened.get_blob(&saved).await.unwrap(), Some(bytes));
        drop(peer);
        daemon.terminate();
        daemon.wait().await;
    }).await.expect("stalled blob reader must not block daemon restart");
}

#[tokio::test]
async fn daemon_inmemory_blob_shutdown_reports_save_error() {
    let binary = std::env::var("NEXTEST_BIN_EXE_eidetica")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_eidetica").into());
    tokio::time::timeout(Duration::from_secs(30), async {
        let args = ["--backend", "inmemory", "--cache-backend", "inmemory"];
        let mut daemon = DaemonChild::start(&binary, seed_inmemory_daemon().await, &args);
        let client = daemon.connect().await;
        let admin = client.login_account("admin", "").await.unwrap();
        client
            .put_blob(b"must not report a successful shutdown".to_vec())
            .await
            .unwrap();
        let snapshot = daemon.dir.path().join("data/eidetica.json");
        let original = std::fs::read(&snapshot).unwrap();
        std::fs::create_dir(snapshot.with_extension("json.tmp")).unwrap();
        drop(admin);
        drop(client);
        daemon.terminate();
        assert!(!daemon.exit_status().await.success(), "{}", daemon.log());
        assert!(daemon.log().contains("Is a directory"), "{}", daemon.log());
        assert!(!daemon.log().contains("Daemon shut down"));
        assert_eq!(std::fs::read(snapshot).unwrap(), original);
    })
    .await
    .expect("in-memory daemon shutdown must be bounded");
}

#[tokio::test]
async fn daemon_http_outbound_without_listener() {
    let Ok(binary) = std::env::var("EIDETICA_BIN") else {
        return;
    };
    tokio::time::timeout(Duration::from_secs(15), async {
        let (peer, _) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("peer"))
                .await
                .unwrap();
        peer.enable_sync().await.unwrap();
        let db = public_database(&peer, "peer").await;
        let sync = peer.sync().unwrap();
        sync.register_transport("http", HttpTransport::builder().bind("127.0.0.1:0"))
            .await
            .unwrap();
        sync.accept_connections_on("http").await.unwrap();
        let ticket = DatabaseTicket::with_addresses(
            db.root_id().clone(),
            vec![Address::http(format!(
                "http://{}",
                sync.get_server_address_for("http").await.unwrap()
            ))],
        );
        let mut daemon = DaemonChild::spawn(&binary, &ticket, &[]);
        let client = daemon.connect().await;
        let admin = client.login_account("admin", "").await.unwrap();
        let copied = eidetica::Database::open(&client, db.root_id())
            .await
            .unwrap();
        // Read the transferred immutable entries directly: rebuilding a cold
        // client-side Store cache would require Write on this Read-only DB.
        for entry in db.get_all_entries().await.unwrap() {
            assert_eq!(
                client.backend().get(&entry.id()).await.unwrap().id(),
                entry.id()
            );
        }
        assert_eq!(
            copied.snapshot().await.unwrap(),
            db.snapshot().await.unwrap()
        );
        let log = daemon.log();
        assert!(!log.contains("HTTP sync listening"));
        assert!(
            log.lines().any(|line| line.contains("WARN")
                && line.contains("Attempting plaintext HTTP sync request")),
            "outbound plaintext warning missing from daemon log: {log}"
        );
        drop(copied);
        drop(admin);
        drop(client);
        daemon.terminate();
        daemon.wait().await;
        assert!(!daemon.socket.exists());
        sync.stop_server().await.unwrap();
    })
    .await
    .expect("outbound daemon HTTP bootstrap and shutdown must be bounded");
}

#[tokio::test]
async fn daemon_shared_http_listener_survives_final_flush() {
    let Ok(binary) = std::env::var("EIDETICA_BIN") else {
        return;
    };
    tokio::time::timeout(Duration::from_secs(20), async {
        let (peer, mut user) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("peer"))
                .await
                .unwrap();
        peer.enable_sync().await.unwrap();
        let db = user
            .create_database(Doc::new(), &user.get_default_key().unwrap())
            .await
            .unwrap();
        let tx = db.new_transaction().await.unwrap();
        tx.get_settings()
            .unwrap()
            .set_global_auth_key(AuthKey::active(None, Permission::Admin(0)))
            .await
            .unwrap();
        tx.commit().await.unwrap();
        db.share().await.unwrap();
        let handler = Arc::new(SyncHandlerImpl::new(
            peer.clone(),
            peer.sync().unwrap().sync_tree_root_id().clone(),
        ));
        let paused = Arc::new(AtomicBool::new(false));
        let sending = Arc::new(Notify::new());
        let release = Arc::new(Semaphore::new(0));
        let app = {
            let paused = paused.clone();
            let sending = sending.clone();
            let release = release.clone();
            Router::new().route(
                "/api/v0",
                post(move |Json(request): Json<SyncRequest>| {
                    let handler = handler.clone();
                    let paused = paused.clone();
                    let sending = sending.clone();
                    let release = release.clone();
                    async move {
                        if matches!(&request, SyncRequest::SendEntries(_))
                            && paused.load(Ordering::SeqCst)
                        {
                            sending.notify_one();
                            release.acquire().await.unwrap().forget();
                        }
                        Json(
                            handler
                                .handle_request(&request, &RequestContext::default())
                                .await,
                        )
                    }
                }),
            )
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ticket = DatabaseTicket::with_addresses(
            db.root_id().clone(),
            vec![Address::http(listener.local_addr().unwrap().to_string())],
        );
        let (peer_shutdown, rx) = tokio::sync::oneshot::channel::<()>();
        let peer_task = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = rx.await;
                })
                .await
                .unwrap();
        });
        let mut daemon = DaemonChild::spawn(
            &binary,
            &ticket,
            &[
                "--dashboard",
                "--dashboard-port",
                "0",
                "--http-sync-bind",
                "127.0.0.1:0",
            ],
        );
        let client = daemon.connect().await;
        let url = daemon
            .log()
            .lines()
            .find_map(|line| line.strip_prefix("Dashboard listening on "))
            .expect("shared dashboard address")
            .to_string();
        let mut admin = client.login_account("admin", "").await.unwrap();
        let bytes = b"blob from the shared daemon listener";
        let cid = client.put_blob(bytes.to_vec()).await.unwrap();
        let outbound = peer.sync().unwrap();
        outbound
            .register_transport("http", HttpTransport::builder())
            .await
            .unwrap();
        let address = Address::http(url.as_str());
        assert_eq!(
            outbound
                .query_blob_availability(&address, std::slice::from_ref(&cid))
                .await
                .unwrap(),
            [true]
        );
        assert_eq!(
            outbound
                .fetch_blob_range_from_peer(&address, &cid, 2..12)
                .await
                .unwrap()
                .as_deref(),
            Some(&bytes[2..12])
        );
        println!("BLOB_SHARED_DAEMON both POSTs reached the shared listener; verified range=10");
        let key = admin.get_default_key().unwrap();
        admin
            .track_database(db.root_id().clone(), &key, SyncSettings::on_commit())
            .await
            .unwrap();
        let local_db = admin.open_database(db.root_id()).await.unwrap();
        paused.store(true, Ordering::SeqCst);
        let tx = local_db.new_transaction().await.unwrap();
        tx.get_store::<DocStore>("data")
            .await
            .unwrap()
            .set_string("final", "flushed before close")
            .await
            .unwrap();
        let entry = tx.commit().await.unwrap();
        sending.notified().await;
        drop(local_db);
        drop(admin);
        drop(client);
        daemon.terminate();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_millis(200))
            .build()
            .unwrap();
        loop {
            daemon.assert_running();
            if let Ok(response) = http
                .post(format!("{url}/login"))
                .header("Origin", &url)
                .form(&[("username", "admin")])
                .send()
                .await
                && response.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE
                && !daemon.socket.exists()
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let response = http
            .post(format!("{url}/api/v0"))
            .json(&SyncRequest::SendEntries(Vec::new()))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert!(matches!(
            response.json::<SyncResponse>().await.unwrap(),
            SyncResponse::Ack
        ));
        paused.store(false, Ordering::SeqCst);
        release.add_permits(1);
        daemon.wait().await;
        assert_eq!(peer.backend().get(&entry).await.unwrap().id(), entry);
        assert!(
            http.post(format!("{url}/api/v0"))
                .json(&SyncRequest::SendEntries(Vec::new()))
                .send()
                .await
                .is_err()
        );
        peer_shutdown.send(()).unwrap();
        peer_task.await.unwrap();
    })
    .await
    .expect("shared listener final flush must be bounded");
}
