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
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{Notify, Semaphore},
};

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
        assert_eq!(
            reqwest::get(format!("http://{address}/login")).await.unwrap().status(),
            reqwest::StatusCode::NOT_FOUND,
            "the peer sync listener must not serve a UI"
        );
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
}

impl DaemonChild {
    fn spawn_with_ticket(binary: &str, dir: &Path, ticket: &DatabaseTicket, args: &[&str]) -> Self {
        let data = dir.join("data");
        assert!(
            Command::new(binary)
                .args(["daemon", "--data-dir"])
                .arg(&data)
                .args(args)
                .args(["init", "--username", "admin", "--passwordless"])
                .status()
                .unwrap()
                .success()
        );
        let mut command = Command::new(binary);
        command
            .args(["daemon", "--sync-ticket"])
            .arg(ticket.to_string())
            .args(args);
        Self::spawn(command, dir)
    }

    fn spawn(mut command: Command, dir: &Path) -> Self {
        let socket = dir.join("service.sock");
        let log_path = dir.join("daemon.log");
        let log = std::fs::File::create(&log_path).unwrap();
        let process = command
            .arg("--data-dir")
            .arg(dir.join("data"))
            .arg("--socket")
            .arg(&socket)
            .stdout(log.try_clone().unwrap())
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap();
        Self {
            process,
            socket,
            log_path,
        }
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

    async fn wait(&mut self) {
        loop {
            if let Some(status) = self.process.try_wait().unwrap() {
                assert!(status.success(), "{}", self.log());
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

impl Drop for DaemonChild {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

#[tokio::test]
async fn daemon_json_write_survives_graceful_restart() {
    let Ok(binary) = std::env::var("EIDETICA_BIN") else {
        return;
    };
    tokio::time::timeout(Duration::from_secs(20), async {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir(&data).unwrap();
        let root = {
            let (instance, mut admin) = Instance::create_backend(
                Box::new(InMemory::new()),
                NewAccount::passwordless("admin"),
            )
            .await
            .unwrap();
            let db = admin
                .create_database(Doc::new(), &admin.get_default_key().unwrap())
                .await
                .unwrap();
            // Seed the account and database, but leave the marker for the socket client.
            instance
                .snapshot_to_path(data.join("eidetica.json"))
                .unwrap();
            db.root_id().clone()
        };
        let start = || {
            let mut command = Command::new(&binary);
            command.args([
                "daemon",
                "--backend",
                "inmemory",
                "--cache-backend",
                "inmemory",
            ]);
            DaemonChild::spawn(command, dir.path())
        };
        {
            let mut daemon = start();
            {
                let client = daemon.connect().await;
                let admin = client.login_account("admin", "").await.unwrap();
                let db = admin.open_database(&root).await.unwrap();
                let tx = db.new_transaction().await.unwrap();
                tx.get_store::<DocStore>("data")
                    .await
                    .unwrap()
                    .set_string("marker", "written over the socket")
                    .await
                    .unwrap();
                tx.commit().await.expect("daemon acknowledged the write");
            }
            daemon.terminate();
            daemon.wait().await;
            assert!(!daemon.socket.exists());
        }

        let mut daemon = start();
        {
            let client = daemon.connect().await;
            let admin = client.login_account("admin", "").await.unwrap();
            let db = admin.open_database(&root).await.unwrap();
            assert_eq!(
                db.get_store_viewer::<DocStore>("data")
                    .await
                    .unwrap()
                    .get_string("marker")
                    .await
                    .expect("acknowledged marker must survive restart"),
                "written over the socket"
            );
        }
        daemon.terminate();
        daemon.wait().await;
    })
    .await
    .expect("JSON daemon restart must be bounded");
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
        let dir = tempfile::tempdir().unwrap();
        let mut daemon = DaemonChild::spawn_with_ticket(&binary, dir.path(), &ticket, &[]);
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
async fn daemon_http_listener_survives_final_flush() {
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
        let dir = tempfile::tempdir().unwrap();
        let mut daemon = DaemonChild::spawn_with_ticket(
            &binary,
            dir.path(),
            &ticket,
            &[
                "--http-sync-bind",
                "127.0.0.1:0",
                "--backend",
                "inmemory",
                "--cache-backend",
                "inmemory",
            ],
        );
        let client = daemon.connect().await;
        let snapshot = dir.path().join("data/eidetica.json");
        let initial = std::fs::read(&snapshot).unwrap();
        let url = daemon
            .log()
            .lines()
            .find_map(|line| line.strip_prefix("HTTP sync listening on "))
            .expect("HTTP peer address")
            .to_string();
        let mut admin = client.login_account("admin", "").await.unwrap();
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
        while daemon.socket.exists() {
            daemon.assert_running();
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
        // A 100 Continue proves axum has admitted this request and is polling
        // its body. Withhold that body until the listening socket closes.
        let addr = url.strip_prefix("http://").unwrap();
        let mut admitted = TcpStream::connect(addr).await.unwrap();
        let body = serde_json::to_vec(&SyncRequest::SendEntries(Vec::new())).unwrap();
        let headers = format!(
            "POST /api/v0 HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n\
             Expect: 100-continue\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        admitted.write_all(headers.as_bytes()).await.unwrap();
        let mut interim = [0; 25];
        admitted.read_exact(&mut interim).await.unwrap();
        assert_eq!(&interim, b"HTTP/1.1 100 Continue\r\n\r\n");
        paused.store(false, Ordering::SeqCst);
        release.add_permits(1);
        while TcpStream::connect(addr).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        daemon.assert_running();
        assert_eq!(std::fs::read(&snapshot).unwrap(), initial);
        admitted.write_all(&body).await.unwrap();
        let mut reply = String::new();
        admitted.read_to_string(&mut reply).await.unwrap();
        assert!(reply.starts_with("HTTP/1.1 200 OK"), "{reply}");
        assert!(matches!(
            serde_json::from_str::<SyncResponse>(reply.split_once("\r\n\r\n").unwrap().1).unwrap(),
            SyncResponse::Ack
        ));
        daemon.wait().await;
        assert_ne!(std::fs::read(&snapshot).unwrap(), initial);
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
    .expect("HTTP listener final flush must be bounded");
}
