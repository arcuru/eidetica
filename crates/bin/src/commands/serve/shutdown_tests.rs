use std::future::IntoFuture;

use axum::{Json, routing::post};
use eidetica::{
    NewAccount,
    auth::AuthKey,
    backend::BackendImpl,
    crdt::Doc,
    sync::{
        Address, PeerId,
        protocol::{RequestContext, SyncRequest, SyncResponse},
    },
};
use tokio::{
    net::TcpListener,
    sync::{Notify, oneshot},
    task::{LocalSet, spawn_local},
    time::{sleep, timeout},
};

use super::*;

#[derive(Clone, Copy)]
enum Outcome {
    Clean,
    FlushFailure,
    FlushTimeout,
    DrainTimeout,
}

#[tokio::test]
async fn serve_shutdown_drains_browser_writes_with_peer_http_still_open() {
    exercise_shutdown(Outcome::Clean).await;
}

#[tokio::test]
async fn serve_shutdown_surfaces_flush_error_after_join_and_save() {
    exercise_shutdown(Outcome::FlushFailure).await;
}

#[tokio::test]
async fn serve_shutdown_surfaces_flush_timeout_after_join_and_save() {
    exercise_shutdown(Outcome::FlushTimeout).await;
}

#[tokio::test]
async fn serve_shutdown_surfaces_dashboard_drain_timeout_after_join_and_save() {
    exercise_shutdown(Outcome::DrainTimeout).await;
}

async fn exercise_shutdown(outcome: Outcome) {
    let exercise = async {
        let (instance, mut account) = new_instance().await;
        let (peer, _) = new_instance().await;
        let peer_id = PeerId::new(peer.id());
        let handler = http_sync_handler(&peer);
        let sending = Arc::new(Notify::new());
        let release_send = Arc::new(Notify::new());
        let peer_app = Router::new().route(
            "/api/v0",
            post({
                let sending = sending.clone();
                let release_send = release_send.clone();
                move |Json(request): Json<SyncRequest>| async move {
                    if matches!(&request, SyncRequest::SendEntries(entries) if !entries.is_empty())
                    {
                        sending.notify_one();
                        if matches!(outcome, Outcome::FlushFailure) {
                            return StatusCode::SERVICE_UNAVAILABLE.into_response();
                        }
                        release_send.notified().await;
                    }
                    Json(
                        handler
                            .handle_request(&request, &RequestContext::default())
                            .await,
                    )
                    .into_response()
                }
            }),
        );
        let peer_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer_listener.local_addr().unwrap();
        let peer_task = tokio::spawn(axum::serve(peer_listener, peer_app).into_future());

        let sync = instance.sync().unwrap();
        // A bound transport gives us a join observable while retaining a Sync
        // clone: its socket must have been released when serve returns.
        sync.register_transport(
            "http",
            HttpTransport::builder().bind("127.0.0.1:0".to_string()),
        )
        .await
        .unwrap();
        sync.accept_connections_on("http").await.unwrap();
        let transport_address = sync.get_server_address_for("http").await.unwrap();
        sync.register_peer(peer_id.public_key(), None)
            .await
            .unwrap();
        sync.add_peer_address(peer_id.public_key(), Address::http(peer_addr.to_string()))
            .await
            .unwrap();
        let db = account
            .create_database(Doc::new(), &account.get_default_key().unwrap())
            .await
            .unwrap();
        let tx = db.new_transaction().await.unwrap();
        tx.get_settings()
            .unwrap()
            .set_global_auth_key(AuthKey::active(None, Permission::Read))
            .await
            .unwrap();
        let entry = tx.commit().await.unwrap();
        sync.queue_entry_for_sync(&peer_id, db.root_id(), db.root_id())
            .unwrap();
        sync.queue_entry_for_sync(&peer_id, &entry, db.root_id())
            .unwrap();

        let admitted = Arc::new(Notify::new());
        let release_browser = Arc::new(Notify::new());
        let browser = web_router(instance.clone()).route(
            "/write",
            post({
                let admitted = admitted.clone();
                let release_browser = release_browser.clone();
                move || async move {
                    admitted.notify_one();
                    release_browser.notified().await;
                    StatusCode::OK
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let url = format!("http://{address}");
        let dir = tempfile::tempdir().unwrap();
        let (stop, stopping) = oneshot::channel::<()>();
        let deadline = match outcome {
            Outcome::Clean | Outcome::FlushFailure => Duration::from_secs(4),
            Outcome::DrainTimeout | Outcome::FlushTimeout => Duration::from_millis(750),
        };
        let server = spawn_local({
            let instance = instance.clone();
            let data_dir = dir.path().to_path_buf();
            async move {
                serve_until(
                    &instance,
                    listener,
                    browser,
                    &data_dir,
                    async {
                        stopping.await.unwrap();
                    },
                    deadline,
                )
                .await
                .map_err(|e| e.to_string())
            }
        });
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let admitted_request = if matches!(outcome, Outcome::Clean | Outcome::DrainTimeout) {
            let request = http.post(format!("{url}/write"));
            let task = tokio::spawn(request.send());
            admitted.notified().await;
            Some(task)
        } else {
            None
        };
        stop.send(()).unwrap();

        if matches!(outcome, Outcome::Clean) {
            let mut sending = Box::pin(sending.notified());
            timeout(Duration::from_secs(2), async {
                loop {
                    let response = tokio::select! {
                        _ = &mut sending => panic!("final flush started before the admitted browser write drained"),
                        result = http.post(format!("{url}/login")).header("Origin", &url)
                            .form(&[("username", "admin")]).send() => result.unwrap(),
                    };
                    if response.status() == StatusCode::SERVICE_UNAVAILABLE {
                        break;
                    }
                    sleep(Duration::from_millis(10)).await;
                }
            }).await.expect("browser admission did not close");
            release_browser.notify_one();
            assert_eq!(
                admitted_request.unwrap().await.unwrap().unwrap().status(),
                StatusCode::OK
            );
            sending.await;
            let response = http
                .post(format!("{url}/api/v0"))
                .json(&SyncRequest::SendEntries(Vec::new()))
                .send()
                .await
                .unwrap();
            assert!(matches!(
                response.json::<SyncResponse>().await.unwrap(),
                SyncResponse::Ack
            ));
            release_send.notify_one();
        } else if !matches!(outcome, Outcome::DrainTimeout) {
            sending.notified().await;
        }

        let result = server.await.unwrap();
        let saved = InMemory::load_from_file(dir.path().join("eidetica.json"))
            .await
            .unwrap();
        assert_eq!(saved.get(&entry).await.unwrap().id(), entry);
        assert!(
            TcpListener::bind(address).await.is_ok(),
            "serve listener outlived shutdown"
        );
        let engine_joined = TcpListener::bind(&transport_address).await.is_ok();
        match outcome {
            Outcome::Clean => {
                result.unwrap();
                assert_eq!(peer.backend().get(&entry).await.unwrap().id(), entry);
            }
            Outcome::FlushFailure => assert!(result.unwrap_err().contains("scheduled for retry")),
            Outcome::FlushTimeout => assert!(result.unwrap_err().contains("Timed out flushing")),
            Outcome::DrainTimeout => {
                assert!(
                    result
                        .unwrap_err()
                        .contains("dashboard requests did not drain")
                );
                assert!(
                    timeout(Duration::from_millis(20), sending.notified())
                        .await
                        .is_err(),
                    "final flush ran despite a failed dashboard drain"
                );
            }
        }
        assert!(engine_joined, "sync transport outlived serve shutdown");
        assert!(
            matches!(sync.queue_entry_for_sync(&peer_id, &entry, db.root_id()),
            Err(eidetica::Error::Sync(error)) if matches!(*error, SyncError::EngineClosed))
        );
        peer_task.abort();
        assert!(peer_task.await.unwrap_err().is_cancelled());
    };
    LocalSet::new()
        .run_until(timeout(Duration::from_secs(12), exercise))
        .await
        .expect("standalone serve shutdown must be bounded");
}

async fn new_instance() -> (Instance, AccountSession) {
    let (instance, account) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("admin"))
            .await
            .unwrap();
    instance.enable_sync().await.unwrap();
    (instance, account)
}
