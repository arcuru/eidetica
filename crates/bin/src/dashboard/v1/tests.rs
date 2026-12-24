use std::{os::unix::fs::PermissionsExt, time::Duration};

use axum::http::{StatusCode, header};
use eidetica::{Instance, NewAccount, backend::database::InMemory, service::read_v1::ReadServer};
use serde_json::{Value, json};
use tokio::{
    io::AsyncReadExt,
    net::{TcpListener, UnixListener},
    sync::watch,
    time::timeout,
};

use super::*;

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

#[test]
fn probe_distinguishes_absent_and_unsupported_from_failed_metadata() {
    for (result, status) in [
        (Ok(None), "uninitialized"),
        (Err(ReadError::Unsupported), "unsupported"),
        (Err(ReadError::Limit), "disconnected"),
        (
            Err(ReadError::InvalidData("missing metadata result")),
            "disconnected",
        ),
        (Err(ReadError::Incomplete), "disconnected"),
    ] {
        assert_eq!(classify_metadata(result), Err(status));
    }
}

#[tokio::test]
async fn probe_router_negotiates_fresh_and_never_connects_for_other_routes() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = dir.path().join("read.sock");
    let sentinel = UnixListener::bind(&path).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = router(path.clone(), address);
    let gui = tokio::spawn(async move { axum::serve(listener, app).await });
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(CONNECT_TIMEOUT + TEST_TIMEOUT)
        .build()
        .unwrap();
    let origin = format!("http://{address}");

    const USERNAME: &str = "probe-test-user";
    const PASSWORD: &str = "probe-test-password";
    for request in [
        client.get(&origin),
        client.get(format!("{origin}/dashboard")),
        client.get(format!("{origin}/login")),
        client.get(format!("{origin}/unknown")),
        client
            .post(format!("{origin}/login"))
            .header(header::ORIGIN, &origin)
            .form(&[("username", USERNAME), ("password", PASSWORD)]),
    ] {
        let request = request.build().unwrap();
        let route = format!("{} {}", request.method(), request.url().path());
        let response = client.execute(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED, "{route}");
        assert!(!response.headers().contains_key(header::SET_COOKIE));
        let body = response.text().await.unwrap();
        assert!(
            !body.contains(USERNAME) && !body.contains(PASSWORD),
            "{route}"
        );
    }
    let rejected = client
        .get(format!("{origin}/health"))
        .header(header::HOST, "foreign.example")
        .send()
        .await
        .unwrap();
    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);

    // A connection stays queued for accept even if the dashboard drops its end.
    assert!(
        timeout(Duration::from_millis(100), sentinel.accept())
            .await
            .is_err(),
        "an unsupported route or a rejected Host connected to the daemon socket"
    );
    // Leave v1 negotiation stalled until HTTP returns; accepting and then
    // dropping the stream early would test a disconnect, not the deadline.
    let stall = async {
        let (mut stream, _) = sentinel.accept().await.unwrap();
        let mut preface = [0; 24];
        stream.read_exact(&mut preface).await.unwrap();
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        stream
    };
    let (response, stream) = tokio::join!(
        client.get(format!("{origin}/health")).send(),
        timeout(TEST_TIMEOUT, stall),
    );
    assert_health(
        response.unwrap(),
        StatusCode::SERVICE_UNAVAILABLE,
        "disconnected",
    )
    .await;
    drop(stream.unwrap());
    assert!(
        timeout(Duration::from_millis(100), sentinel.accept())
            .await
            .is_err()
    );
    drop(sentinel);
    std::fs::remove_file(&path).unwrap();

    let (instance, _) = Instance::create_backend(
        Box::new(InMemory::new()),
        NewAccount::passwordless(USERNAME),
    )
    .await
    .unwrap();
    for (metadata_enabled, status, code) in [
        (Some(false), "unsupported", StatusCode::SERVICE_UNAVAILABLE),
        (Some(true), "healthy", StatusCode::OK),
        (None, "disconnected", StatusCode::SERVICE_UNAVAILABLE),
        (Some(true), "healthy", StatusCode::OK),
    ] {
        let daemon = if let Some(enabled) = metadata_enabled {
            let server = ReadServer::bind(instance.clone(), &path).await.unwrap();
            let server = if enabled {
                server.with_instance_metadata()
            } else {
                server
            };
            let (stop, rx) = watch::channel(());
            Some((stop, tokio::spawn(server.run(rx))))
        } else {
            None
        };

        let response = client.get(format!("{origin}/health")).send().await.unwrap();
        assert_health(response, code, status).await;

        if code == StatusCode::SERVICE_UNAVAILABLE {
            // The GUI already owns this port. A bind-first startup would
            // return AddrInUse instead of the v1 probe refusal.
            let args = Args {
                socket: path.clone(),
                host: address.ip(),
                port: address.port(),
            };
            let error = timeout(TEST_TIMEOUT, run_v1(args))
                .await
                .unwrap()
                .unwrap_err();
            assert_eq!(error.to_string(), status);
        }

        if let Some((stop, task)) = daemon {
            drop(stop);
            timeout(TEST_TIMEOUT, task).await.unwrap().unwrap().unwrap();
        }
    }

    gui.abort();
    let _ = timeout(TEST_TIMEOUT, gui).await.unwrap();
}

async fn assert_health(response: reqwest::Response, code: StatusCode, status: &str) {
    assert_eq!(response.status(), code, "expected {status}");
    assert!(!response.headers().contains_key(header::SET_COOKIE));
    assert_eq!(
        response.json::<Value>().await.unwrap(),
        json!({"status": status, "backend": "daemon"})
    );
}
