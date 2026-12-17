use std::os::unix::fs::PermissionsExt;

use eidetica::{NewAccount, backend::database::InMemory, service::ServiceServer};

use super::*;

#[tokio::test]
async fn idle_session_sweep_retires_connection_and_returns_admission_slot() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let path = directory.path().join("service.sock");
    let (host, _) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("alice"))
            .await
            .unwrap();
    let server = ServiceServer::bind(host, &path).await.unwrap();
    let (stop, rx) = tokio::sync::watch::channel(());
    let server = tokio::spawn(server.run(rx));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let mut web = Web::new(format!("unix://{}", path.display()), address, IDLE_TIMEOUT);
    web.slots = Arc::new(Semaphore::new(1));
    let app = router(web.clone());
    let gui = tokio::spawn(async move { axum::serve(listener, app).await });
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(CONNECT_TIMEOUT)
        .build()
        .unwrap();
    let origin = format!("http://{address}");
    let sign_in = || async {
        let page = client.get(format!("{origin}/login")).send().await.unwrap();
        let cookie = cookie(&page).to_owned();
        let page = page.text().await.unwrap();
        let generation = page
            .split_once("name=\"generation\" value=\"")
            .unwrap()
            .1
            .split('"')
            .next()
            .unwrap();
        client
            .post(format!("{origin}/login"))
            .header("Cookie", cookie)
            .header("Origin", &origin)
            .form(&[("username", "alice"), ("generation", generation)])
            .send()
            .await
            .unwrap()
    };

    let first = sign_in().await;
    assert_eq!(first.status(), StatusCode::SEE_OTHER);
    let first_cookie = cookie(&first);
    let dashboard = || {
        client
            .get(format!("{origin}/dashboard"))
            .header("Cookie", first_cookie)
            .send()
    };
    assert_eq!(dashboard().await.unwrap().status(), StatusCode::OK);
    assert_eq!(sign_in().await.status(), StatusCode::SERVICE_UNAVAILABLE);
    let (session, connections) = {
        let mut browsers = web.browsers.lock().unwrap();
        let active = browsers.sessions.values_mut().next().unwrap();
        // Age the real session without a wall-clock delay or an HTTP lookup
        // that might evict it in place of the periodic sweep.
        active.last_seen = Instant::now() - web.idle;
        (
            Arc::downgrade(&active.session),
            active.session.connections.clone(),
        )
    };
    let sweeper = web.sweep();
    timeout(CONNECT_TIMEOUT, async {
        while session.upgrade().is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("idle session still owns its AccountSession");
    for connection in connections {
        assert!(connection.is_closed());
        assert!(connection.get_instance_metadata().await.is_err());
    }
    assert_eq!(dashboard().await.unwrap().status(), StatusCode::SEE_OTHER);
    assert_eq!(sign_in().await.status(), StatusCode::SEE_OTHER);

    sweeper.abort();
    gui.abort();
    let _ = sweeper.await;
    let _ = gui.await;
    drop(web);
    drop(stop);
    timeout(CONNECT_TIMEOUT, server)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

fn cookie(response: &reqwest::Response) -> &str {
    response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
}
