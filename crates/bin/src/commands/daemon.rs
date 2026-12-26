//! Daemon command - runs the Eidetica local service (Unix socket).
//!
//! Two entry points:
//!
//! - [`run_init`] — `eidetica daemon init` — initialises a fresh instance with
//!   an explicit initial admin user. Fails if the backend is already
//!   initialised.
//! - [`run`] — `eidetica daemon` (no subcommand) — runs the daemon against an
//!   already-initialised backend. Fails with a pointer to `daemon init` if
//!   the backend is empty.

use std::{
    future::Future,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use axum::{
    Router,
    extract::State,
    http::StatusCode,
    middleware::{self, Next},
    response::{IntoResponse, Response},
};
use tokio::{
    net::TcpListener,
    signal::unix::{SignalKind, signal},
    sync::RwLock,
    task::JoinHandle,
};
use tracing_subscriber::EnvFilter;

use eidetica::Instance;
use eidetica::NewAccount;
use eidetica::instance::InstanceError;
use eidetica::service::ServiceServer;
use eidetica::service::default_socket_path;
use eidetica::sync::DatabaseTicket;
use eidetica::sync::transports::http::HttpTransport;
use eidetica::sync::transports::iroh::IrohTransport;

use super::serve::{http_sync_handler, web_router};
use crate::backend::{create_backend, open_instance, save_inmemory_snapshot};
use crate::cli::{Backend, BackendConfig, DaemonArgs, DaemonInitArgs};

/// Run the Eidetica daemon against an already-initialised backend.
///
/// Errors with a pointer to `eidetica daemon init` if the backend hasn't been
/// initialised yet (i.e. `Instance::open_backend` returns
/// [`InstanceError::NotInitialized`]).
pub async fn run(args: &DaemonArgs) -> Result<(), Box<dyn std::error::Error>> {
    init_tracing();

    // Create backend
    let backend = create_backend(&args.backend_config).await?;

    // Initialize Instance — load only. Map NotInitialized to a friendly
    // pointer at `daemon init`.
    let instance = match open_instance(&args.backend_config, backend).await {
        Ok(instance) => instance,
        Err(e) => {
            if let eidetica::Error::Instance(boxed) = &e
                && matches!(boxed.as_ref(), InstanceError::NotInitialized)
            {
                if args.backend_config.device_key_dir.is_some() {
                    return Err("Trial database has no instance metadata. Run `eidetica daemon init` only for a fresh disposable pair. If initialisation was interrupted, preserve both stores for inspection.".into());
                }
                return Err(format!(
                    "Backend at {} is not initialised.\nRun `eidetica daemon init --username <NAME> [--password PASS | --passwordless]` first.",
                    crate::backend::backend_label(&args.backend_config)
                )
                .into());
            }
            return Err(Box::new(e));
        }
    };
    tracing::info!("Instance initialized (device ID: {})", instance.id());

    // Determine socket path
    let socket_path = args.socket.clone().unwrap_or_else(default_socket_path);
    #[cfg(feature = "service-read-v1")]
    if args.read_v1 {
        return run_read_v1(instance, &socket_path, &args.backend_config).await;
    }
    let server = ServiceServer::bind(instance.clone(), &socket_path).await?;

    // Reserve the address before announcing readiness; no second backend is opened.
    // A bind failure drops the socket owner.
    let web_listener = if args.dashboard {
        Some(
            tokio::net::TcpListener::bind((args.dashboard_host.as_str(), args.dashboard_port))
                .await?,
        )
    } else {
        None
    };
    let shared_http_sync = web_listener.as_ref().is_some_and(|listener| {
        http_sync_shares_dashboard(
            listener.local_addr().expect("bound listener"),
            args.dashboard_port,
            args.http_sync_bind,
        )
    });

    instance.enable_sync().await?;
    let sync = instance.sync().ok_or("Sync not enabled on instance")?;
    let startup: eidetica::Result<String> = async {
        sync.register_transport("iroh", IrohTransport::builder())
            .await?;
        let mut http = HttpTransport::builder();
        if let Some(bind) = args.http_sync_bind
            && !shared_http_sync
        {
            http = http.bind(bind.to_string());
        }
        sync.register_transport("http", http).await?;
        // Start each required listener explicitly: accept_connections() allows
        // partial success, which would hide a failed HTTP bind behind Iroh.
        sync.accept_connections_on("iroh").await?;
        if args.http_sync_bind.is_some() && !shared_http_sync {
            sync.accept_connections_on("http").await?;
            println!(
                "HTTP sync listening on http://{}",
                sync.get_server_address_for("http").await?
            );
        }
        for ticket in &args.sync_tickets {
            sync.sync_with_ticket(&ticket.parse::<DatabaseTicket>()?)
                .await?;
        }
        sync.get_server_address_for("iroh").await
    }
    .await;
    let address = match startup {
        Ok(address) => address,
        Err(error) => {
            let _ = sync.stop_server().await;
            return Err(Box::new(error));
        }
    };
    tracing::info!(%address, "Daemon sync listener started");

    let dashboard = Arc::new(DashboardAdmission::default());
    let web = web_listener.map(|listener| {
        let addr = listener.local_addr().expect("bound listener");
        println!("Dashboard listening on http://{addr}");
        let app = web_router(instance.clone()).route_layer(middleware::from_fn_with_state(
            dashboard.clone(),
            dashboard_admission,
        ));
        let app = if shared_http_sync {
            println!("HTTP sync listening on http://{addr} (shared dashboard listener)");
            app.merge(HttpTransport::create_router(http_sync_handler(&instance)))
        } else {
            app
        };
        (listener, app)
    });

    let mut sigterm = signal(SignalKind::terminate()).expect("failed to set up SIGTERM handler");
    let mut sigint = signal(SignalKind::interrupt()).expect("failed to set up SIGINT handler");

    println!("Eidetica daemon listening on {}", socket_path.display());
    println!(
        "  Backend: {}",
        crate::backend::backend_label(&args.backend_config)
    );
    println!();
    println!("Connect with:");
    println!("  Instance::connect(\"unix://{}\")", socket_path.display());
    println!();
    println!("Press Ctrl+C to shutdown");

    serve_until_shutdown(
        &instance,
        &args.backend_config,
        server,
        web,
        dashboard,
        shared_http_sync,
        async {
            tokio::select! {
                _ = sigterm.recv() => {},
                _ = sigint.recv() => {},
            }
        },
    )
    .await
}

async fn serve_until_shutdown(
    instance: &Instance,
    config: &BackendConfig,
    server: ServiceServer,
    web: Option<(TcpListener, Router)>,
    dashboard: Arc<DashboardAdmission>,
    shared_http_sync: bool,
    shutdown: impl Future<Output = ()>,
) -> Result<(), Box<dyn std::error::Error>> {
    let sync = instance.sync().ok_or("Sync not enabled on instance")?;
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(());
    let mut server =
        tokio::spawn(async move { server.run(shutdown_rx).await.map_err(|e| e.to_string()) });
    let (web_shutdown_tx, web_shutdown) = tokio::sync::watch::channel(());
    let mut web_server = tokio::spawn(async move {
        if let Some((listener, app)) = web {
            let shutdown = async move {
                let mut rx = web_shutdown;
                let _ = rx.changed().await;
            };
            if shared_http_sync {
                HttpTransport::serve(listener, app, shutdown).await
            } else {
                axum::serve(
                    listener,
                    app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
                )
                .with_graceful_shutdown(shutdown)
                .await
            }
            .map_err(|e| e.to_string())
        } else {
            let mut rx = web_shutdown;
            let _ = rx.changed().await;
            Ok(())
        }
    });

    let stopped = tokio::select! {
        result = &mut server => Some(("service", result)),
        result = &mut web_server => Some(("dashboard", result)),
        () = shutdown => None,
        never = crate::backend::sqlite_maintenance(instance) => match never {},
    };
    drop(shutdown_tx);
    let drain = LISTENER_DRAIN;
    // Stop browser writes and wait for admitted requests before flushing. The
    // shared sync router stays served during the flush.
    let dashboard_result = dashboard.close_and_drain(drain).await;
    if !shared_http_sync {
        let _ = web_shutdown_tx.send(());
    }
    let (service_result, web_result) = tokio::join!(
        async {
            if stopped.as_ref().is_some_and(|(name, _)| *name == "service") {
                Ok(Ok(()))
            } else {
                drain_listener(&mut server, "service", drain).await
            }
        },
        async {
            if shared_http_sync
                || stopped
                    .as_ref()
                    .is_some_and(|(name, _)| *name == "dashboard")
            {
                Ok(())
            } else {
                drain_listener(&mut web_server, "dashboard", drain).await?
            }
        }
    );

    // ServiceServer owns socket and client teardown. Once it has stopped, no
    // new local writes can race the final flush. Keep the sync listener open
    // through that flush, then close its endpoint even if either operation
    // reports an error.
    let flush_timeout = Duration::from_secs(10);
    tracing::info!("Flushing daemon sync before closing sync listeners");
    let sync_flush = if dashboard_result.is_err() {
        Err(eidetica::sync::SyncError::Network(
            "Dashboard writes still active during shutdown".into(),
        )
        .into())
    } else {
        match tokio::time::timeout(flush_timeout, instance.flush_sync()).await {
            Ok(result) => result,
            Err(_) => Err(eidetica::sync::SyncError::Network(
                "Timed out flushing daemon sync during shutdown".into(),
            )
            .into()),
        }
    };
    drop(web_shutdown_tx);
    let shared_web_result = if shared_http_sync
        && !stopped
            .as_ref()
            .is_some_and(|(name, _)| *name == "dashboard")
    {
        drain_listener(&mut web_server, "dashboard", drain)
            .await
            .flatten()
    } else {
        Ok(())
    };
    let inmemory = matches!(config.backend, Backend::Inmemory);
    let sync_stop = if inmemory {
        // Do not let the loop select a new periodic sync or retry between
        // stopping its listeners and exiting. Wait for loop closure before
        // starting the timeout for independently admitted peer work.
        sync.stop_server_for_shutdown().await
    } else {
        sync.stop_server().await
    };
    // A listener's own error is returned after the service has joined its
    // handlers. A panic or forced abort does not prove that they stopped.
    let service_quiescent = service_result.is_ok()
        && stopped
            .as_ref()
            .is_none_or(|(name, result)| *name != "service" || result.is_ok());
    let sync_quiescence = if inmemory {
        tokio::time::timeout(drain, sync.drain_peer_work_for_shutdown())
            .await
            .map_err(|_| "sync writers did not drain before snapshot".to_string())
    } else {
        Ok(())
    };
    // Closed admission makes a successful drain conclusive. If the first
    // timed out, use a bounded fair wait rather than racing rejected requests
    // for the lock, and keep the initial timeout diagnostic either way.
    let dashboard_quiescence = if inmemory && dashboard_result.is_err() {
        dashboard
            .drain(drain)
            .await
            .map_err(|_| "dashboard writers did not drain before snapshot".to_string())
    } else {
        Ok(())
    };
    let writers_quiescent =
        service_quiescent && dashboard_quiescence.is_ok() && sync_quiescence.is_ok();
    let early_exit = stopped.map_or(Ok(()), |(name, result)| {
        result
            .map_err(|e| format!("{name} listener task failed: {e}"))?
            .map_err(|e| format!("{name} listener failed: {e}"))?;
        Err(format!("{name} listener stopped unexpectedly"))
    });
    finish_shutdown(
        instance,
        config,
        writers_quiescent,
        [
            service_result.flatten(),
            web_result,
            shared_web_result,
            dashboard_result,
            early_exit,
            sync_flush.map_err(|e| format!("sync flush: {e}")),
            sync_stop.map_err(|e| format!("sync listener stop: {e}")),
            sync_quiescence,
            dashboard_quiescence,
        ],
    )?;
    println!("Daemon shut down");
    Ok(())
}

fn finish_shutdown(
    instance: &Instance,
    config: &BackendConfig,
    writers_quiescent: bool,
    outcomes: impl IntoIterator<Item = Result<(), String>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let save = if !matches!(config.backend, Backend::Inmemory) {
        Ok(())
    } else if writers_quiescent {
        save_inmemory_snapshot(instance, config).map_err(|e| format!("InMemory snapshot: {e:?}"))
    } else {
        Err("InMemory snapshot not saved: writers did not quiesce".into())
    };
    let errors: Vec<_> = outcomes
        .into_iter()
        .chain([save])
        .filter_map(Result::err)
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; ").into())
    }
}

fn http_sync_shares_dashboard(
    mut bound_dashboard: SocketAddr,
    dashboard_port: u16,
    http_sync_bind: Option<SocketAddr>,
) -> bool {
    // Compare the configured port (including zero) and retain IPv6 scope.
    bound_dashboard.set_port(dashboard_port);
    http_sync_bind == Some(bound_dashboard)
}

const LISTENER_DRAIN: Duration = Duration::from_secs(10);

#[cfg(feature = "service-read-v1")]
async fn run_read_v1(
    instance: Instance,
    socket_path: &std::path::Path,
    backend_config: &BackendConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    use eidetica::service::read_v1::ReadServer;

    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;
    let server = ReadServer::bind(instance.clone(), socket_path).await?;
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(());
    let mut listener =
        tokio::spawn(async move { server.run(shutdown_rx).await.map_err(|e| e.to_string()) });

    println!(
        "Eidetica read v1 daemon listening on {}",
        socket_path.display()
    );
    println!(
        "  Backend: {}",
        crate::backend::backend_label(backend_config)
    );

    tokio::select! {
        result = &mut listener => {
            result.map_err(|e| format!("read v1 listener task failed: {e}"))?
                .map_err(|e| format!("read v1 listener failed: {e}"))?;
            return Err("read v1 listener stopped unexpectedly".into());
        }
        _ = sigterm.recv() => {}
        _ = sigint.recv() => {}
        never = crate::backend::sqlite_maintenance(&instance) => match never {},
    }
    drop(shutdown_tx);
    // Allow the input waits and Capture deadline to elapse before forcing exit.
    // The drain is shorter than the blob RPC deadline; an interrupted call
    // cannot complete successfully without a result and clean terminal status.
    let drain = Duration::from_secs(45);
    drain_listener(&mut listener, "read v1", drain).await??;
    println!("Daemon shut down");
    Ok(())
}

#[derive(Default)]
struct DashboardAdmission {
    closed: AtomicBool,
    active: RwLock<()>,
}

impl DashboardAdmission {
    async fn close_and_drain(&self, drain: Duration) -> Result<(), String> {
        // Close admission independently of the cancellable wait for handlers.
        self.closed.store(true, Ordering::Release);
        self.drain(drain)
            .await
            .map_err(|_| "dashboard requests did not drain before sync flush".to_string())
    }

    async fn drain(&self, timeout: Duration) -> Result<(), tokio::time::error::Elapsed> {
        let _drained = tokio::time::timeout(timeout, self.active.write()).await?;
        Ok(())
    }
}

/// Hold a read guard until a browser handler finishes, so shutdown can quiesce
/// local writes without stopping HTTP peer sync on the same listener.
async fn dashboard_admission(
    State(admission): State<Arc<DashboardAdmission>>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    let Ok(_active) = admission.active.try_read() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    // Check after taking the guard: anyone admitted before closure is counted.
    if admission.closed.load(Ordering::Acquire) {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    next.run(request).await
}

async fn drain_listener(
    task: &mut JoinHandle<Result<(), String>>,
    name: &str,
    timeout: Duration,
) -> Result<Result<(), String>, String> {
    match tokio::time::timeout(timeout, &mut *task).await {
        Ok(result) => result.map_err(|e| format!("{name} listener task failed: {e}")),
        Err(_) => {
            task.abort();
            let _ = task.await;
            Err(format!("{name} shutdown timed out"))
        }
    }
}

/// Initialise a fresh daemon instance with an initial admin user.
///
/// Builds the [`NewAccount`] from `--username` + one of `--password` /
/// `--passwordless` / an interactive double-prompt, then calls
/// [`Instance::create_backend`]. Exits after initialisation; the operator runs
/// `eidetica daemon` separately to actually serve the socket.
pub async fn run_init(
    args: &DaemonInitArgs,
    backend_args: &BackendConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    init_tracing();

    // Resolve the password choice. `--passwordless` and explicit `--password`
    // are mutually exclusive (enforced by clap); otherwise prompt twice.
    let new_account = if args.passwordless {
        NewAccount::passwordless(&args.username)
    } else if let Some(pw) = &args.password {
        NewAccount::with_password(&args.username, pw)
    } else {
        let pw = rpassword::prompt_password(format!(
            "Password for new admin user '{}': ",
            args.username
        ))?;
        let confirm = rpassword::prompt_password("Re-enter password: ")?;
        if pw != confirm {
            return Err("Passwords did not match.".into());
        }
        NewAccount::with_password(&args.username, pw)
    };

    let backend = create_backend(backend_args).await?;
    let initialized = match backend_args.device_key_dir.as_deref() {
        Some(directory) => {
            Instance::create_backend_with_device_key_dir(backend, new_account, directory).await
        }
        None => Instance::create_backend(backend, new_account).await,
    };
    let (instance, _user) = match initialized {
        Ok(pair) => pair,
        Err(e) => {
            if let eidetica::Error::Instance(boxed) = &e
                && matches!(boxed.as_ref(), InstanceError::InstanceAlreadyExists)
            {
                return Err(format!(
                    "Backend at {} is already initialised.\nUse `eidetica daemon` (no subcommand) to run the existing instance.",
                    crate::backend::backend_label(backend_args)
                )
                .into());
            }
            return Err(Box::new(e));
        }
    };

    save_inmemory_snapshot(&instance, backend_args)?;
    println!(
        "Eidetica instance initialised on {}",
        crate::backend::backend_label(backend_args)
    );
    println!("  Device ID:    {}", instance.id());
    println!("  Initial user: {}", args.username);
    println!();
    if backend_args.device_key_dir.is_some() {
        println!("Start `eidetica daemon` with the same --device-key-dir.");
    } else {
        println!("Start the daemon with: `eidetica daemon`");
    }

    Ok(())
}

fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::from_default_env().add_directive("eidetica=info".parse().unwrap()),
        )
        .try_init();
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    use super::*;
    use eidetica::sync::{
        Address, PeerId, SyncError,
        handler::SyncHandler,
        protocol::{SyncRequest, SyncResponse},
        transports::{SyncTransport, TransportBuilder},
    };
    use eidetica::{auth::crypto::PrivateKey, crdt::Doc};

    fn daemon_args(data_dir: &std::path::Path, socket: &std::path::Path) -> DaemonArgs {
        DaemonArgs {
            command: None,
            #[cfg(feature = "service-read-v1")]
            read_v1: false,
            sync_tickets: Vec::new(),
            http_sync_bind: None,
            socket: Some(socket.to_path_buf()),
            dashboard: false,
            dashboard_host: "127.0.0.1".into(),
            dashboard_port: 5942,
            backend_config: BackendConfig {
                cache_dir: None,
                cache_backend: None,
                backend: Backend::Inmemory,
                data_dir: Some(data_dir.to_path_buf()),
                postgres_url: None,
                device_key_dir: None,
                cache_bytes: None,
                cache_namespaces: 1024,
                blob_dir: None,
            },
        }
    }

    #[tokio::test]
    async fn daemon_inmemory_blob_init_reopens() {
        let dir = tempfile::tempdir().unwrap();
        let config = daemon_args(dir.path(), &dir.path().join("service.sock")).backend_config;
        let init = DaemonInitArgs {
            username: "admin".into(),
            passwordless: true,
            password: None,
        };
        run_init(&init, &config).await.unwrap();
        let backend = create_backend(&config).await.unwrap();
        let instance = open_instance(&config, backend)
            .await
            .expect("init must save its snapshot");
        instance.login_account("admin", "").await.unwrap();
    }

    #[tokio::test]
    async fn daemon_inmemory_blob_init_reports_save_error() {
        let dir = tempfile::tempdir().unwrap();
        let config = daemon_args(dir.path(), &dir.path().join("service.sock")).backend_config;
        let init = DaemonInitArgs {
            username: "admin".into(),
            passwordless: true,
            password: None,
        };
        std::fs::create_dir(dir.path().join("eidetica.json.tmp")).unwrap();
        let error = run_init(&init, &config)
            .await
            .expect_err("init must surface a failed snapshot save");
        assert!(
            matches!(error.downcast_ref::<eidetica::Error>(),
            Some(eidetica::Error::Backend(error)) if matches!(error.as_ref(),
                eidetica::backend::BackendError::FileIo { source }
                    if source.kind() == std::io::ErrorKind::IsADirectory
            )),
            "{error:?}"
        );
        assert!(!dir.path().join("eidetica.json").exists());
    }

    #[derive(Default)]
    struct DelayedPeer(AtomicBool);

    #[async_trait::async_trait]
    impl TransportBuilder for DelayedPeer {
        type Transport = Self;

        async fn build(self, _: Doc) -> eidetica::Result<(Self, Option<Doc>)> {
            Ok((self, None))
        }
    }

    #[async_trait::async_trait]
    impl SyncTransport for DelayedPeer {
        fn transport_type(&self) -> &'static str {
            "delayed"
        }

        fn can_handle_address(&self, address: &Address) -> bool {
            address.transport_type == self.transport_type()
        }

        async fn start_server(&self, _: Arc<dyn SyncHandler>) -> eidetica::Result<()> {
            Ok(())
        }

        async fn stop_server(&self) -> eidetica::Result<()> {
            self.0.store(true, Ordering::Relaxed);
            // The loop returns from stop with its periodic sync tick overdue.
            tokio::time::advance(Duration::from_secs(300)).await;
            Err(SyncError::Network("injected listener stop failure".into()).into())
        }

        async fn send_request(
            &self,
            _: &Address,
            _: &SyncRequest,
        ) -> eidetica::Result<SyncResponse> {
            if self.0.load(Ordering::Relaxed) {
                // A new round after stop would wait for the route deadline.
                std::future::pending().await
            } else {
                tokio::time::sleep(Duration::from_secs(1)).await;
                Err(SyncError::Network("peer did not accept flush".into()).into())
            }
        }

        fn is_server_running(&self) -> bool {
            !self.0.load(Ordering::Relaxed)
        }

        fn get_server_address(&self) -> eidetica::Result<String> {
            Ok("local".into())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn daemon_inmemory_blob_shutdown_reopens_after_delayed_peer() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("service.sock");
        let config = daemon_args(dir.path(), &socket).backend_config;
        let backend = create_backend(&config).await.unwrap();
        let (instance, _) = Instance::create_backend(backend, NewAccount::passwordless("admin"))
            .await
            .unwrap();
        save_inmemory_snapshot(&instance, &config).unwrap();
        let bytes = b"local blob after the initial snapshot".to_vec();
        let cid = instance.put_blob(bytes.clone()).await.unwrap();

        instance.enable_sync().await.unwrap();
        let sync = instance.sync().unwrap();
        sync.register_transport("delayed", DelayedPeer::default())
            .await
            .unwrap();
        sync.accept_connections_on("delayed").await.unwrap();
        let peer = PrivateKey::generate().public_key();
        sync.register_peer(&peer, None).await.unwrap();
        sync.add_peer_address(&peer, Address::new("delayed", "peer"))
            .await
            .unwrap();
        let root = sync.sync_tree_root_id();
        sync.add_tree_sync(&peer, root).await.unwrap();
        sync.queue_entry_for_sync(&PeerId::new(peer), root, root)
            .unwrap();

        let service = ServiceServer::bind(instance.clone(), &socket)
            .await
            .unwrap();
        let error = tokio::time::timeout(
            Duration::from_secs(360),
            serve_until_shutdown(
                &instance,
                &config,
                service,
                None,
                Arc::default(),
                false,
                async {},
            ),
        )
        .await
        .expect("daemon shutdown must complete")
        .unwrap_err()
        .to_string();
        assert!(error.contains("Flush had failures"), "{error}");
        assert!(error.contains("injected listener stop failure"), "{error}");
        let reopened = open_instance(&config, create_backend(&config).await.unwrap())
            .await
            .unwrap();
        assert_eq!(
            reopened.get_blob_local(&cid).await.unwrap(),
            Some(bytes),
            "{error}"
        );
    }

    #[tokio::test]
    async fn daemon_inmemory_blob_shutdown_reports_snapshot_failures() {
        let dir = tempfile::tempdir().unwrap();
        let config = daemon_args(dir.path(), &dir.path().join("service.sock")).backend_config;
        let backend = create_backend(&config).await.unwrap();
        let (instance, _) = Instance::create_backend(backend, NewAccount::passwordless("admin"))
            .await
            .unwrap();
        save_inmemory_snapshot(&instance, &config).unwrap();
        instance
            .put_blob(b"local blob before snapshot".to_vec())
            .await
            .unwrap();
        let snapshot = dir.path().join("eidetica.json");
        let failed_flush = || [Err("sync flush: injected send failure".into())];

        // A failed send must not hide a simultaneous snapshot failure.
        let staging = dir.path().join("eidetica.json.tmp");
        std::fs::create_dir(&staging).unwrap();
        let error = finish_shutdown(&instance, &config, true, failed_flush()).unwrap_err();
        let message = error.to_string();
        assert!(message.contains("injected send failure"), "{message}");
        assert!(message.contains("Is a directory"), "{message}");

        std::fs::remove_dir(&staging).unwrap();
        let persisted = std::fs::read(&snapshot).unwrap();
        let error =
            finish_shutdown(&instance, &config, false, [Err("drain failed".into())]).unwrap_err();
        assert!(error.to_string().contains("snapshot not saved"), "{error}");
        assert_eq!(std::fs::read(snapshot).unwrap(), persisted);
    }

    #[test]
    fn shared_http_sync_requires_matching_ipv6_scope() {
        let dashboard = "[fe80::1%2]:5942".parse().unwrap();
        assert!(http_sync_shares_dashboard(dashboard, 5942, Some(dashboard)));
        for bind in ["[fe80::1%3]:5942", "[fe80::1]:5942"] {
            assert!(!http_sync_shares_dashboard(
                dashboard,
                5942,
                Some(bind.parse().unwrap()),
            ));
        }
    }

    #[test]
    fn shared_http_sync_compares_configured_port_zero() {
        for (bound, configured) in [
            ("[fe80::1%2]:49152", "[fe80::1%2]:0"),
            ("127.0.0.1:49152", "127.0.0.1:0"),
        ] {
            let dashboard = bound.parse().unwrap();
            assert!(http_sync_shares_dashboard(
                dashboard,
                0,
                Some(configured.parse().unwrap()),
            ));
            assert!(!http_sync_shares_dashboard(dashboard, 0, Some(dashboard)));
            assert!(!http_sync_shares_dashboard(dashboard, 0, None));
        }
    }

    #[tokio::test]
    async fn daemon_bind_error_returns_within_a_bound() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let socket_parent = dir.path().join("not-a-directory");
        let socket_path = socket_parent.join("daemon.sock");
        tokio::fs::write(&socket_parent, b"not a directory")
            .await
            .unwrap();
        let backend = create_backend(&BackendConfig {
            cache_dir: None,
            cache_backend: None,
            backend: Backend::Inmemory,
            data_dir: Some(data_dir.clone()),
            postgres_url: None,
            device_key_dir: None,
            cache_bytes: None,
            cache_namespaces: 1024,
            blob_dir: None,
        })
        .await
        .unwrap();
        Instance::create_backend(backend, NewAccount::passwordless("admin"))
            .await
            .unwrap();

        let result = tokio::time::timeout(
            Duration::from_secs(1),
            run(&daemon_args(&data_dir, &socket_path)),
        )
        .await
        .expect("daemon startup failure must not hang");

        assert!(result.is_err());
        assert!(!socket_path.exists());
    }

    #[tokio::test]
    async fn dashboard_bind_failure_releases_socket() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("service.sock");
        let backend = create_backend(&BackendConfig {
            cache_dir: None,
            cache_backend: None,
            backend: Backend::Inmemory,
            data_dir: Some(dir.path().into()),
            postgres_url: None,
            device_key_dir: None,
            cache_bytes: None,
            cache_namespaces: 1024,
            blob_dir: None,
        })
        .await
        .unwrap();
        Instance::create_backend(backend, NewAccount::passwordless("admin"))
            .await
            .unwrap();
        let occupied = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let mut args = daemon_args(dir.path(), &socket);
        args.dashboard = true;
        args.dashboard_port = occupied.local_addr().unwrap().port();
        let result = tokio::time::timeout(Duration::from_secs(2), run(&args))
            .await
            .unwrap();
        assert!(result.is_err());
        assert!(!socket.exists());
    }

    #[tokio::test]
    async fn dashboard_drain_timeout_keeps_admission_closed() {
        let (instance, _) = Instance::create_backend(
            Box::new(eidetica::backend::database::InMemory::new()),
            NewAccount::passwordless("admin"),
        )
        .await
        .unwrap();
        instance.enable_sync().await.unwrap();
        let admission = Arc::new(DashboardAdmission::default());
        let admitted = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let app = {
            let admitted = admitted.clone();
            let release = release.clone();
            web_router(instance.clone())
                .route(
                    "/write",
                    axum::routing::post(move || {
                        let admitted = admitted.clone();
                        let release = release.clone();
                        async move {
                            admitted.notify_one();
                            release.acquire().await.unwrap().forget();
                            StatusCode::OK
                        }
                    }),
                )
                .route_layer(middleware::from_fn_with_state(
                    admission.clone(),
                    dashboard_admission,
                ))
                .merge(HttpTransport::create_router(http_sync_handler(&instance)))
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (shutdown, rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            HttpTransport::serve(listener, app, async {
                let _ = rx.await;
            })
            .await
            .unwrap();
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            let http = reqwest::Client::new();
            let browser = {
                let http = http.clone();
                let url = url.clone();
                tokio::spawn(async move { http.post(format!("{url}/write")).send().await.unwrap() })
            };
            admitted.notified().await;
            assert!(
                admission
                    .close_and_drain(Duration::from_millis(50))
                    .await
                    .is_err(),
                "dashboard admission must cover the handler's lifetime"
            );
            assert_eq!(
                http.post(format!("{url}/login"))
                    .header("Origin", &url)
                    .form(&[("username", "admin")])
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::SERVICE_UNAVAILABLE,
                "a drain timeout must not reopen dashboard admission"
            );
            let response = http
                .post(format!("{url}/api/v0"))
                .json(&eidetica::sync::protocol::SyncRequest::SendEntries(
                    Vec::new(),
                ))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert!(matches!(
                response
                    .json::<eidetica::sync::protocol::SyncResponse>()
                    .await
                    .unwrap(),
                eidetica::sync::protocol::SyncResponse::Ack
            ));
            let (drained, response) = tokio::join!(
                biased;
                admission.drain(Duration::from_secs(1)),
                async {
                    release.add_permits(1);
                    browser.await.unwrap()
                },
            );
            drained.expect("the second drain must wait for the admitted writer");
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                http.post(format!("{url}/login"))
                    .header("Origin", &url)
                    .form(&[("username", "admin")])
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
            assert_eq!(
                http.post(format!("{url}/api/v0"))
                    .json(&eidetica::sync::protocol::SyncRequest::SendEntries(
                        Vec::new()
                    ))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::OK
            );
            shutdown.send(()).unwrap();
            task.await.unwrap();
        })
        .await
        .expect("shared listener drain must remain bounded");
    }

    #[tokio::test]
    async fn http_sync_bind_failure_releases_socket() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("service.sock");
        let backend = create_backend(&BackendConfig {
            backend: Backend::Inmemory,
            data_dir: Some(dir.path().into()),
            postgres_url: None,
            cache_dir: None,
            cache_backend: None,
            device_key_dir: None,
            cache_bytes: None,
            cache_namespaces: 1024,
            blob_dir: None,
        })
        .await
        .unwrap();
        Instance::create_backend(backend, NewAccount::passwordless("admin"))
            .await
            .unwrap();
        let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut args = daemon_args(dir.path(), &socket);
        args.http_sync_bind = Some(occupied.local_addr().unwrap());
        let result = tokio::time::timeout(Duration::from_secs(5), run(&args))
            .await
            .unwrap();
        assert!(
            result.is_err(),
            "HTTP bind failure cannot be hidden by Iroh startup"
        );
        assert!(!socket.exists());
    }

    #[tokio::test]
    async fn concurrent_daemon_is_rejected_without_disturbing_owner() {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().join("data");
        let socket_parent = dir.path().join("runtime");
        tokio::fs::create_dir(&socket_parent).await.unwrap();
        tokio::fs::set_permissions(&socket_parent, std::fs::Permissions::from_mode(0o700))
            .await
            .unwrap();
        let socket_path = socket_parent.join("daemon.sock");
        let backend = create_backend(&BackendConfig {
            cache_dir: None,
            cache_backend: None,
            backend: Backend::Inmemory,
            data_dir: Some(data_dir.clone()),
            postgres_url: None,
            device_key_dir: None,
            cache_bytes: None,
            cache_namespaces: 1024,
            blob_dir: None,
        })
        .await
        .unwrap();
        let (instance, _admin) =
            Instance::create_backend(backend, NewAccount::passwordless("admin"))
                .await
                .unwrap();
        let owner = ServiceServer::bind(instance.clone(), &socket_path)
            .await
            .unwrap();
        let expected_id = instance.id();
        let (shutdown, rx) = tokio::sync::watch::channel(());
        let owner_task = tokio::spawn(owner.run(rx));

        let result = tokio::time::timeout(
            Duration::from_secs(1),
            run(&daemon_args(&data_dir, &socket_path)),
        )
        .await
        .expect("concurrent daemon startup must be bounded");

        assert!(result.is_err());
        let client = tokio::time::timeout(
            Duration::from_secs(1),
            Instance::connect(format!("unix://{}", socket_path.display())),
        )
        .await
        .expect("the original daemon must answer within a bound")
        .expect("the original daemon must still serve protocol requests");
        assert_eq!(client.id(), expected_id);
        drop(client);
        drop(shutdown);
        owner_task.await.unwrap().unwrap();
        assert!(!socket_path.exists());
    }
}
