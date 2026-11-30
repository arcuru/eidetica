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

use std::path::Path;

use tokio::signal::unix::{SignalKind, signal};
use tracing_subscriber::EnvFilter;

use eidetica::Instance;
use eidetica::NewAccount;
use eidetica::instance::InstanceError;
use eidetica::service::ServiceServer;
use eidetica::service::default_socket_path;
use eidetica::service::read_v1::{LocalCapabilities, ReadServer};
use eidetica::sync::DatabaseTicket;
use eidetica::sync::transports::iroh::IrohTransport;

use crate::backend::{create_backend, open_instance};
use crate::cli::{BackendConfig, DaemonArgs, DaemonInitArgs};

/// Run the Eidetica daemon against an already-initialised backend.
///
/// Errors with a pointer to `eidetica daemon init` if the backend hasn't been
/// initialised yet (i.e. `Instance::open_backend` returns
/// [`InstanceError::NotInitialized`]).
pub async fn run(args: &DaemonArgs) -> Result<(), Box<dyn std::error::Error>> {
    let local = LocalCapabilities {
        administration: args.read_v1_local_admin,
        password_gated_credentials: args.read_v1_password_gated_credentials,
    };
    if args.read_v1_socket.is_none() && local != LocalCapabilities::default() {
        return Err("v1 local commands require --read-v1-socket".into());
    }
    if local.password_gated_credentials && args.dashboard {
        return Err(
            "password-gated v1 credentials cannot be served alongside the dashboard".into(),
        );
    }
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
    let (server, read_server) = bind_services(
        &instance,
        &socket_path,
        args.read_v1_socket.as_deref(),
        local,
    )
    .await?;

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

    instance.enable_sync().await?;
    let sync = instance.sync().ok_or("Sync not enabled on instance")?;
    let startup: eidetica::Result<String> = async {
        sync.register_transport("iroh", IrohTransport::builder())
            .await?;
        sync.accept_connections().await?;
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

    let web = web_listener.map(|listener| {
        let addr = listener.local_addr().expect("bound listener");
        println!("Dashboard listening on http://{addr}");
        (listener, super::serve::web_router(instance.clone(), false))
    });

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(());

    println!("Eidetica daemon listening on {}", socket_path.display());
    if let Some(path) = &args.read_v1_socket {
        println!("Read v1 listening on {}", path.display());
    }
    println!(
        "  Backend: {}",
        crate::backend::backend_label(&args.backend_config)
    );
    println!();
    println!("Connect with:");
    println!("  Instance::connect(\"unix://{}\")", socket_path.display());
    println!();
    println!("Press Ctrl+C to shutdown");

    let server = server.run(shutdown_rx);
    tokio::pin!(server);
    let mut read_shutdown = shutdown_tx.subscribe();
    let read_server = async move {
        if let Some(server) = read_server {
            server.run(read_shutdown).await
        } else {
            let _ = read_shutdown.changed().await;
            Ok(())
        }
    };
    tokio::pin!(read_server);
    let web_shutdown = shutdown_tx.subscribe();
    let web_server = async move {
        if let Some((listener, app)) = web {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                let mut rx = web_shutdown;
                let _ = rx.changed().await;
            })
            .await
        } else {
            let mut rx = web_shutdown;
            let _ = rx.changed().await;
            Ok(())
        }
    };
    tokio::pin!(web_server);

    let mut sigterm = signal(SignalKind::terminate()).expect("failed to set up SIGTERM handler");
    let mut sigint = signal(SignalKind::interrupt()).expect("failed to set up SIGINT handler");

    let stopped = tokio::select! {
        result = &mut server => Some(("service", result.map_err(|e| e.to_string()))),
        result = &mut read_server => Some(("read v1", result.map_err(|e| e.to_string()))),
        result = &mut web_server => Some(("dashboard", result.map_err(|e| e.to_string()))),
        _ = sigterm.recv() => None,
        _ = sigint.recv() => None,
    };
    drop(shutdown_tx);
    // Bound graceful drains. A cancelled server drops its listener; the
    // service owner removes only the socket identity it bound.
    let drain = std::time::Duration::from_secs(10);
    let (service_result, read_result, web_result) = tokio::join!(
        async {
            if stopped.as_ref().is_some_and(|(name, _)| *name == "service") {
                Ok(())
            } else {
                tokio::time::timeout(drain, &mut server)
                    .await
                    .map_err(|_| "service shutdown timed out".to_string())
                    .and_then(|r| r.map_err(|e| e.to_string()))
            }
        },
        async {
            if stopped.as_ref().is_some_and(|(name, _)| *name == "read v1") {
                Ok(())
            } else {
                tokio::time::timeout(drain, &mut read_server)
                    .await
                    .map_err(|_| "read v1 shutdown timed out".to_string())
                    .and_then(|r| r.map_err(|e| e.to_string()))
            }
        },
        async {
            if stopped
                .as_ref()
                .is_some_and(|(name, _)| *name == "dashboard")
            {
                Ok(())
            } else {
                tokio::time::timeout(drain, &mut web_server)
                    .await
                    .map_err(|_| "dashboard shutdown timed out".to_string())
                    .and_then(|r| r.map_err(|e| e.to_string()))
            }
        }
    );

    // ServiceServer owns socket and client teardown. Once it has stopped, no
    // new local writes can race the final flush. Keep the sync listener open
    // through that flush, then close its endpoint even if either operation
    // reports an error.
    let flush_timeout = std::time::Duration::from_secs(10);
    let sync_flush = match tokio::time::timeout(flush_timeout, instance.flush_sync()).await {
        Ok(result) => result,
        Err(_) => Err(eidetica::sync::SyncError::Network(
            "Timed out flushing daemon sync during shutdown".into(),
        )
        .into()),
    };
    let sync_stop = sync.stop_server().await;
    service_result?;
    read_result?;
    web_result?;
    if let Some((name, result)) = stopped {
        result.map_err(|e| format!("{name} listener failed: {e}"))?;
        return Err(format!("{name} listener stopped unexpectedly").into());
    }
    sync_flush?;
    sync_stop?;

    println!("Daemon shut down");
    Ok(())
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

async fn bind_services(
    instance: &Instance,
    legacy_socket: &Path,
    v1_socket: Option<&Path>,
    local: LocalCapabilities,
) -> eidetica::Result<(ServiceServer, Option<ReadServer>)> {
    let server = ServiceServer::bind(instance.clone(), legacy_socket).await?;
    let server = if local.password_gated_credentials {
        server.without_credentials()
    } else {
        server
    };
    let v1 = match v1_socket {
        Some(path) => Some(
            ReadServer::bind(instance.clone(), path)
                .await?
                .with_local_capabilities(local)?,
        ),
        None => None,
    };
    Ok((server, v1))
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
    use crate::cli::Backend;

    fn daemon_args(data_dir: &std::path::Path, socket: &std::path::Path) -> DaemonArgs {
        DaemonArgs {
            command: None,
            sync_tickets: Vec::new(),
            socket: Some(socket.to_path_buf()),
            read_v1_socket: None,
            read_v1_password_gated_credentials: false,
            read_v1_local_admin: false,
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
            },
        }
    }

    #[tokio::test]
    async fn daemon_v1_gate_closes_legacy_credentials() {
        use eidetica::service::read_v1::LocalClient;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("service.sock");
        let v1 = dir.path().join("v1.sock");
        let mut args = daemon_args(dir.path(), &path);
        args.read_v1_socket = Some(v1.clone());
        args.read_v1_password_gated_credentials = true;
        args.dashboard = true;
        assert!(
            run(&args)
                .await
                .unwrap_err()
                .to_string()
                .contains("dashboard")
        );

        let backend = create_backend(&args.backend_config).await.unwrap();
        let (instance, _) = Instance::create_backend(backend, NewAccount::passwordless("fixture"))
            .await
            .unwrap();
        let (legacy, v1_server) = bind_services(
            &instance,
            &path,
            Some(&v1),
            LocalCapabilities {
                password_gated_credentials: true,
                administration: false,
            },
        )
        .await
        .unwrap();
        let (stop, shutdown) = tokio::sync::watch::channel(());
        let legacy_task = tokio::spawn(legacy.run(shutdown));
        let v1_task = tokio::spawn(v1_server.unwrap().run(stop.subscribe()));
        let legacy = Instance::connect(format!("unix://{}", path.display()))
            .await
            .unwrap();
        assert!(legacy.login_account("fixture", "").await.is_err());
        let client = LocalClient::connect(v1).await.unwrap();
        assert!(client.capabilities().password_gated_credentials);
        assert!(client.login("fixture", "").await.is_ok());
        drop((client, legacy, stop));
        tokio::time::timeout(Duration::from_secs(3), async {
            legacy_task.await.unwrap().unwrap();
            v1_task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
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
        let v1 = dir.path().join("read.sock");
        args.read_v1_socket = Some(v1.clone());
        args.dashboard = true;
        args.dashboard_port = occupied.local_addr().unwrap().port();
        let result = tokio::time::timeout(Duration::from_secs(2), run(&args))
            .await
            .unwrap();
        assert!(result.is_err());
        assert!(!socket.exists());
        assert!(!v1.exists());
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
