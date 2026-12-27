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

use std::time::Duration;
use tokio::signal::unix::{SignalKind, signal};
#[cfg(feature = "service-read-v1")]
use tokio::task::JoinHandle;
use tracing_subscriber::EnvFilter;

use eidetica::Instance;
use eidetica::NewAccount;
use eidetica::instance::InstanceError;
use eidetica::service::ServiceServer;
use eidetica::service::default_socket_path;
use eidetica::sync::DatabaseTicket;
use eidetica::sync::transports::http::HttpTransport;
use eidetica::sync::transports::iroh::IrohTransport;

use crate::backend::{ServerSnapshot, create_backend, open_instance};
use crate::cli::{BackendConfig, DaemonArgs, DaemonInitArgs};

// Allow the HTTP drain and endpoint close, but don't wait indefinitely for
// the stop command if the background engine is still busy with a failed flush.
const SYNC_STOP_TIMEOUT: Duration = Duration::from_secs(20);

/// Run the Eidetica daemon against an already-initialised backend.
///
/// Errors with a pointer to `eidetica daemon init` if the backend hasn't been
/// initialised yet (i.e. `Instance::open_backend` returns
/// [`InstanceError::NotInitialized`]).
pub async fn run(args: &DaemonArgs) -> Result<(), Box<dyn std::error::Error>> {
    init_tracing();

    let snapshot = ServerSnapshot::acquire(&args.backend_config).await?;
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

    instance.enable_sync().await?;
    let sync = instance.sync().ok_or("Sync not enabled on instance")?;
    let startup: eidetica::Result<String> = async {
        sync.register_transport("iroh", IrohTransport::builder())
            .await?;
        let mut http = HttpTransport::builder();
        if let Some(bind) = args.http_sync_bind {
            http = http.bind(bind.to_string());
        }
        sync.register_transport("http", http).await?;
        // Start each required listener explicitly: accept_connections() allows
        // partial success, which would hide a failed HTTP bind behind Iroh.
        sync.accept_connections_on("iroh").await?;
        if args.http_sync_bind.is_some() {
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
            let _ = tokio::time::timeout(SYNC_STOP_TIMEOUT, sync.stop_server()).await;
            return Err(Box::new(error));
        }
    };
    tracing::info!(%address, "Daemon sync listener started");

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(());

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

    let mut server = Box::pin(server.run(shutdown_rx));
    let mut sigterm = signal(SignalKind::terminate()).expect("failed to set up SIGTERM handler");
    let mut sigint = signal(SignalKind::interrupt()).expect("failed to set up SIGINT handler");

    let stopped = tokio::select! {
        result = &mut server => Some(result),
        _ = sigterm.recv() => None,
        _ = sigint.recv() => None,
        never = crate::backend::sqlite_maintenance(&instance) => match never {},
    };
    drop(shutdown_tx);
    let service_result = match stopped {
        Some(Ok(())) => Err("service listener stopped unexpectedly".to_string()),
        Some(Err(e)) => Err(format!("service listener failed: {e}")),
        None => tokio::time::timeout(Duration::from_secs(10), &mut server)
            .await
            .map_err(|_| "service shutdown timed out".to_string())
            .and_then(|result| result.map_err(|e| e.to_string())),
    };

    // Release the socket and abort remaining handlers even on timeout. Only
    // successful service shutdown guarantees the handlers have all joined.
    drop(server);
    let flush_timeout = Duration::from_secs(10);
    tracing::info!("Flushing daemon sync before closing sync listeners");
    let sync_flush = match tokio::time::timeout(flush_timeout, instance.flush_sync()).await {
        Ok(result) => result,
        Err(_) => Err(eidetica::sync::SyncError::Network(
            "Timed out flushing daemon sync during shutdown".into(),
        )
        .into()),
    };
    let sync_stop = tokio::time::timeout(SYNC_STOP_TIMEOUT, sync.stop_server()).await;
    // Snapshot after peer drain. On teardown failure still preserve local
    // writes, but report the error rather than claiming a clean shutdown.
    if let Some(snapshot) = snapshot {
        snapshot.save(&instance)?;
    }
    service_result?;
    sync_flush?;
    sync_stop.map_err(|_| "sync listener shutdown timed out")??;

    println!("Daemon shut down");
    Ok(())
}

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
    // Allow the v1 server's three 3s input waits and 30s Capture deadline
    // to elapse, with time to send the terminal status before forcing exit.
    let drain = std::time::Duration::from_secs(45);
    drain_listener(&mut listener, "read v1", drain).await?;
    println!("Daemon shut down");
    Ok(())
}

#[cfg(feature = "service-read-v1")]
async fn drain_listener(
    task: &mut JoinHandle<Result<(), String>>,
    name: &str,
    timeout: std::time::Duration,
) -> Result<(), String> {
    match tokio::time::timeout(timeout, &mut *task).await {
        Ok(result) => result.map_err(|e| format!("{name} listener task failed: {e}"))?,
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

    let snapshot = ServerSnapshot::acquire(backend_args).await?;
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

    if let Some(snapshot) = snapshot {
        snapshot.save(&instance)?;
    }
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
    use crate::cli::Backend;

    fn daemon_args(data_dir: &std::path::Path, socket: &std::path::Path) -> DaemonArgs {
        DaemonArgs {
            command: None,
            #[cfg(feature = "service-read-v1")]
            read_v1: false,
            sync_tickets: Vec::new(),
            http_sync_bind: None,
            socket: Some(socket.to_path_buf()),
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

    fn admin() -> DaemonInitArgs {
        DaemonInitArgs {
            username: "admin".into(),
            password: None,
            passwordless: true,
        }
    }

    #[tokio::test]
    async fn json_server_ownership_is_exclusive() {
        let dir = tempfile::tempdir().unwrap();
        let args = daemon_args(dir.path(), &dir.path().join("service.sock"));
        let owner = ServerSnapshot::acquire(&args.backend_config).await.unwrap();
        assert!(run_init(&admin(), &args.backend_config).await.is_err());
        drop(owner);
        run_init(&admin(), &args.backend_config).await.unwrap();
        assert!(dir.path().join("eidetica.json").is_file());
    }

    #[tokio::test]
    async fn json_init_preserves_unreadable_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eidetica.json");
        std::fs::write(&path, "broken").unwrap();
        let args = daemon_args(dir.path(), &dir.path().join("service.sock"));
        assert!(run_init(&admin(), &args.backend_config).await.is_err());
        assert_eq!(std::fs::read_to_string(path).unwrap(), "broken");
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
        let args = daemon_args(&data_dir, &socket_path);
        run_init(&admin(), &args.backend_config).await.unwrap();
        let result = tokio::time::timeout(Duration::from_secs(1), run(&args))
            .await
            .expect("daemon startup failure must not hang");

        assert!(result.is_err());
        assert!(!socket_path.exists());
    }

    #[tokio::test]
    async fn http_sync_bind_failure_releases_socket() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("service.sock");
        let mut args = daemon_args(dir.path(), &socket);
        run_init(&admin(), &args.backend_config).await.unwrap();
        let occupied = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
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
        let args = daemon_args(&data_dir, &socket_path);
        let config = &args.backend_config;
        run_init(&admin(), config).await.unwrap();
        let instance = open_instance(config, create_backend(config).await.unwrap())
            .await
            .unwrap();
        let owner = ServiceServer::bind(instance.clone(), &socket_path)
            .await
            .unwrap();
        let expected_id = instance.id();
        let (shutdown, rx) = tokio::sync::watch::channel(());
        let owner_task = tokio::spawn(owner.run(rx));

        let result = tokio::time::timeout(Duration::from_secs(1), run(&args))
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
