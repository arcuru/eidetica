//! Serve command: peer sync over HTTP and Iroh, without a browser UI.

use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};

use axum::{
    Router,
    extract::{ConnectInfo, Json as ExtractJson, State},
    routing::{get, post},
};
use tokio::signal::unix::{SignalKind, signal};
use tracing_subscriber::EnvFilter;

use eidetica::{
    Instance,
    backend::database::{DbKind, InMemory, SqlxBackend},
    sync::{
        handler::{SyncHandler, SyncHandlerImpl},
        peer_types::Address,
        protocol::{RequestContext, SyncRequest, SyncResponse},
        transports::{http::HttpTransport, iroh::IrohTransport},
    },
};

use crate::backend::{create_backend, open_instance};
use crate::cli::ServeArgs;

#[derive(Clone)]
struct AppState {
    instance: Instance,
    sync_handler: Arc<dyn SyncHandler>,
}

/// Run the Eidetica server
pub async fn run(args: &ServeArgs) -> Result<(), Box<dyn std::error::Error>> {
    // Initialize tracing
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::from_default_env().add_directive("eidetica=warn".parse().unwrap()),
        )
        .init();

    // Create the storage backend
    let backend_box = create_backend(&args.backend_config).await?;

    // Load the existing Instance — initialise via `eidetica daemon init`
    // first if the backend is empty. The auto-bootstrapped `admin/admin`
    // pair is gone.
    let instance = match open_instance(&args.backend_config, backend_box).await {
        Ok(instance) => instance,
        Err(e) => {
            if let eidetica::Error::Instance(boxed) = &e
                && matches!(
                    boxed.as_ref(),
                    eidetica::instance::InstanceError::NotInitialized
                )
            {
                return Err(format!(
                    "Backend at {} is not initialised.\nRun `eidetica daemon init --username <NAME> [--password PASS | --passwordless]` first.",
                    crate::backend::backend_label(&args.backend_config)
                )
                .into());
            }
            return Err(Box::new(e));
        }
    };

    // Enable Sync on the instance (creates/loads sync tree)
    instance.enable_sync().await?;
    tracing::info!("Sync enabled on instance");

    // Get sync object
    let sync = instance.sync().ok_or("Sync not enabled on instance")?;

    // Register transports for sync
    sync.register_transport("iroh", IrohTransport::builder())
        .await?;
    sync.register_transport("http", HttpTransport::builder())
        .await?;

    // Start accepting incoming sync connections
    sync.accept_connections().await?;
    let iroh_address = sync.get_server_address_for("iroh").await?;
    tracing::info!("Iroh server started: {}", iroh_address);

    let app = Router::new()
        .route("/health", get(handle_health_endpoint))
        .route("/api/v0", post(handle_sync_request))
        .with_state(AppState {
            instance: instance.clone(),
            sync_handler: Arc::new(SyncHandlerImpl::new(
                instance.clone(),
                sync.sync_tree_root_id().clone(),
            )),
        });

    // Bind server
    let addr = format!("{}:{}", args.host, args.port);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    let local_addr = listener.local_addr()?;

    // Print startup message
    println!("╔════════════════════════════════════════════════════════════════╗");
    println!("║              Eidetica Sync Server Started                     ║");
    println!("╚════════════════════════════════════════════════════════════════╝");
    println!();
    println!("HTTP sync listening on http://{local_addr}");
    println!("🔗 Iroh Node ID:  {iroh_address}");
    println!();
    println!("Available endpoints:");
    println!("  GET  /health       - Server health check");
    println!("  POST /api/v0       - Eidetica sync protocol endpoint");
    println!();
    println!("📝 To connect from chat app, use your Iroh Node ID above");
    println!();
    println!("Press Ctrl+C to shutdown");

    let data_dir = args
        .backend_config
        .data_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from("."));

    // Start server with graceful shutdown
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        let mut sigterm =
            signal(SignalKind::terminate()).expect("failed to set up SIGTERM handler");
        let mut sigint =
            signal(SignalKind::interrupt()).expect("failed to set up SIGINT handler");

        tokio::select! {
            _ = sigterm.recv() => tracing::info!("Received SIGTERM, initiating graceful shutdown..."),
            _ = sigint.recv() => tracing::info!("Received SIGINT, initiating graceful shutdown..."),
        }

        // Flush pending sync operations with timeout
        let flush_timeout = Duration::from_secs(10);
        if let Err(e) = tokio::time::timeout(flush_timeout, instance.flush_sync()).await {
            tracing::warn!("Sync flush timed out: {e}");
        }

        // Save database on shutdown (only needed for InMemory backend)
        let engine = instance.backend().local_engine();
        if let Some(in_memory_backend) =
            engine.as_ref().and_then(|e| e.as_any().downcast_ref::<InMemory>())
        {
            let json_path = data_dir.join("eidetica.json");
            match in_memory_backend.save_to_file(&json_path) {
                Ok(_) => {
                    tracing::info!("Database saved to {}", json_path.display());
                    println!("\nDatabase saved successfully");
                }
                Err(e) => {
                    tracing::error!("Failed to save database: {e:?}");
                    eprintln!("Failed to save database: {e:?}");
                }
            }
        }
    })
    .await?;

    println!("Server shut down");
    Ok(())
}

/// Health check response
#[derive(serde::Serialize)]
struct HealthResponse {
    status: &'static str,
    backend: &'static str,
}

/// Handler for GET /health - Health check endpoint
async fn handle_health_endpoint(State(state): State<AppState>) -> axum::Json<HealthResponse> {
    let engine = state.instance.backend().local_engine();
    let backend_type = if let Some(sqlx) = engine
        .as_ref()
        .and_then(|e| e.as_any().downcast_ref::<SqlxBackend>())
    {
        match sqlx.kind() {
            DbKind::Sqlite => "sqlite",
            DbKind::Postgres => "postgres",
        }
    } else if engine.as_ref().is_some_and(|e| e.as_any().is::<InMemory>()) {
        "inmemory"
    } else {
        "unknown"
    };

    axum::Json(HealthResponse {
        status: "healthy",
        backend: backend_type,
    })
}

/// Handler for POST /api/v0 - Eidetica sync endpoint
async fn handle_sync_request(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    ExtractJson(request): ExtractJson<SyncRequest>,
) -> axum::Json<SyncResponse> {
    let context = RequestContext {
        remote_address: Some(Address {
            transport_type: "http".to_string(),
            address: addr.to_string(),
        }),
        peer_pubkey: None,
    };

    let response = state.sync_handler.handle_request(&request, &context).await;
    axum::Json(response)
}
