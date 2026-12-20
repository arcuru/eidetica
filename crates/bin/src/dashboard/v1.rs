//! Metadata-only adapter. Keep the legacy session and login handlers out of
//! this router: the v1 socket does not implement their service operations.

use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};

use axum::{Json, Router, extract::State, http::StatusCode, middleware, routing::get};
use eidetica::{
    backend::InstanceMetadata,
    service::read_v1::{ReadClient, ReadError},
};
use tokio::time::timeout;

use super::{Args, CONNECT_TIMEOUT, local_host};

/// Serve dashboard health using the opt-in v1 Unix service instead of the
/// default service. Requires public instance metadata; login is unsupported.
pub async fn run_v1(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    args.validate()?;
    probe(&args.socket).await?;
    let (listener, addr) = args.listen().await?;
    axum::serve(listener, router(args.socket, addr)).await?;
    Ok(())
}

// Negotiate afresh on every check, including after a daemon restart. As for
// Instance::connect, reaching an uninitialized backend is not success.
async fn probe(path: &Path) -> Result<(), &'static str> {
    timeout(CONNECT_TIMEOUT, async {
        ReadClient::connect(path)
            .await?
            .get_instance_metadata()
            .await
    })
    .await
    .map_err(|_| "disconnected")
    .and_then(classify_metadata)
}

fn classify_metadata(
    result: Result<Option<InstanceMetadata>, ReadError>,
) -> Result<(), &'static str> {
    match result {
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err("uninitialized"),
        Err(ReadError::Unsupported) => Err("unsupported"),
        // This means the probe failed, not that the daemon process is down.
        _ => Err("disconnected"),
    }
}

fn router(path: PathBuf, address: SocketAddr) -> Router {
    Router::new()
        .route("/health", get(health))
        .fallback(|| async { StatusCode::NOT_IMPLEMENTED })
        .layer(middleware::from_fn_with_state(address, local_host))
        .with_state(path)
}

async fn health(State(path): State<PathBuf>) -> (StatusCode, Json<serde_json::Value>) {
    let (code, status) = match probe(&path).await {
        Ok(()) => (StatusCode::OK, "healthy"),
        Err(reason) => (StatusCode::SERVICE_UNAVAILABLE, reason),
    };
    (
        code,
        Json(serde_json::json!({"status": status, "backend": "daemon"})),
    )
}

#[cfg(test)]
mod tests;
