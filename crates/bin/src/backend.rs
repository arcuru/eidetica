//! Backend creation and utility functions.

use std::{
    convert::Infallible,
    path::{Path, PathBuf},
    time::Duration,
};

use eidetica::{
    Instance,
    backend::{
        BackendImpl, DerivedCachePolicy, DerivedCacheStorage, SplitBackend,
        database::{DbKind, InMemory, Postgres, SqliteCache, SqlxBackend},
    },
};

use crate::cli::{Backend, BackendConfig, CacheBackend};

fn primary_engine(engine: &dyn BackendImpl) -> &dyn BackendImpl {
    engine
        .as_any()
        .downcast_ref::<SplitBackend>()
        .map_or(engine, SplitBackend::primary)
}

fn sqlite_history(engine: &dyn BackendImpl) -> Option<&SqlxBackend> {
    primary_engine(engine)
        .as_any()
        .downcast_ref::<SqlxBackend>()
        .filter(|backend| backend.kind() == DbKind::Sqlite)
}

/// Poll only while serving, not while opening the backend or binding listeners.
/// Dropping this future cancels the schedule on every owner exit.
pub async fn sqlite_maintenance(instance: &Instance) -> Infallible {
    let engine = instance
        .backend()
        .local_engine()
        .filter(|engine| sqlite_history(engine.as_ref()).is_some());
    match engine {
        None => std::future::pending().await,
        Some(engine) => {
            maintenance_loop(
                Duration::from_secs(60),
                Duration::from_secs(3600),
                async || {
                    let engine = engine.clone();
                    // If shutdown drops the schedule mid-checkpoint, let just this pass
                    // finish with the storage claim held. SQLx's worker may already be in
                    // SQLite; dropping the query future cannot cancel its disk I/O.
                    let result = tokio::spawn(async move {
                        sqlite_history(engine.as_ref())
                            .expect("same local SQLite engine")
                            .checkpoint_large_sqlite_wal()
                            .await
                    })
                    .await;
                    match result {
                        Ok(Ok(Some(report))) => {
                            tracing::debug!(?report, "SQLite history WAL maintenance");
                        }
                        Ok(Ok(None)) => {}
                        Ok(Err(error)) => {
                            tracing::warn!(%error, "SQLite history WAL maintenance failed");
                        }
                        Err(error) => {
                            tracing::warn!(%error, "SQLite history WAL maintenance task failed");
                        }
                    }
                },
            )
            .await
        }
    }
}

async fn maintenance_loop(
    delay: Duration,
    interval: Duration,
    mut pass: impl AsyncFnMut(),
) -> Infallible {
    tokio::time::sleep(delay).await;
    loop {
        pass().await;
        // Sleep after each pass rather than catching up after a long pause.
        tokio::time::sleep(interval).await;
    }
}

/// Redact credentials from a PostgreSQL connection URL for safe logging
pub fn redact_postgres_url(url: &str) -> String {
    if let Ok(parsed) = url::Url::parse(url) {
        let mut redacted = parsed.clone();
        if !parsed.username().is_empty() {
            let _ = redacted.set_username("***");
        }
        if parsed.password().is_some() {
            let _ = redacted.set_password(Some("***"));
        }
        redacted.to_string()
    } else {
        "postgres://***@<unparsable-url>".to_string()
    }
}

/// The separately selected cache engine, or `None` when the primary backend
/// keeps its own cache. A persistent cache needs a persistent primary: an
/// in-memory primary's instance and history do not outlive the process, so its
/// cache must not either.
pub fn separate_cache(
    config: &BackendConfig,
) -> Result<Option<CacheBackend>, Box<dyn std::error::Error>> {
    match (config.backend, config.cache_backend) {
        (_, None)
        | (Backend::Sqlite, Some(CacheBackend::Sqlite))
        | (Backend::Inmemory, Some(CacheBackend::Inmemory)) => Ok(None),
        (Backend::Inmemory, Some(CacheBackend::Sqlite)) => Err(
            "--cache-backend sqlite requires a persistent primary (--backend sqlite or postgres)"
                .into(),
        ),
        (_, cache) => Ok(cache),
    }
}

/// Retention for a primary whose Derived state moved to a separate cache:
/// nothing is retained, and startup reclaims Derived state left by an earlier
/// configuration.
pub(crate) const PRIMARY_WITHOUT_CACHE: DerivedCachePolicy = DerivedCachePolicy {
    max_namespaces: 0,
    max_bytes: 0,
};

/// Bounds for the primary backend's own Derived storage.
pub fn primary_policy(
    config: &BackendConfig,
) -> Result<DerivedCachePolicy, Box<dyn std::error::Error>> {
    Ok(if separate_cache(config)?.is_some() {
        PRIMARY_WITHOUT_CACHE
    } else {
        cache_policy(config)
    })
}

/// Select host-owned live-cache bounds before any persistent backend opens.
/// Defaults follow where the cache lives, not the primary backend.
pub fn cache_policy(config: &BackendConfig) -> DerivedCachePolicy {
    let in_memory = match config.cache_backend {
        Some(cache) => cache == CacheBackend::Inmemory,
        None => matches!(config.backend, Backend::Inmemory),
    };
    let mut policy = if in_memory {
        DerivedCachePolicy::default()
    } else {
        DerivedCachePolicy::persistent()
    };
    policy.max_namespaces = config.cache_namespaces;
    if let Some(bytes) = config.cache_bytes {
        policy.max_bytes = bytes;
    }
    policy
}

/// Resolve environment only at the host boundary, never in the library.
fn native_cache_dir(env: impl Fn(&str) -> Option<std::ffi::OsString>) -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    let root = env("LOCALAPPDATA").map(PathBuf::from);
    #[cfg(target_os = "macos")]
    let root = env("HOME").map(|home| PathBuf::from(home).join("Library/Caches"));
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let root = env("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| env("HOME").map(|home| PathBuf::from(home).join(".cache")));
    root.map(|root| root.join("eidetica"))
}

/// Open an instance without falling back from the host's selected credential store.
pub async fn open_instance(
    config: &BackendConfig,
    backend: Box<dyn BackendImpl>,
) -> eidetica::Result<Instance> {
    match config.device_key_dir.as_deref() {
        Some(directory) => Instance::open_backend_with_device_key_dir(backend, directory).await,
        None => Instance::open_backend(backend).await,
    }
}

/// Create the appropriate backend based on configuration
pub async fn create_backend(
    config: &BackendConfig,
) -> Result<Box<dyn BackendImpl>, Box<dyn std::error::Error>> {
    if config.device_key_dir.is_some() && !matches!(config.backend, Backend::Sqlite) {
        return Err("--device-key-dir is only supported for SQLite trials".into());
    }
    let data_dir = config
        .data_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from("."));

    // Ensure data directory exists
    tokio::fs::create_dir_all(&data_dir).await?;

    let policy = cache_policy(config);
    if let Some(cache) = separate_cache(config)? {
        let primary: Box<dyn BackendImpl> = match config.backend {
            Backend::Sqlite => {
                let db_path = data_dir.join("eidetica.db");
                tracing::info!("Using SQLite backend at {}", db_path.display());
                Box::new(open_sqlite(config, &db_path).await?)
            }
            Backend::Postgres => Box::new(connect_postgres(config).await?),
            Backend::Inmemory => unreachable!("separate_cache only splits persistent primaries"),
        };
        return attach_cache(config, cache, primary).await;
    }

    match config.backend {
        Backend::Sqlite => {
            let db_path = data_dir.join("eidetica.db");
            tracing::info!("Using SQLite backend at {}", db_path.display());
            Ok(Box::new(open_sqlite(config, &db_path).await?))
        }
        Backend::Postgres => Ok(Box::new(connect_postgres(config).await?)),
        Backend::Inmemory => {
            let json_path = inmemory_snapshot_path(config);
            tracing::info!(
                "Using in-memory backend with persistence at {}",
                json_path.display()
            );
            // Missing snapshots start empty; malformed or unsupported files must
            // surface their error, never become a fresh backend on the next save.
            Ok(Box::new(
                InMemory::load_from_file_with_cache_policy(&json_path, policy).await?,
            ))
        }
    }
}

fn inmemory_snapshot_path(config: &BackendConfig) -> PathBuf {
    config
        .data_dir
        .as_deref()
        .unwrap_or_else(|| Path::new("."))
        .join("eidetica.json")
}

/// Persist the InMemory primary at the same path used on startup.
pub(crate) fn save_inmemory_snapshot(
    instance: &Instance,
    config: &BackendConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    if !matches!(config.backend, Backend::Inmemory) {
        return Ok(());
    }
    let engine = instance
        .backend()
        .local_engine()
        .ok_or("Missing local InMemory backend")?;
    let backend = primary_engine(engine.as_ref())
        .as_any()
        .downcast_ref::<InMemory>()
        .ok_or("Expected an InMemory backend")?;
    let path = inmemory_snapshot_path(config);
    backend.save_to_file(&path).inspect_err(|error| {
        tracing::error!(path = %path.display(), ?error, "Failed to save InMemory snapshot");
    })?;
    Ok(())
}

fn blob_dir(config: &BackendConfig) -> PathBuf {
    config.blob_dir.clone().unwrap_or_else(|| {
        config
            .data_dir
            .clone()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("blobs")
    })
}

async fn connect_postgres(
    config: &BackendConfig,
) -> Result<SqlxBackend, Box<dyn std::error::Error>> {
    let url = config
        .postgres_url
        .as_ref()
        .ok_or("PostgreSQL backend requires --postgres-url or EIDETICA_POSTGRES_URL")?;
    let policy = primary_policy(config)?;

    let display_url = redact_postgres_url(url);
    tracing::info!("Connecting to PostgreSQL backend at {}", display_url);

    match Postgres::connect_with_cache_policy(url, policy).await {
        Ok(backend) => {
            tracing::info!("Connected to PostgreSQL successfully");
            Ok(backend.with_blob_dir(blob_dir(config)))
        }
        Err(e) => Err(format!("Failed to connect to PostgreSQL at {}: {}", display_url, e).into()),
    }
}

/// The designated application cache directory, created if needed. Never
/// chmod/chown supplied directories or clean the shared platform cache root.
async fn cache_dir(config: &BackendConfig) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let cache_dir = config
        .cache_dir
        .clone()
        .or_else(|| native_cache_dir(|name| std::env::var_os(name)))
        .ok_or("No platform cache location; set --cache-dir or EIDETICA_CACHE_DIR")?;
    tokio::fs::create_dir_all(&cache_dir).await?;
    tracing::info!("Using SQLite cache directory {}", cache_dir.display());
    Ok(cache_dir)
}

/// With a separate cache engine, the primary's own cache stays in memory and
/// retains nothing.
pub async fn open_sqlite(
    config: &BackendConfig,
    path: &std::path::Path,
) -> Result<SqlxBackend, Box<dyn std::error::Error>> {
    if separate_cache(config)?.is_some() {
        return Ok(
            SqlxBackend::open_sqlite_with_memory_cache(path, primary_policy(config)?)
                .await?
                .with_blob_dir(blob_dir(config)),
        );
    }
    let cache_dir = cache_dir(config).await?;
    Ok(
        SqlxBackend::open_sqlite_with_cache_dir(path, &cache_dir, cache_policy(config))
            .await?
            .with_blob_dir(blob_dir(config)),
    )
}

/// Route Derived state from an opened primary to the selected cache engine.
/// A SQLite cache file is named by the primary's existing instance key, the
/// same isolation rule as the SQLite primary's own cache; before first
/// initialization completes it stays in memory until reopened.
pub async fn attach_cache(
    config: &BackendConfig,
    cache: CacheBackend,
    primary: Box<dyn BackendImpl>,
) -> Result<Box<dyn BackendImpl>, Box<dyn std::error::Error>> {
    let policy = cache_policy(config);
    let cache: Box<dyn DerivedCacheStorage> = match cache {
        CacheBackend::Inmemory => {
            tracing::info!("Using in-memory Derived cache");
            Box::new(InMemory::new_with_cache_policy(policy))
        }
        CacheBackend::Sqlite => {
            let dir = cache_dir(config).await?;
            let metadata = primary.get_instance_metadata().await?;
            Box::new(SqliteCache::open_for_instance(&dir, metadata.as_ref(), policy).await?)
        }
    };
    Ok(Box::new(SplitBackend::new(primary, cache)))
}

/// Return a human-readable label for the backend type and its path/URL
pub fn backend_label(config: &BackendConfig) -> String {
    let data_dir = config
        .data_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from("."));
    match config.backend {
        Backend::Sqlite => {
            let db_path = data_dir.join("eidetica.db");
            format!("sqlite ({})", db_path.display())
        }
        Backend::Postgres => {
            if let Some(ref url) = config.postgres_url {
                format!("postgres ({})", redact_postgres_url(url))
            } else {
                "postgres".to_string()
            }
        }
        Backend::Inmemory => {
            let json_path = data_dir.join("eidetica.json");
            format!("inmemory ({})", json_path.display())
        }
    }
}

#[cfg(test)]
mod cache_policy_tests {
    use super::*;
    use crate::cli::{Cli, Commands};
    use clap::Parser;

    pub(super) fn parse(args: &[&str]) -> BackendConfig {
        let cli = Cli::try_parse_from(args).unwrap();
        let Some(Commands::Daemon(daemon)) = cli.command else {
            panic!("expected daemon");
        };
        daemon.backend_config
    }

    #[test]
    fn cache_directory_override_and_platform_default() {
        let config = parse(&["eidetica", "daemon", "--cache-dir", "/custom/cache"]);
        assert_eq!(config.cache_dir, Some(PathBuf::from("/custom/cache")));
        let env = |key: &str| match key {
            "HOME" => Some("/home/test".into()),
            "XDG_CACHE_HOME" => Some("/scratch/cache".into()),
            "LOCALAPPDATA" => Some("C:/Users/test/AppData/Local".into()),
            _ => None,
        };
        #[cfg(not(any(target_os = "windows", target_os = "macos")))]
        {
            assert_eq!(
                native_cache_dir(env),
                Some("/scratch/cache/eidetica".into())
            );
            assert_eq!(
                native_cache_dir(|key| (key == "HOME").then(|| "/home/test".into())),
                Some("/home/test/.cache/eidetica".into())
            );
        }
        #[cfg(target_os = "macos")]
        assert_eq!(
            native_cache_dir(env),
            Some("/home/test/Library/Caches/eidetica".into())
        );
        #[cfg(target_os = "windows")]
        assert_eq!(
            native_cache_dir(env),
            Some("C:/Users/test/AppData/Local/eidetica".into())
        );
        assert!(native_cache_dir(|_| None).is_none());
    }

    #[test]
    fn backend_defaults_and_explicit_live_bounds() {
        let config = parse(&["eidetica", "daemon", "--backend", "inmemory"]);
        assert_eq!(
            cache_policy(&config),
            DerivedCachePolicy {
                max_namespaces: 1024,
                max_bytes: 268435456
            }
        );
        for backend in ["sqlite", "postgres"] {
            let config = parse(&["eidetica", "daemon", "--backend", backend]);
            assert_eq!(
                cache_policy(&config),
                DerivedCachePolicy {
                    max_namespaces: 1024,
                    max_bytes: 4294967296
                }
            );
        }
        let config = parse(&[
            "eidetica",
            "daemon",
            "--cache-bytes",
            "0",
            "--cache-namespaces",
            "7",
        ]);
        assert_eq!(
            cache_policy(&config),
            DerivedCachePolicy {
                max_namespaces: 7,
                max_bytes: 0
            }
        );
        assert!(Cli::try_parse_from(["eidetica", "daemon", "--cache-bytes", "-1"]).is_err());
    }

    #[test]
    fn cache_engine_is_selected_independently_of_the_primary() {
        let separate = |args: &[&str]| {
            let mut argv = vec!["eidetica", "daemon"];
            argv.extend_from_slice(args);
            separate_cache(&parse(&argv)).map_err(|error| error.to_string())
        };
        // Omitted, or naming the primary's own engine, keeps the native cache.
        for backend in ["sqlite", "postgres", "inmemory"] {
            assert_eq!(separate(&["--backend", backend]), Ok(None));
        }
        assert_eq!(
            separate(&["--backend", "sqlite", "--cache-backend", "sqlite"]),
            Ok(None)
        );
        assert_eq!(
            separate(&["--backend", "inmemory", "--cache-backend", "inmemory"]),
            Ok(None)
        );
        assert_eq!(
            separate(&["--backend", "postgres", "--cache-backend", "sqlite"]),
            Ok(Some(CacheBackend::Sqlite))
        );
        assert_eq!(
            separate(&["--backend", "postgres", "--cache-backend", "inmemory"]),
            Ok(Some(CacheBackend::Inmemory))
        );
        assert_eq!(
            separate(&["--backend", "sqlite", "--cache-backend", "inmemory"]),
            Ok(Some(CacheBackend::Inmemory))
        );
        // A persistent cache never outlives an in-memory primary.
        assert!(separate(&["--backend", "inmemory", "--cache-backend", "sqlite"]).is_err());

        // Default bounds follow the cache's location; a split primary retains nothing.
        let config = parse(&[
            "eidetica",
            "daemon",
            "--backend",
            "postgres",
            "--cache-backend",
            "inmemory",
        ]);
        assert_eq!(cache_policy(&config), DerivedCachePolicy::default());
        assert_eq!(primary_policy(&config).unwrap(), PRIMARY_WITHOUT_CACHE);
        let config = parse(&[
            "eidetica",
            "daemon",
            "--backend",
            "postgres",
            "--cache-backend",
            "sqlite",
        ]);
        assert_eq!(cache_policy(&config), DerivedCachePolicy::persistent());
        let config = parse(&["eidetica", "daemon", "--backend", "postgres"]);
        assert_eq!(
            primary_policy(&config).unwrap(),
            DerivedCachePolicy::persistent()
        );
    }
}

#[cfg(test)]
mod maintenance_tests {
    use std::cell::Cell;

    use super::*;
    use tokio::time::sleep;

    #[tokio::test(start_paused = true)]
    async fn maintenance_waits_repeats_and_stops_with_owner() {
        let passes = Cell::new(0);
        let mut schedule = Box::pin(maintenance_loop(
            Duration::from_secs(60),
            Duration::from_secs(3600),
            async || passes.set(passes.get() + 1),
        ));
        for (elapsed, expected) in [(59, 0), (1, 1), (3600, 2)] {
            tokio::select! {
                biased;
                never = &mut schedule => match never {},
                () = sleep(Duration::from_secs(elapsed)) => {},
            }
            assert_eq!(passes.get(), expected);
        }
        // The serving selects own this future, not a detached periodic task.
        drop(schedule);
        sleep(Duration::from_secs(3600)).await;
        assert_eq!(passes.get(), 2);
    }
}

#[cfg(test)]
mod blob_integration_tests {
    use super::*;
    use crate::cli::{Cli, Commands};
    use clap::Parser;

    #[tokio::test]
    async fn blob_candidate_inmemory_open_refuses_without_replacing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("eidetica.json");
        let original = br#"{"_v":3,"entries":{},"blobs":{},"blob_accessed":{},"blob_pins":[]}"#;
        std::fs::write(&path, original).unwrap();
        let cli = Cli::try_parse_from([
            "eidetica",
            "daemon",
            "--backend",
            "inmemory",
            "--data-dir",
            dir.path().to_str().unwrap(),
        ])
        .unwrap();
        let Some(Commands::Daemon(args)) = cli.command else {
            panic!("daemon config");
        };
        assert!(
            create_backend(&args.backend_config).await.is_err(),
            "must not turn unsupported storage into a fresh backend"
        );
        assert_eq!(std::fs::read(&path).unwrap(), original);
    }

    #[tokio::test]
    async fn blob_sqlite_split_cache_preserves_disk_tier_configuration() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let blobs = dir.path().join("chosen-blobs");
        let cli = Cli::try_parse_from([
            "eidetica",
            "daemon",
            "--backend",
            "sqlite",
            "--cache-backend",
            "inmemory",
            "--data-dir",
            data.to_str().unwrap(),
            "--blob-dir",
            blobs.to_str().unwrap(),
        ])
        .unwrap();
        let Some(Commands::Daemon(args)) = cli.command else {
            panic!("daemon config");
        };
        let bytes = vec![71u8; 40_000];
        let cid = eidetica::ID::from_bytes(&bytes);
        let backend = create_backend(&args.backend_config).await.unwrap();
        backend.put_blob(&cid, bytes.clone()).await.unwrap();
        let mut entries = std::fs::read_dir(&blobs).unwrap();
        let file = entries.next().unwrap().unwrap().path();
        assert!(entries.next().is_none());
        assert_eq!(std::fs::read(file).unwrap(), bytes);
        backend.clear_derived_store_state().await.unwrap();
        assert_eq!(backend.get_blob(&cid).await.unwrap(), Some(bytes.clone()));
        drop(backend);
        let reopened = create_backend(&args.backend_config).await.unwrap();
        assert_eq!(reopened.get_blob(&cid).await.unwrap(), Some(bytes));
    }

    #[tokio::test]
    async fn blob_sqlite_independent_databases_can_share_the_configured_root() {
        let dir = tempfile::tempdir().unwrap();
        let blobs = dir.path().join("shared-blobs");
        let config = |name| {
            let data = dir.path().join(name);
            super::cache_policy_tests::parse(&[
                "eidetica",
                "daemon",
                "--backend",
                "sqlite",
                "--cache-dir",
                dir.path().to_str().unwrap(),
                "--data-dir",
                data.to_str().unwrap(),
                "--blob-dir",
                blobs.to_str().unwrap(),
            ])
        };
        let first_config = config("first");
        let second_config = config("second");
        let first = create_backend(&first_config).await.unwrap();
        let second = create_backend(&second_config).await.unwrap();
        let bytes = vec![71u8; 40_000];
        let cid = eidetica::ID::from_bytes(&bytes);
        first.put_blob(&cid, bytes.clone()).await.unwrap();
        second.put_blob(&cid, bytes.clone()).await.unwrap();
        assert_eq!(std::fs::read_dir(&blobs).unwrap().count(), 2);
        drop(first);
        drop(second);

        let reopened = create_backend(&first_config).await.unwrap();
        assert!(reopened.delete_blob(&cid).await.unwrap());
        assert_eq!(reopened.get_blob(&cid).await.unwrap(), None);
        let other = create_backend(&second_config).await.unwrap();
        assert_eq!(other.get_blob(&cid).await.unwrap(), Some(bytes));
        assert_eq!(std::fs::read_dir(&blobs).unwrap().count(), 1);
    }
}
