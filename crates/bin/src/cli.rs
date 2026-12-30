//! CLI argument definitions for the Eidetica binary.

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

/// Storage backend type
#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum Backend {
    /// SQLite database (default, production-ready)
    Sqlite,
    /// PostgreSQL database (for distributed deployments)
    Postgres,
    /// In-memory with JSON persistence (for development and ephemeral deployments)
    Inmemory,
}

/// Disposable Derived-cache engine, selected independently of the primary backend
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CacheBackend {
    /// SQLite file beneath the cache directory (requires a persistent primary)
    Sqlite,
    /// Process memory, discarded on exit
    Inmemory,
}

/// Eidetica decentralized database server
#[derive(Parser, Debug)]
#[command(name = "eidetica")]
#[command(about = "Eidetica: Remember Everything - Decentralized Database Server")]
#[command(version)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,

    /// Output in JSON format instead of human-readable text
    #[arg(long, global = true)]
    pub json: bool,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Run the Eidetica server
    Serve(ServeArgs),
    /// Run the Eidetica local service daemon (Unix socket)
    Daemon(DaemonArgs),
    /// Check health of a running Eidetica server
    Health(HealthArgs),
    /// Show instance information (device ID, user count, database count)
    Info(InfoArgs),
    /// Checkpoint a stopped SQLite instance's history WAL, optionally compacting the file
    ///
    /// Cache options are accepted for compatibility but ignored.
    Maintain(MaintainArgs),
    /// Maintain accounts on an existing local store while the daemon is stopped
    Account(AccountArgs),
    /// Database management commands
    Db {
        #[command(subcommand)]
        command: DbCommands,
    },
}

/// Shared backend configuration for commands that access storage directly
#[derive(clap::Args, Debug)]
pub struct BackendConfig {
    /// Storage backend to use
    #[arg(short, long, default_value = "sqlite", env = "EIDETICA_BACKEND")]
    pub backend: Backend,

    /// Data directory for storage files.
    /// For SQLite: stores eidetica.db
    /// For InMemory: stores eidetica.json
    #[arg(short, long, env = "EIDETICA_DATA_DIR")]
    pub data_dir: Option<PathBuf>,

    /// Derived-cache engine (default: the primary backend's own cache —
    /// a SQLite file for sqlite, PostgreSQL tables for postgres, memory for inmemory).
    #[arg(long, env = "EIDETICA_CACHE_BACKEND")]
    pub cache_backend: Option<CacheBackend>,

    /// Disposable SQLite cache directory (default: platform cache location/eidetica).
    /// Must be writable; existing directory ownership and permissions are preserved.
    #[arg(long, env = "EIDETICA_CACHE_DIR")]
    pub cache_dir: Option<PathBuf>,

    /// Opt-in device-key store for disposable SQLite trials. Use the same existing
    /// private directory for initialisation and subsequent opens.
    #[arg(long, env = "EIDETICA_DEVICE_KEY_DIR")]
    pub device_key_dir: Option<PathBuf>,

    /// PostgreSQL connection URL (required when backend=postgres)
    #[arg(long, env = "EIDETICA_POSTGRES_URL")]
    pub postgres_url: Option<String>,

    /// Live derived key/value bytes (default: 256 MiB RAM, 4 GiB persistent SQL).
    /// Zero disables retention; this is not an RSS or physical disk quota.
    #[arg(long, env = "EIDETICA_CACHE_BYTES")]
    pub cache_bytes: Option<u64>,

    /// Live derived namespace limit. Zero disables retention.
    #[arg(long, env = "EIDETICA_CACHE_NAMESPACES", default_value_t = 1024)]
    pub cache_namespaces: usize,
}

/// Arguments for the serve command
#[derive(clap::Args, Debug)]
pub struct ServeArgs {
    /// Port to listen on
    #[arg(short, long, default_value_t = 5942, env = "EIDETICA_PORT")]
    pub port: u16,

    /// Bind address
    #[arg(long, default_value = "0.0.0.0", env = "EIDETICA_HOST")]
    pub host: String,

    #[command(flatten)]
    pub backend_config: BackendConfig,
}

/// Arguments for the health command
#[derive(clap::Args, Debug)]
pub struct HealthArgs {
    /// URL of the server to check (appends /health if no path)
    #[arg(default_value = "http://127.0.0.1:5942")]
    pub url: String,

    /// Timeout in seconds
    #[arg(short, long, default_value_t = 5)]
    pub timeout: u64,
}

/// Arguments for the info command
#[derive(clap::Args, Debug)]
pub struct InfoArgs {
    #[command(flatten)]
    pub backend_config: BackendConfig,
}

/// Arguments for offline SQLite maintenance.
#[derive(clap::Args, Debug)]
pub struct MaintainArgs {
    /// Rewrite the history file to reclaim unused space after a large deletion
    #[arg(long)]
    pub vacuum: bool,

    #[command(flatten)]
    pub backend_config: BackendConfig,
}

/// Arguments for the daemon command
///
/// With no subcommand: runs the daemon (load-only — fails if the backend is
/// not initialised). With `init`: initialises a fresh instance with an
/// initial admin user and exits.
#[derive(clap::Args, Debug)]
pub struct DaemonArgs {
    /// Optional sub-action. With no value, runs the daemon.
    #[command(subcommand)]
    pub command: Option<DaemonCommand>,

    /// Serve only the read-only v1 SDK on the Unix socket. Peer sync is off by default.
    #[cfg(feature = "service-read-v1")]
    #[arg(long, conflicts_with_all = ["dashboard", "http_sync_bind", "sync_tickets"])]
    pub read_v1: bool,

    /// Also accept HTTP peer sync (including incoming Entries) on this separate IP:port.
    #[cfg(feature = "service-read-v1")]
    #[arg(long, requires = "read_v1")]
    pub read_v1_peer_bind: Option<std::net::SocketAddr>,

    /// Bootstrap or reconcile a database from a native Eidetica ticket.
    /// May be repeated.
    #[arg(
        long = "sync-ticket",
        env = "EIDETICA_SYNC_TICKETS",
        value_delimiter = ','
    )]
    pub sync_tickets: Vec<String>,

    /// Inbound HTTP peer sync bind (IP:port); unset means HTTP client-only.
    /// Shares the dashboard listener when both bind addresses are equal.
    #[arg(long, env = "EIDETICA_HTTP_SYNC_BIND")]
    pub http_sync_bind: Option<std::net::SocketAddr>,

    /// Also host the web dashboard (disabled by default).
    #[arg(long, env = "EIDETICA_DASHBOARD", default_value_t = false)]
    pub dashboard: bool,

    /// Dashboard bind address; only used with --dashboard.
    #[arg(long, env = "EIDETICA_DASHBOARD_HOST", default_value = "127.0.0.1")]
    pub dashboard_host: String,

    /// Dashboard port; only used with --dashboard.
    #[arg(long, env = "EIDETICA_DASHBOARD_PORT", default_value_t = 5942)]
    pub dashboard_port: u16,

    /// Unix socket path (default: $XDG_RUNTIME_DIR/eidetica/service.sock).
    /// Only used when running the daemon — ignored by `daemon init`.
    #[arg(short, long, env = "EIDETICA_SOCKET", global = true)]
    pub socket: Option<PathBuf>,

    #[command(flatten)]
    pub backend_config: BackendConfig,
}

/// Daemon sub-actions
#[derive(Subcommand, Debug)]
pub enum DaemonCommand {
    /// Initialise a fresh instance with an initial admin user.
    ///
    /// The first user created on an instance is automatically granted Admin
    /// on the system databases. Fails if the backend is already initialised.
    Init(DaemonInitArgs),
}

/// Arguments for `daemon init`.
#[derive(clap::Args, Debug)]
pub struct DaemonInitArgs {
    /// Username for the initial admin user. Required — there is no default
    /// to eliminate static-credential foot-guns.
    #[arg(long)]
    pub username: String,

    /// Password for the initial admin user. If neither this nor
    /// `--passwordless` is given, prompt interactively (hidden input,
    /// twice).
    #[arg(long, env = "EIDETICA_ADMIN_PASSWORD", conflicts_with = "passwordless")]
    pub password: Option<String>,

    /// Use an empty password with the ordinary encrypted bundle format.
    /// Equivalent to `--password ""`; provides no meaningful confidentiality
    /// against a bundle holder. Not recommended for production.
    #[arg(long, conflicts_with = "password")]
    pub passwordless: bool,
}

/// Offline account maintenance arguments.
#[derive(clap::Args, Debug)]
pub struct AccountArgs {
    #[command(flatten)]
    pub backend_config: BackendConfig,
    /// Operator login (or the login whose credentials are being changed)
    #[arg(long)]
    pub username: String,
    /// Private file containing the current password (otherwise prompt without echo)
    #[arg(long)]
    pub password_file: Option<PathBuf>,
    #[command(subcommand)]
    pub command: AccountCommand,
}

#[derive(Subcommand, Debug)]
pub enum AccountCommand {
    /// List local logins, Account roots and active direct admin grants
    Inventory,
    /// Grant admin on both instance system trees to a login
    GrantAdmin { login: String },
    /// Revoke a login's instance admin grants; sign in as its replacement
    RevokeAdmin { login: String },
    /// Rewrap a login's credentials without changing any key or root ID
    ChangePassword {
        /// Private file containing the new password (otherwise prompt without echo)
        #[arg(long)]
        new_password_file: Option<PathBuf>,
    },
    /// Stage a replacement for a non-admin login; prints its new public key
    StageKeyRotation {
        /// Expected old public login key (from inventory)
        #[arg(long)]
        old_key: String,
    },
    /// Finish or resume a staged signing-key rotation
    FinishKeyRotation {
        /// Same old public login key used to stage this rotation
        #[arg(long)]
        old_key: String,
        /// Public key printed by stage-key-rotation
        #[arg(long)]
        new_key: String,
    },
}

/// Database subcommands
#[derive(Subcommand, Debug)]
pub enum DbCommands {
    /// List all databases with their root IDs and tip counts
    List(DbListArgs),
    /// Offline operator-triggered reset of local verification and derived state
    ResetLocalVerification(DbResetArgs),
    /// Offline conservative repair of one tree's verification labels and tips
    RepairVerification(DbRepairArgs),
}

#[derive(clap::Args, Debug)]
pub struct DbResetArgs {
    #[command(flatten)]
    pub backend_config: BackendConfig,
    /// Acknowledge that every Entry must be verified again before trusting reads
    #[arg(long, required = true)]
    pub confirm: bool,
}

/// Arguments for db list
#[derive(clap::Args, Debug)]
pub struct DbListArgs {
    #[command(flatten)]
    pub backend_config: BackendConfig,
}

/// Offline verification repair requires an explicit database and tree.
#[derive(clap::Args, Debug)]
pub struct DbRepairArgs {
    #[command(flatten)]
    pub backend_config: BackendConfig,
    /// Root ID of the tree to repair
    #[arg(long)]
    pub tree: String,
    /// Acknowledge that inconsistent Verified entries will become Unverified
    #[arg(long, required = true)]
    pub confirm: bool,
}
