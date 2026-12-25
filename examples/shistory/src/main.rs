use std::{
    future::Future,
    io::Read,
    path::{Path, PathBuf},
    process::ExitCode,
    str::FromStr,
    time::Duration,
};

use chrono::{DateTime, Utc};
use clap::{Parser, Subcommand};
use eidetica::{
    Database, ID, Instance, Result,
    service::{default_socket_path, default_socket_url},
    store::StoreError,
    sync::{DatabaseTicket, SyncError},
};
use shistory::{
    DEFAULT_LIMIT, HOST_DISPLAY_LIMIT, bounded_escaped, connect, finish_in, host, login_account,
    open_capture_database, open_database, print_entries, print_summary, query, rename_in, setup,
    setup_existing, start_in, summarize, ticket,
};
use uuid::Uuid;

const CAPTURE_DEADLINE: Duration = Duration::from_secs(1);
const EXTENDED_CAPTURE_DEADLINE: Duration = Duration::from_secs(10);
const STATUS_VALUE_LIMIT: usize = 200;
const STATUS_ERROR_LIMIT: usize = 240;

#[derive(Parser)]
#[command(about = "Record zsh history in an Eidetica daemon")]
struct Cli {
    /// Eidetica login already present in the daemon.
    #[arg(long, env = "SHISTORY_USER", default_value = "shistory")]
    user: String,

    /// Path to a private password file for this login. Omit only for passwordless login.
    #[arg(long, env = "SHISTORY_PASSWORD_FILE", hide_env_values = true)]
    password_file: Option<PathBuf>,

    /// Stable UUID printed by setup for this local host record.
    #[arg(long, env = "SHISTORY_HOST_ID")]
    host_id: Option<Uuid>,

    /// Override capture timing for structural integration tests, not shell hooks.
    #[cfg(feature = "testing")]
    #[arg(long, hide = true,
        default_value_t = CAPTURE_DEADLINE.as_millis() as u64,
        value_parser = clap::value_parser!(u64).range(1..))]
    test_capture_deadline_ms: u64,

    /// Override diagnostic timing for structural integration tests, not normal status checks.
    #[cfg(feature = "testing")]
    #[arg(long, hide = true,
        default_value_t = CAPTURE_DEADLINE.as_millis() as u64,
        value_parser = clap::value_parser!(u64).range(1..))]
    test_status_deadline_ms: u64,

    #[command(subcommand)]
    command: Command,
}

#[derive(clap::Args)]
struct CaptureOptions {
    /// Use this daemon's v1 socket for snapshot capture and signed submission.
    /// Login, database selection and Store reads still use the regular socket.
    #[cfg(feature = "service-read-v1")]
    #[arg(long)]
    v1_socket: Option<PathBuf>,
}

impl CaptureOptions {
    async fn capture_transaction(
        &self,
        user: &eidetica::AccountSession,
        host_id: Uuid,
    ) -> Result<eidetica::Transaction> {
        #[cfg(feature = "service-read-v1")]
        if self.v1_socket.is_some() {
            // Opt-in capture must not migrate a legacy selection or write a reference.
            return self.transaction(&open_database(user).await?).await;
        }
        self.transaction(&open_capture_database(user, host_id).await?)
            .await
    }

    async fn transaction(&self, database: &Database) -> Result<eidetica::Transaction> {
        #[cfg(feature = "service-read-v1")]
        if let Some(path) = &self.v1_socket {
            let client = eidetica::service::read_v1::ReadClient::connect(path)
                .await
                .map_err(eidetica::transaction::TransactionError::V1Capture)?;
            return database.new_transaction_v1(&client).await;
        }
        database.new_transaction().await
    }
}

#[derive(Subcommand)]
enum Command {
    /// Create the first history database or join one using an Eidetica ticket.
    Setup {
        /// Eidetica ticket from the first host; omit only when creating it.
        #[arg(conflicts_with = "database")]
        ticket: Option<DatabaseTicket>,
        /// Add this host to an existing history database root this account can open,
        /// to adopt an older installation or repair an interrupted setup.
        #[arg(long, value_parser = parse_id)]
        database: Option<ID>,
        /// Mutable display name for this host.
        #[arg(long, env = "SHISTORY_HOST_NAME")]
        name: String,
    },
    /// Change this host's display name without changing its UUID or Store.
    Rename {
        #[command(flatten)]
        capture: CaptureOptions,
        name: String,
    },
    /// Print an Eidetica ticket for setting up another host.
    Ticket,
    /// Start a history record, printing its ID.
    Start {
        #[command(flatten)]
        capture: CaptureOptions,
        #[arg(long)]
        session: String,
        #[arg(long)]
        cwd: String,
        #[arg(long)]
        started_at: String,
        /// Allow 10 seconds for this capture request instead of one second.
        #[arg(long)]
        extended_capture_deadline: bool,
    },
    /// Complete the history record with duration and exit status.
    Finish {
        #[command(flatten)]
        capture: CaptureOptions,
        id: String,
        #[arg(long)]
        duration_ms: i64,
        #[arg(long, allow_hyphen_values = true)]
        exit_status: i32,
        /// Allow 10 seconds for this capture request instead of one second.
        #[arg(long)]
        extended_capture_deadline: bool,
    },
    /// List recent history.
    List {
        #[arg(long, conflicts_with = "all_hosts")]
        host_id: Option<Uuid>,
        #[arg(long)]
        all_hosts: bool,
        #[arg(long, default_value_t = DEFAULT_LIMIT)]
        limit: usize,
        /// Show every execution rather than one newest occurrence per command.
        #[arg(long)]
        duplicates: bool,
    },
    /// Search command text.
    Search {
        text: String,
        #[arg(long, conflicts_with = "all_hosts")]
        host_id: Option<Uuid>,
        #[arg(long)]
        all_hosts: bool,
        #[arg(long, default_value_t = DEFAULT_LIMIT)]
        limit: usize,
        /// Show every execution rather than one newest occurrence per command.
        #[arg(long)]
        duplicates: bool,
    },
    /// Summarize stored history across all hosts or one host UUID.
    Summary {
        #[arg(long)]
        host_id: Option<Uuid>,
    },
    /// Check local history-recording prerequisites without writing history or initiating sync.
    Status,
}

#[tokio::main]
async fn main() -> ExitCode {
    match run(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("shistory: {error}");
            if matches!(&error, eidetica::Error::Sync(error) if matches!(**error, SyncError::BootstrapPending { .. }))
            {
                eprintln!(
                    "shistory: join pending approval; explicitly rerun setup with the same ticket and --name after approval; no automatic completion"
                );
            }
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    #[cfg(feature = "testing")]
    let default_capture_deadline = Duration::from_millis(cli.test_capture_deadline_ms);
    #[cfg(not(feature = "testing"))]
    let default_capture_deadline = CAPTURE_DEADLINE;
    #[cfg(feature = "testing")]
    let status_deadline = Duration::from_millis(cli.test_status_deadline_ms);
    #[cfg(not(feature = "testing"))]
    let status_deadline = CAPTURE_DEADLINE;

    let capture_deadline = |extended| {
        if extended {
            EXTENDED_CAPTURE_DEADLINE
        } else {
            default_capture_deadline
        }
    };
    let password_file = cli.password_file.as_deref();
    let login = || connect(&cli.user, password_file);

    match cli.command {
        Command::Setup {
            ticket,
            database,
            name,
        } => {
            let (_instance, mut user) = login().await?;
            let host = match database {
                Some(id) => setup_existing(&user, &id, &name).await?,
                None => setup(&mut user, ticket.as_ref(), &name).await?,
            };
            println!(
                "history database: {}",
                open_database(&user).await?.root_id()
            );
            println!("host id: {}", host.id);
        }
        Command::Rename { capture, name } => {
            let host_id = required_host_id(cli.host_id)?;
            let (_instance, user) = login().await?;
            let database = open_database(&user).await?;
            rename_in(capture.transaction(&database), host_id, &name).await?;
        }
        Command::Ticket => {
            let (_instance, user) = login().await?;
            println!("{}", ticket(&user).await?);
        }
        Command::Start {
            capture,
            session,
            cwd,
            started_at,
            extended_capture_deadline,
        } => {
            let host_id = required_host_id(cli.host_id)?;
            let command = read_command()?;
            if command.starts_with(' ') {
                return Ok(());
            }
            let id = capture_with_deadline(capture_deadline(extended_capture_deadline), async {
                let (_instance, user) = login().await?;
                start_in(
                    capture.capture_transaction(&user, host_id).await?,
                    host_id,
                    &session,
                    &cwd,
                    &command,
                    parse_time(&started_at)?,
                )
                .await
            })
            .await?;
            if let Some(id) = id {
                println!("{id}");
            }
        }
        Command::Finish {
            capture,
            id,
            duration_ms,
            exit_status,
            extended_capture_deadline,
        } => {
            let host_id = required_host_id(cli.host_id)?;
            capture_with_deadline(capture_deadline(extended_capture_deadline), async {
                let (_instance, user) = login().await?;
                finish_in(
                    capture.capture_transaction(&user, host_id).await?,
                    host_id,
                    &id,
                    duration_ms,
                    exit_status,
                )
                .await
            })
            .await?;
        }
        Command::List {
            host_id,
            all_hosts,
            limit,
            duplicates,
        } => {
            let (_instance, user) = login().await?;
            let database = open_database(&user).await?;
            let host_id = selected_host(host_id.or(cli.host_id), all_hosts)?;
            print_entries(
                std::io::stdout(),
                &query(&database, host_id, None, limit, duplicates).await?,
            )?;
        }
        Command::Search {
            text,
            host_id,
            all_hosts,
            limit,
            duplicates,
        } => {
            let (_instance, user) = login().await?;
            let database = open_database(&user).await?;
            let host_id = selected_host(host_id.or(cli.host_id), all_hosts)?;
            print_entries(
                std::io::stdout(),
                &query(&database, host_id, Some(&text), limit, duplicates).await?,
            )?;
        }
        Command::Summary { host_id } => {
            let (_instance, user) = login().await?;
            let database = open_database(&user).await?;
            print_summary(std::io::stdout(), &summarize(&database, host_id).await?)?;
        }
        Command::Status => status(&cli.user, password_file, cli.host_id, status_deadline).await?,
    }
    Ok(())
}

fn read_command() -> Result<String> {
    let mut command = String::new();
    std::io::stdin().read_to_string(&mut command)?;
    Ok(command)
}

async fn capture_with_deadline<T>(
    deadline: Duration,
    future: impl Future<Output = Result<T>>,
) -> Result<T> {
    tokio::time::timeout(deadline, future)
        .await
        .map_err(|_| -> eidetica::Error {
            eidetica::store::StoreError::InvalidOperation {
                store: "shistory".to_owned(),
                operation: "capture".to_owned(),
                reason: format!(
                    "daemon request exceeded the {} second capture deadline; write outcome unknown, check history before retrying",
                    deadline.as_secs_f64()
                ),
            }
            .into()
        })?
}

async fn status(
    username: &str,
    password_file: Option<&Path>,
    host_id: Option<Uuid>,
    deadline: Duration,
) -> Result<()> {
    let socket_path = default_socket_path();
    println!(
        "effective socket: {}",
        status_value(&socket_path.display().to_string())
    );
    println!("selected user: {}", status_value(username));
    let (login_check, login_operation, login_hint) = if password_file.is_some() {
        (
            "account login",
            "account login",
            "check the private password file and the selected SHISTORY_USER",
        )
    } else {
        (
            "passwordless user",
            "passwordless user login",
            "create the configured passwordless daemon user or select it with SHISTORY_USER",
        )
    };

    let mut healthy = true;
    let host_id = match host_id {
        Some(host_id) => {
            println!("host configuration: {host_id}");
            Some(host_id)
        }
        None => {
            healthy = false;
            println!(
                "host configuration: failed — set SHISTORY_HOST_ID or --host-id to the UUID printed by setup"
            );
            None
        }
    };

    let instance = match status_with_deadline(
        deadline,
        "daemon connection",
        Instance::connect(default_socket_url()),
    )
    .await
    {
        Ok(instance) => {
            println!("daemon connectivity: ok");
            instance
        }
        Err(error) => {
            println!(
                "daemon connectivity: failed — {}; start the Eidetica daemon or set EIDETICA_SOCKET to its service socket",
                status_error_value(&error)
            );
            println!("{login_check}: skipped — daemon connection failed");
            println!("history database: skipped — daemon connection failed");
            println!("configured host: skipped — daemon connection failed");
            status_limitations();
            return status_result(false);
        }
    };

    let user = match status_with_deadline(
        deadline,
        login_operation,
        login_account(&instance, username, password_file),
    )
    .await
    {
        Ok(user) => {
            println!("{login_check}: ok");
            user
        }
        Err(error) => {
            println!(
                "{login_check}: failed — {}; {login_hint}",
                status_error_value(&error)
            );
            println!("history database: skipped — {login_operation} failed");
            println!("configured host: skipped — {login_operation} failed");
            status_limitations();
            return status_result(false);
        }
    };

    let database =
        match status_with_deadline(deadline, "history database lookup", open_database(&user)).await
        {
            Ok(database) => {
                println!(
                    "history database: ok ({})",
                    status_value(&database.root_id().to_string())
                );
                database
            }
            Err(error) => {
                println!(
                    "history database: failed — {}; run shistory setup once for this user",
                    status_error_value(&error)
                );
                println!("configured host: skipped — history database lookup failed");
                status_limitations();
                return status_result(false);
            }
        };

    match host_id {
        Some(host_id) => {
            match status_with_deadline(deadline, "configured host lookup", host(&database, host_id))
                .await
            {
                Ok(host) => println!(
                    "configured host: ok ({host_id}, {})",
                    bounded_escaped(&host.name, HOST_DISPLAY_LIMIT)
                ),
                Err(error) => {
                    healthy = false;
                    println!(
                        "configured host: failed — {}; use the UUID printed by setup for this host",
                        status_error_value(&error)
                    );
                }
            }
        }
        None => println!("configured host: skipped — no host UUID is configured"),
    }

    status_limitations();
    status_result(healthy)
}

fn status_limitations() {
    println!("shell hooks: not checked — status cannot inspect a parent shell");
    println!("remote synchronization: not checked — status does not attempt or prove sync");
    println!(
        "write readiness: not checked — status does not write a probe; service login may idempotently bootstrap missing user-tree metadata"
    );
}

fn status_value(value: &str) -> String {
    bounded_escaped(value, STATUS_VALUE_LIMIT)
}

fn status_error_value(error: &impl std::fmt::Display) -> String {
    bounded_escaped(&error.to_string(), STATUS_ERROR_LIMIT)
}

async fn status_with_deadline<T>(
    deadline: Duration,
    operation: &str,
    future: impl Future<Output = Result<T>>,
) -> Result<T> {
    tokio::time::timeout(deadline, future).await.map_err(|_| {
        status_error(format!(
            "{operation} exceeded the {} second diagnostic deadline",
            deadline.as_secs_f64()
        ))
    })?
}

fn status_result(healthy: bool) -> Result<()> {
    if healthy {
        Ok(())
    } else {
        Err(status_error(
            "diagnostics found local recording prerequisites that need attention".to_owned(),
        ))
    }
}

fn status_error(reason: String) -> eidetica::Error {
    StoreError::InvalidOperation {
        store: "shistory".to_owned(),
        operation: "status".to_owned(),
        reason,
    }
    .into()
}

fn required_host_id(host_id: Option<Uuid>) -> Result<Uuid> {
    host_id.ok_or_else(|| {
        eidetica::store::StoreError::InvalidConfiguration {
            store: "shistory".to_owned(),
            reason: "set --host-id or SHISTORY_HOST_ID to the UUID printed by setup".to_owned(),
        }
        .into()
    })
}

fn selected_host(host_id: Option<Uuid>, all_hosts: bool) -> Result<Option<Uuid>> {
    if all_hosts {
        Ok(None)
    } else {
        required_host_id(host_id).map(Some)
    }
}

fn parse_time(value: &str) -> Result<DateTime<Utc>> {
    DateTime::from_str(value).map_err(|error| {
        eidetica::store::StoreError::InvalidConfiguration {
            store: "shistory".to_owned(),
            reason: format!("invalid RFC 3339 timestamp '{value}': {error}"),
        }
        .into()
    })
}

fn parse_id(value: &str) -> std::result::Result<ID, String> {
    ID::parse(value).map_err(|error| error.to_string())
}

#[cfg(all(test, feature = "service-read-v1"))]
mod tests {
    use eidetica::{service::read_v1::CommitError, transaction::TransactionError};

    use super::*;

    #[tokio::test]
    async fn capture_deadline_preserves_uncertain_v1_entry() {
        let entry = ID::from_bytes("uncertain shistory submission");
        let mut attempts = 0;
        let result: Result<Option<String>> =
            capture_with_deadline(EXTENDED_CAPTURE_DEADLINE, async {
                attempts += 1;
                Err(TransactionError::V1Submit(CommitError::Uncertain {
                    entry: entry.clone(),
                })
                .into())
            })
            .await;

        let eidetica::Error::Transaction(error) =
            result.expect_err("capture must not report success")
        else {
            panic!("capture must preserve the transaction error");
        };
        let TransactionError::V1Submit(CommitError::Uncertain { entry: actual }) = *error else {
            panic!("capture must preserve the uncertain submission: {error:?}");
        };
        assert_eq!(actual, entry);
        assert_eq!(attempts, 1);
    }
}
