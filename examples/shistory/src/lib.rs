use std::{
    collections::{BTreeMap, HashSet},
    fs::File,
    future::Future,
    io::{self, Read, Write},
    os::unix::fs::MetadataExt,
    path::Path,
};

use chrono::{DateTime, Utc};
use eidetica::{
    AccountSession, Database, ID, Instance, Result, Transaction,
    account::SyncSettings,
    auth::{AuthKey, Permission},
    crdt::Doc,
    service::default_socket_url,
    store::{Store, StoreError, Table},
    sync::DatabaseTicket,
};
use rustix::{
    fs::{Mode, OFlags, open},
    process::geteuid,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

const DATABASE_NAME: &str = "shistory";
/// Account reference namespace and name remembering the selected history root.
pub const REFERENCE_NAMESPACE: &str = "shistory";
pub const REFERENCE_NAME: &str = "history";
const HOSTS_STORE: &str = "hosts";
const HISTORY_STORE_PREFIX: &str = "history-";
pub const DEFAULT_LIMIT: usize = 20;
pub const MAX_LIMIT: usize = 1000;
pub const COMMAND_DISPLAY_LIMIT: usize = 80;
pub const CWD_DISPLAY_LIMIT: usize = 40;
pub const HOST_DISPLAY_LIMIT: usize = 20;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryEntry {
    pub command: String,
    pub started_at: DateTime<Utc>,
    pub cwd: String,
    pub duration_ms: Option<i64>,
    pub exit_status: Option<i32>,
    pub host_id: Uuid,
    #[serde(skip)]
    pub host_name: String,
    #[serde(skip)]
    pub entry_id: String,
    pub session: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Host {
    pub id: Uuid,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistorySummary {
    pub total: usize,
    pub first_started_at: Option<DateTime<Utc>>,
    pub last_started_at: Option<DateTime<Utc>>,
    pub successes: usize,
    pub failures: usize,
    pub incomplete: usize,
    pub most_common_command: Option<(String, usize)>,
    pub longest_runtime: Option<HistoryEntry>,
    pub machine_counts: Vec<(Uuid, String, usize)>,
}

pub async fn connect(
    username: &str,
    password_file: Option<&Path>,
) -> Result<(Instance, AccountSession)> {
    connect_and_login(&default_socket_url(), username, password_file).await
}

pub async fn connect_to(
    socket_url: impl AsRef<str>,
    username: &str,
) -> Result<(Instance, AccountSession)> {
    connect_and_login(socket_url.as_ref(), username, None).await
}

async fn connect_and_login(
    socket_url: &str,
    username: &str,
    password_file: Option<&Path>,
) -> Result<(Instance, AccountSession)> {
    let instance =
        Instance::connect(socket_url)
            .await
            .map_err(|error| StoreError::InvalidOperation {
                store: "shistory".to_owned(),
                operation: "connect".to_owned(),
                reason: format!("Eidetica daemon at {socket_url} is unavailable: {error}"),
            })?;
    let session = login_account(&instance, username, password_file).await?;
    Ok((instance, session))
}

/// Log in as the requested user. Only an unconfigured password file permits
/// the legacy empty password.
pub async fn login_account(
    instance: &Instance,
    username: &str,
    password_file: Option<&Path>,
) -> Result<AccountSession> {
    let Some(path) = password_file else {
        return instance.login_account(username, "").await;
    };

    // File I/O can stall even on a regular file. Don't block a Tokio worker or
    // use its blocking pool, which the CLI runtime would join on timeout/exit.
    let path = path.to_owned();
    let (send, receive) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .spawn(move || {
            let _ = send.send(read_password_file(&path));
        })
        .map_err(|_| configuration_error("cannot start password file reader".to_owned()))?;
    let bytes = receive
        .await
        .map_err(|_| configuration_error("password file reader did not finish".to_owned()))??;
    let line = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    let password = std::str::from_utf8(line)
        .ok()
        .filter(|line| !line.is_empty() && !line.contains(['\n', '\r', '\0']))
        .ok_or_else(|| {
            configuration_error("password file must contain one non-empty UTF-8 line".to_owned())
        })?;

    // Never render an underlying credential or daemon error in configured mode.
    instance
        .login_account(username, password)
        .await
        .map_err(|_| {
            configuration_error("unable to log in with the configured password file".to_owned())
        })
}

fn read_password_file(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    const MAX_SIZE: u64 = 4096;
    let file = File::from(
        open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| configuration_error(format!("cannot open password file: {error}")))?,
    );
    // Check the opened descriptor before reading rather than trusting a stat of the path.
    let metadata = file
        .metadata()
        .map_err(|error| configuration_error(format!("cannot inspect password file: {error}")))?;
    if !metadata.is_file()
        || metadata.uid() != geteuid().as_raw()
        || !matches!(metadata.mode() & 0o7777, 0o400 | 0o600)
    {
        return Err(configuration_error(
            "password file must be an owned regular file with mode 0400 or 0600".to_owned(),
        ));
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_SIZE as usize + 1));
    file.take(MAX_SIZE + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| configuration_error(format!("cannot read password file: {error}")))?;
    if bytes.len() as u64 > MAX_SIZE {
        return Err(configuration_error(
            "password file exceeds 4096 bytes".to_owned(),
        ));
    }
    Ok(bytes)
}

/// Create the first history database, or join one from a ticket, then add a host.
///
/// Setup is the only path that creates or joins a history root. Run it from one
/// shell at a time per Account: the remembered reference is an ordinary CRDT
/// write, not a distributed compare-and-set.
pub async fn setup(
    session: &mut AccountSession,
    ticket: Option<&DatabaseTicket>,
    name: &str,
) -> Result<Host> {
    validate_name(name)?;
    let remembered = session
        .reference(REFERENCE_NAMESPACE, REFERENCE_NAME)
        .await?;
    if let Some(id) = &remembered
        && ticket.is_none_or(|ticket| ticket.database_id() != id)
    {
        return Err(configuration_error(format!(
            "history database {id} is already selected for this account; add a host to it with setup --database {id}, never a replacement tree"
        )));
    }
    let database = match ticket {
        Some(ticket) => {
            let key = session.get_default_key()?;
            session
                .join(
                    ticket,
                    &key,
                    Permission::Write(10),
                    SyncSettings::on_commit(),
                    None,
                )
                .await?
        }
        None => {
            refuse_unremembered_legacy(session).await?;
            create_database(session).await?
        }
    };
    add_host(session, &database, remembered.is_none(), name).await
}

/// Add a host to an existing history root named by its ID.
///
/// This adopts a legacy installation's database, or repairs a setup that created
/// or joined the root but did not finish remembering it or recording the host.
pub async fn setup_existing(session: &AccountSession, id: &ID, name: &str) -> Result<Host> {
    validate_name(name)?;
    let remembered = session
        .reference(REFERENCE_NAMESPACE, REFERENCE_NAME)
        .await?;
    if remembered
        .as_ref()
        .is_some_and(|remembered| remembered != id)
    {
        return Err(configuration_error(format!(
            "history database {} is already selected for this account; refusing to select {id}",
            remembered.unwrap()
        )));
    }
    let database = open_selected(session, id).await?;
    add_host(session, &database, remembered.is_none(), name).await
}

async fn add_host(
    session: &AccountSession,
    database: &Database,
    remember: bool,
    name: &str,
) -> Result<Host> {
    let id = database.root_id();
    let repair = |error: eidetica::Error| -> eidetica::Error {
        configuration_error(format!(
            "history database {id} exists but setup did not finish ({error}); retry with setup --database {id}"
        ))
    };
    // Remember the root before adding a host so a retry repairs this target.
    if remember {
        session
            .set_reference(REFERENCE_NAMESPACE, REFERENCE_NAME, id)
            .await
            .map_err(repair)?;
    }
    let host = Host {
        id: Uuid::new_v4(),
        name: name.to_owned(),
    };
    save_host(database, &host).await.map_err(repair)?;
    Ok(host)
}

pub async fn ticket(session: &AccountSession) -> Result<DatabaseTicket> {
    let database = open_database(session).await?;
    database.share().await?;
    database.ticket().await
}

pub async fn rename(database: &Database, host_id: Uuid, name: &str) -> Result<()> {
    rename_in(database.new_transaction(), host_id, name).await
}

/// Change the display name and commit, opening the selected transaction only after validation.
pub async fn rename_in(
    transaction: impl Future<Output = Result<Transaction>>,
    host_id: Uuid,
    name: &str,
) -> Result<()> {
    validate_name(name)?;
    let transaction = transaction.await?;
    let hosts = transaction.get_store::<Table<Host>>(HOSTS_STORE).await?;
    let mut host = hosts.get(&host_id.to_string()).await?;
    host.name = name.to_owned();
    hosts.set(&host_id.to_string(), host).await?;
    transaction.commit().await.map(|_| ())
}

async fn save_host(database: &Database, host: &Host) -> Result<()> {
    let transaction = database.new_transaction().await?;
    transaction
        .get_store::<Table<Host>>(HOSTS_STORE)
        .await?
        .set(&host.id.to_string(), host.clone())
        .await?;
    transaction.commit().await.map(|_| ())
}

pub async fn host(database: &Database, host_id: Uuid) -> Result<Host> {
    database
        .get_store_viewer::<Table<Host>>(HOSTS_STORE)
        .await?
        .get(&host_id.to_string())
        .await
}

/// Validate the host against the same cut as the history write.
async fn host_in(transaction: &Transaction, host_id: Uuid) -> Result<Host> {
    Table::<Host>::load(transaction, HOSTS_STORE.to_owned())
        .await?
        .get(&host_id.to_string())
        .await
}

pub async fn start(
    database: &Database,
    host_id: Uuid,
    session: &str,
    cwd: &str,
    command: &str,
    started_at: DateTime<Utc>,
) -> Result<Option<String>> {
    if command.starts_with(' ') {
        return Ok(None);
    }
    start_in(
        database.new_transaction().await?,
        host_id,
        session,
        cwd,
        command,
        started_at,
    )
    .await
}

/// Append and commit on the selected transaction. Never retry an uncertain commit.
pub async fn start_in(
    transaction: Transaction,
    host_id: Uuid,
    session: &str,
    cwd: &str,
    command: &str,
    started_at: DateTime<Utc>,
) -> Result<Option<String>> {
    if command.starts_with(' ') {
        return Ok(None);
    }
    host_in(&transaction, host_id).await?;
    let id = transaction
        .get_store::<Table<HistoryEntry>>(&history_store(host_id))
        .await?
        .insert(HistoryEntry {
            command: command.to_owned(),
            started_at,
            cwd: cwd.to_owned(),
            duration_ms: None,
            exit_status: None,
            host_id,
            host_name: String::new(),
            entry_id: String::new(),
            session: session.to_owned(),
        })
        .await?;
    transaction.commit().await?;
    Ok(Some(id))
}

pub async fn finish(
    database: &Database,
    host_id: Uuid,
    id: &str,
    duration_ms: i64,
    exit_status: i32,
) -> Result<()> {
    finish_in(
        database.new_transaction().await?,
        host_id,
        id,
        duration_ms,
        exit_status,
    )
    .await
}

/// Complete and commit a record on the selected transaction.
pub async fn finish_in(
    transaction: Transaction,
    host_id: Uuid,
    id: &str,
    duration_ms: i64,
    exit_status: i32,
) -> Result<()> {
    host_in(&transaction, host_id).await?;
    let history = transaction
        .get_store::<Table<HistoryEntry>>(&history_store(host_id))
        .await?;
    let mut entry = history.get(id).await?;
    entry.duration_ms = Some(duration_ms.max(0));
    entry.exit_status = Some(exit_status);
    history.set(id, entry).await?;
    transaction.commit().await.map(|_| ())
}

pub async fn query(
    database: &Database,
    host_id: Option<Uuid>,
    text: Option<&str>,
    limit: usize,
    duplicates: bool,
) -> Result<Vec<HistoryEntry>> {
    validate_limit(limit)?;
    query_in(
        &database.new_transaction().await?,
        host_id,
        text,
        limit,
        duplicates,
    )
    .await
}

/// Resolve hosts and their history at one transaction boundary.
pub async fn query_in(
    transaction: &Transaction,
    host_id: Option<Uuid>,
    text: Option<&str>,
    limit: usize,
    duplicates: bool,
) -> Result<Vec<HistoryEntry>> {
    validate_limit(limit)?;
    let mut entries = matching_entries(transaction, host_id, text).await?;
    if !duplicates {
        let mut commands = HashSet::new();
        entries.retain(|entry| commands.insert(entry.command.clone()));
    }
    entries.truncate(limit);
    Ok(entries)
}

pub async fn summarize(database: &Database, host_id: Option<Uuid>) -> Result<HistorySummary> {
    summarize_in(&database.new_transaction().await?, host_id).await
}

/// Count all matching records at the same boundary as a list or search.
pub async fn summarize_in(
    transaction: &Transaction,
    host_id: Option<Uuid>,
) -> Result<HistorySummary> {
    let entries = matching_entries(transaction, host_id, None).await?;
    Ok(HistorySummary::from_entries(entries))
}

pub fn print_entries(mut output: impl Write, entries: &[HistoryEntry]) -> io::Result<()> {
    writeln!(
        output,
        "start time\thost\texit status\tduration (ms)\tworking directory\tcommand"
    )?;
    for entry in entries {
        let status = entry
            .exit_status
            .map_or_else(|| "incomplete".to_owned(), |status| status.to_string());
        writeln!(
            output,
            "{}\t{}\t{}\t{}\t{}\t{}",
            entry.started_at.to_rfc3339(),
            bounded_escaped(&entry.host_name, HOST_DISPLAY_LIMIT),
            status,
            entry
                .duration_ms
                .map_or_else(|| "-".to_owned(), |ms| ms.to_string()),
            bounded_escaped(&entry.cwd, CWD_DISPLAY_LIMIT),
            bounded_escaped(&entry.command, COMMAND_DISPLAY_LIMIT),
        )?;
    }
    Ok(())
}

pub fn print_summary(mut output: impl Write, summary: &HistorySummary) -> io::Result<()> {
    writeln!(output, "total records: {}", summary.total)?;
    if let (Some(first), Some(last)) = (summary.first_started_at, summary.last_started_at) {
        writeln!(
            output,
            "date range: {} to {}",
            first.to_rfc3339(),
            last.to_rfc3339()
        )?;
    }
    writeln!(
        output,
        "status: {} success, {} failure, {} incomplete",
        summary.successes, summary.failures, summary.incomplete
    )?;
    if let Some((command, count)) = &summary.most_common_command {
        writeln!(
            output,
            "most common command: {} ({count})",
            bounded_escaped(command, COMMAND_DISPLAY_LIMIT)
        )?;
    }
    if let Some(entry) = &summary.longest_runtime {
        writeln!(
            output,
            "longest runtime: {} ms\t{}\t{}",
            entry.duration_ms.unwrap_or_default(),
            bounded_escaped(&entry.host_name, HOST_DISPLAY_LIMIT),
            bounded_escaped(&entry.command, COMMAND_DISPLAY_LIMIT),
        )?;
    }
    writeln!(output, "records by machine:")?;
    for (id, name, count) in &summary.machine_counts {
        writeln!(
            output,
            "{}\t{}\t{count}",
            bounded_escaped(name, HOST_DISPLAY_LIMIT),
            id,
        )?;
    }
    Ok(())
}

impl HistorySummary {
    fn from_entries(entries: Vec<HistoryEntry>) -> Self {
        let mut command_counts = BTreeMap::new();
        let mut machine_counts = BTreeMap::new();
        let mut successes = 0;
        let mut failures = 0;
        let mut incomplete = 0;
        let mut longest_runtime: Option<HistoryEntry> = None;

        for entry in &entries {
            match entry.exit_status {
                Some(0) => successes += 1,
                Some(_) => failures += 1,
                None => incomplete += 1,
            }
            let command = entry.command.split_whitespace().next().unwrap_or("(empty)");
            *command_counts.entry(command.to_owned()).or_insert(0) += 1;
            let machine = machine_counts
                .entry(entry.host_id)
                .or_insert_with(|| (entry.host_name.clone(), 0));
            machine.1 += 1;
            if entry.duration_ms.is_some_and(|duration| {
                longest_runtime.as_ref().is_none_or(|longest| {
                    duration > longest.duration_ms.unwrap_or_default()
                        || (duration == longest.duration_ms.unwrap_or_default()
                            && entry_tie_key(entry) < entry_tie_key(longest))
                })
            }) {
                longest_runtime = Some(entry.clone());
            }
        }

        let most_common_command = command_counts.into_iter().max_by(
            |(left_command, left_count), (right_command, right_count)| {
                left_count
                    .cmp(right_count)
                    .then_with(|| right_command.cmp(left_command))
            },
        );
        let first_started_at = entries.last().map(|entry| entry.started_at);
        let last_started_at = entries.first().map(|entry| entry.started_at);
        Self {
            total: entries.len(),
            first_started_at,
            last_started_at,
            successes,
            failures,
            incomplete,
            most_common_command,
            longest_runtime,
            machine_counts: machine_counts
                .into_iter()
                .map(|(id, (name, count))| (id, name, count))
                .collect(),
        }
    }
}

fn entry_tie_key(entry: &HistoryEntry) -> (&str, Uuid, DateTime<Utc>, &str, &str, &str) {
    (
        &entry.command,
        entry.host_id,
        entry.started_at,
        &entry.cwd,
        &entry.session,
        &entry.entry_id,
    )
}

async fn matching_entries(
    transaction: &Transaction,
    host_id: Option<Uuid>,
    text: Option<&str>,
) -> Result<Vec<HistoryEntry>> {
    let hosts = Table::<Host>::load(transaction, HOSTS_STORE.to_owned()).await?;
    let mut host_ids = match host_id {
        Some(host_id) => vec![host_id],
        None => configured_hosts(&hosts).await?,
    };
    host_ids.sort_unstable();
    let mut entries = Vec::new();
    for host_id in host_ids {
        let host_name = hosts.get(&host_id.to_string()).await?.name;
        let history = Table::<HistoryEntry>::load(transaction, history_store(host_id)).await?;
        entries.extend(
            history
                .search(|entry| text.is_none_or(|text| entry.command.contains(text)))
                .await?
                .into_iter()
                .map(|(entry_id, mut entry)| {
                    entry.host_name = host_name.clone();
                    entry.entry_id = entry_id;
                    entry
                }),
        );
    }
    entries.sort_by(|left, right| {
        right
            .started_at
            .cmp(&left.started_at)
            .then_with(|| left.host_id.cmp(&right.host_id))
            .then_with(|| left.command.cmp(&right.command))
            .then_with(|| left.cwd.cmp(&right.cwd))
            .then_with(|| left.session.cmp(&right.session))
            .then_with(|| left.exit_status.cmp(&right.exit_status))
            .then_with(|| left.duration_ms.cmp(&right.duration_ms))
            .then_with(|| left.entry_id.cmp(&right.entry_id))
    });
    Ok(entries)
}

fn validate_limit(limit: usize) -> Result<()> {
    if limit == 0 || limit > MAX_LIMIT {
        return Err(StoreError::InvalidConfiguration {
            store: "shistory".to_owned(),
            reason: format!("limit must be between 1 and {MAX_LIMIT}"),
        }
        .into());
    }
    Ok(())
}

pub fn bounded_escaped(value: &str, limit: usize) -> String {
    let mut display = String::new();
    for character in value.chars() {
        let escaped = if character.is_control() {
            character.escape_default().to_string()
        } else {
            character.to_string()
        };
        if display.chars().count() + escaped.chars().count() > limit {
            while display.chars().count() >= limit {
                display.pop();
            }
            display.push('…');
            break;
        }
        display.push_str(&escaped);
    }
    display
}

async fn create_database(session: &mut AccountSession) -> Result<Database> {
    let mut settings = Doc::new();
    settings.set("name", DATABASE_NAME);
    let key = session.get_default_key()?;
    let database = session.create_database(settings, &key).await?;
    let transaction = database.new_transaction().await?;
    transaction
        .get_settings()?
        .set_auth_key(&key, AuthKey::active(None, Permission::Admin(0)))
        .await?;
    transaction
        .get_settings()?
        .set_global_auth_key(AuthKey::active(None, Permission::Write(10)))
        .await?;
    transaction.commit().await?;
    session
        .track_database(database.root_id().clone(), &key, SyncSettings::on_commit())
        .await?;
    Ok(database)
}

/// Refuse first-host setup when an unremembered legacy history database exists.
async fn refuse_unremembered_legacy(session: &AccountSession) -> Result<()> {
    match session.find_database(DATABASE_NAME).await {
        Ok(databases) => {
            let ids = databases
                .iter()
                .map(|database| database.root_id().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            Err(configuration_error(format!(
                "existing history database {ids} is not yet remembered; select it with setup --database <ID> instead of creating another"
            )))
        }
        Err(error) if error.is_not_found() => Ok(()),
        Err(error) => Err(error),
    }
}

/// Open the remembered history database without changing any state.
///
/// Installations without a reference fall back to the unique tracked database
/// named `shistory`; only a validated capture migrates them. A present reference
/// never falls back to a name scan or a replacement tree.
pub async fn open_database(session: &AccountSession) -> Result<Database> {
    match session
        .reference(REFERENCE_NAMESPACE, REFERENCE_NAME)
        .await?
    {
        Some(id) => open_selected(session, &id).await,
        None => legacy_database(session).await,
    }
}

/// Open and validate this host's history before writing or migrating a legacy selection.
///
/// Permissions and tips are rechecked on every call; nothing is cached.
pub async fn open_capture_database(session: &AccountSession, host_id: Uuid) -> Result<Database> {
    let remembered = session
        .reference(REFERENCE_NAMESPACE, REFERENCE_NAME)
        .await?;
    let database = match &remembered {
        Some(id) => open_selected(session, id).await?,
        None => legacy_database(session).await?,
    };
    host(&database, host_id).await?;
    if remembered.is_none() {
        session
            .set_reference(REFERENCE_NAMESPACE, REFERENCE_NAME, database.root_id())
            .await?;
    }
    Ok(database)
}

async fn open_selected(session: &AccountSession, id: &ID) -> Result<Database> {
    // Key mappings can outlive tracking; require both, without caching access.
    session.database(id).await?;
    session.open_database(id).await
}

async fn legacy_database(session: &AccountSession) -> Result<Database> {
    let mut databases = session.find_database(DATABASE_NAME).await?;
    if databases.len() != 1 {
        return Err(configuration_error(format!(
            "found {} tracked databases named {DATABASE_NAME} and no remembered reference; select one with setup --database <ID>",
            databases.len()
        )));
    }
    Ok(databases.pop().unwrap())
}

fn configuration_error(reason: String) -> eidetica::Error {
    StoreError::InvalidConfiguration {
        store: DATABASE_NAME.to_owned(),
        reason,
    }
    .into()
}

async fn configured_hosts(hosts: &Table<Host>) -> Result<Vec<Uuid>> {
    hosts
        .search(|_| true)
        .await?
        .into_iter()
        .map(|(_, host)| Ok(host.id))
        .collect()
}

fn validate_name(name: &str) -> Result<()> {
    if name.trim().is_empty() {
        return Err(StoreError::InvalidConfiguration {
            store: HOSTS_STORE.to_owned(),
            reason: "host display name must not be empty".to_owned(),
        }
        .into());
    }
    Ok(())
}

fn history_store(host_id: Uuid) -> String {
    format!("{HISTORY_STORE_PREFIX}{host_id}")
}
