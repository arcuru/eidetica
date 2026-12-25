use std::collections::{BTreeMap, BTreeSet};

use crate::{
    ID, Result,
    account::{AccountError, local_logins, local_state},
    backend::BackendError,
    instance::InstanceError,
    sync::recorded_dependency_graph,
};

use super::InstanceAdmin;

/// Installation-local inventory of retained Entry payload bytes and their known retainers.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct InstanceStorageReport {
    /// Stored history rows ordered by database root ID, including partial histories.
    pub databases: BTreeMap<ID, DatabaseStorage>,
    /// Local login labels for each registered Account root, including disabled logins.
    pub account_names: BTreeMap<ID, BTreeSet<String>>,
    /// Bytes across all stored databases.
    pub total_entry_bytes: u64,
    /// Bytes with exactly one known retainer, an Account. Omitted Accounts have zero.
    pub exclusive_account_bytes: BTreeMap<ID, u64>,
    /// Bytes retained by at least one Account plus another Account or the instance.
    pub shared_entry_bytes: u64,
    /// Bytes retained only for instance reasons or with no known retainer.
    pub non_account_entry_bytes: u64,
}

/// Retained payload bytes and recorded reasons for one database.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DatabaseStorage {
    /// Stored Entry DAG-CBOR octets, including the root if held and all verification statuses.
    pub entry_bytes: u64,
    /// Known reasons. Empty means unattributed, not safe to delete.
    pub reasons: BTreeSet<StorageReason>,
}

/// Who directly or indirectly retains a database on this installation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum StorageRetainer {
    /// An Account, identified by its stable root ID, not its login ID or name.
    Account(ID),
    /// This installation, independently of any Account.
    Instance,
}

/// The direct reason that started attribution, even for an inherited dependency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum StorageReasonKind {
    /// The root of a registered local Account.
    RegisteredAccount,
    /// An explicit local tracked database, regardless of sync preferences.
    TrackedDatabase,
    /// An explicit local tracked Identity.
    TrackedIdentity,
    /// An installation system database recorded in instance metadata.
    SystemDatabase,
}

/// Evidence of a direct or inherited reason to retain a stored database.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub struct StorageReason {
    /// Account or instance retaining the origin.
    pub retainer: StorageRetainer,
    /// Database with the original direct reason.
    pub origin_database: ID,
    /// The original direct reason.
    pub kind: StorageReasonKind,
    /// `None` for a direct reason; otherwise the immediate parent in the
    /// recorded dependency graph. Multiple incoming edges can be reported.
    pub via_parent: Option<ID>,
}

impl InstanceAdmin<'_> {
    /// Report logical local Entry storage and recorded retention reasons.
    ///
    /// Embedded instances only. Reads persisted local registrations, explicit
    /// tracking, system roots and the recorded sync dependency graph without
    /// starting sync. A missing sync database ID means no graph was recorded;
    /// a graph that cannot be read or decoded returns an error.
    ///
    /// This is best-effort, not an atomic snapshot across history, logins and
    /// sync metadata. It is not physical disk usage, an authorization check,
    /// or a deletion decision. No credentials or login IDs are returned.
    pub async fn storage_report(&self) -> Result<InstanceStorageReport> {
        let instance = self.user.instance();
        let backend = instance.require_local_engine()?;
        let metadata = backend
            .get_instance_metadata()
            .await?
            .ok_or(InstanceError::NotInitialized)?;
        let graph = match &metadata.sync_db {
            Some(id) => recorded_dependency_graph(instance, id).await?,
            None => BTreeMap::new(),
        };
        let mut account_names = BTreeMap::<ID, BTreeSet<String>>::new();
        let mut sources = BTreeSet::new();
        for id in [metadata.users_db, metadata.databases_db]
            .into_iter()
            .chain(metadata.sync_db)
        {
            sources.insert((
                id,
                StorageRetainer::Instance,
                StorageReasonKind::SystemDatabase,
            ));
        }
        for (login_id, info) in local_logins::records(instance).await? {
            if info.account_id.is_empty() {
                return Err(AccountError::InvalidLocalState.into());
            }
            let account = StorageRetainer::Account(info.account_id.clone());
            account_names
                .entry(info.account_id.clone())
                .or_default()
                .insert(info.username);
            sources.insert((
                info.account_id,
                account.clone(),
                StorageReasonKind::RegisteredAccount,
            ));
            let state = local_state::read(instance, &login_id).await?;
            for (key, tracked) in state.databases {
                if tracked.database_id.is_empty() || tracked.database_id.to_string() != key {
                    return Err(AccountError::InvalidLocalState.into());
                }
                sources.insert((
                    tracked.database_id,
                    account.clone(),
                    StorageReasonKind::TrackedDatabase,
                ));
            }
            for tracked in state.identities.into_values() {
                if tracked.root_id.is_empty() {
                    return Err(AccountError::InvalidLocalState.into());
                }
                sources.insert((
                    tracked.root_id,
                    account.clone(),
                    StorageReasonKind::TrackedIdentity,
                ));
            }
        }
        build_report(
            backend.entry_storage_bytes().await?,
            account_names,
            sources,
            &graph,
        )
    }
}

fn build_report(
    sizes: BTreeMap<ID, u64>,
    account_names: BTreeMap<ID, BTreeSet<String>>,
    sources: BTreeSet<(ID, StorageRetainer, StorageReasonKind)>,
    graph: &BTreeMap<ID, BTreeSet<ID>>,
) -> Result<InstanceStorageReport> {
    let mut report = InstanceStorageReport {
        databases: sizes
            .into_iter()
            .map(|(id, entry_bytes)| {
                (
                    id,
                    DatabaseStorage {
                        entry_bytes,
                        reasons: BTreeSet::new(),
                    },
                )
            })
            .collect(),
        account_names,
        total_entry_bytes: 0,
        exclusive_account_bytes: BTreeMap::new(),
        shared_entry_bytes: 0,
        non_account_entry_bytes: 0,
    };
    for (origin, retainer, kind) in sources {
        let mut record = |id: &ID, via_parent: Option<ID>| {
            if let Some(row) = report.databases.get_mut(id) {
                row.reasons.insert(StorageReason {
                    retainer: retainer.clone(),
                    origin_database: origin.clone(),
                    kind,
                    via_parent,
                });
            }
        };
        record(&origin, None);
        let mut pending = vec![&origin];
        let mut visited = BTreeSet::new();
        while let Some(parent) = pending.pop() {
            if !visited.insert(parent) {
                continue;
            }
            for child in graph.get(parent).into_iter().flatten() {
                // A cycle back to the origin doesn't create an inherited reason
                // for that direct source. Still record all other incoming edges.
                if child != &origin {
                    record(child, Some(parent.clone()));
                    pending.push(child);
                }
            }
        }
    }
    for row in report.databases.values() {
        add_bytes(&mut report.total_entry_bytes, row.entry_bytes)?;
        let mut account = None;
        let mut shared = false;
        let mut instance = false;
        for reason in &row.reasons {
            match &reason.retainer {
                StorageRetainer::Instance => instance = true,
                StorageRetainer::Account(id) => {
                    shared |= account.replace(id).is_some_and(|earlier| earlier != id);
                }
            }
        }
        let bucket = match account {
            Some(_) if shared || instance => &mut report.shared_entry_bytes,
            Some(id) => report
                .exclusive_account_bytes
                .entry(id.clone())
                .or_default(),
            None => &mut report.non_account_entry_bytes,
        };
        add_bytes(bucket, row.entry_bytes)?;
    }
    Ok(report)
}

fn add_bytes(total: &mut u64, bytes: u64) -> Result<()> {
    *total = total
        .checked_add(bytes)
        .ok_or(BackendError::EntryStorageSizeOverflow)?;
    Ok(())
}
