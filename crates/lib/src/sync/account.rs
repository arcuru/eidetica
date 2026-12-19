//! AccountSession synchronization methods for the sync system.

use std::collections::{BTreeMap, HashMap, HashSet};

use super::{Sync, SyncError, account_sync_manager::AccountSyncManager};
use crate::{
    Error, Instance, Result, Snapshot,
    account::{AccountStatus, SyncSettings, TrackedDatabase, local_db, local_state},
    backend::LocalAccountStateFormat,
    entry::ID,
    instance::settings_merge::merge_sync_settings,
};

/// Tracked databases for one login, read without any unlocked key. Managed
/// working state is read through the Instance's device grant. Denial is an
/// inactive contribution; a failed observation also leaves reconciliation pending.
async fn read_tracked(
    instance: &crate::Instance,
    login_id: &str,
    account_id: &ID,
    managed: bool,
) -> Result<Option<BTreeMap<String, TrackedDatabase>>> {
    #[cfg(test)]
    if tests::fail_tracking_read(account_id) {
        return Err(std::io::Error::other("injected tracking read failure").into());
    }
    if !managed {
        let scope = local_state::LocalScope::background(login_id, account_id);
        return Ok(Some(local_state::read(instance, &scope).await?.databases));
    }
    Box::pin(local_db::read_tracking(instance, account_id)).await
}

async fn login_records(instance: &Instance) -> Result<Vec<(String, crate::account::AccountInfo)>> {
    #[cfg(test)]
    tests::LOGIN_SCANS
        .try_with(|scans| scans.set(scans.get() + 1))
        .ok();
    crate::account::local_logins::records(instance).await
}

async fn read_policy_presence(instance: &Instance, account: &ID) -> Result<Vec<ID>> {
    #[cfg(test)]
    if tests::presence_read_fails(account) {
        return Err(std::io::Error::other("injected policy presence read failure").into());
    }
    Box::pin(local_db::direct_policy_targets(instance, account)).await
}

type TrackingRows = BTreeMap<String, TrackedDatabase>;

enum Reconcile<'a> {
    Restore,
    All,
    Changed(&'a str, &'a ID),
    Remove(&'a str),
}

fn activation_token(rows: &TrackingRows, managed: bool) -> Result<Snapshot> {
    let tracked: Vec<_> = rows.values().collect();
    let bytes = if managed {
        // Canonicalize the settings' property maps as well as the row order.
        serde_json::to_value(("consistent-direct-policy-v2", tracked))
            .and_then(|value| serde_json::to_vec(&value))
    } else {
        serde_json::to_vec(&("direct-serving-policy-v1", tracked))
    }
    .map_err(|_| crate::account::AccountError::InvalidLocalState)?;
    Ok(Snapshot::from(vec![ID::from_bytes(bytes)]))
}

fn source_id(managed: bool, login: &str, account: &ID) -> String {
    if managed {
        format!("account:{account}")
    } else {
        login.to_owned()
    }
}

impl AccountSyncManager<'_> {
    /// On managed storage links only identify candidate contributors. Recheck
    /// each linked Account's preference with current device Read; never let a
    /// denied contribution survive through a different Account's valid link.
    pub(super) async fn effective_settings(
        &self,
        instance: &crate::Instance,
        target: &ID,
    ) -> Result<Option<SyncSettings>> {
        let stored = self.get_combined_settings(target).await?;
        if instance
            .require_local_engine()?
            .local_account_state_format()
            .await?
            == LocalAccountStateFormat::Native
        {
            return Ok(stored);
        }
        // The working write and its projection are separate commits. Even a
        // complete projection can predate the first direct opt-out. Only a
        // current verified absence permits inheritance; presence alone never
        // enables serving. Preserve the fence until a failed scan is repaired.
        let Some(policy) = stored else {
            if self.incomplete_policy_presence().await? {
                return Err(SyncError::AccountPolicyPresenceUnavailable.into());
            }
            let records = login_records(instance).await?;
            // Never wait on a projection from its own commit hook. If the
            // alias exclusions are in flux, conservatively check every login.
            let excluded = instance
                .sync()
                .and_then(|sync| sync.reconciliation.try_lock().ok().map(|ids| ids.clone()));
            let mut checked = HashSet::new();
            for (login, info) in records {
                if info.status == AccountStatus::Active
                    && !excluded.as_ref().is_some_and(|ids| ids.contains(&login))
                    && checked.insert(info.account_id.clone())
                    && read_policy_presence(instance, &info.account_id)
                        .await?
                        .contains(target)
                {
                    return Ok(Some(SyncSettings::disabled()));
                }
            }
            return Ok(None);
        };
        if !policy.sync_enabled {
            return Ok(Some(policy));
        }
        let mut settings = Vec::new();
        for source in self.get_linked_accounts(target).await? {
            if let Some(account) = source.strip_prefix("account:")
                && let Ok(preference) = Box::pin(local_db::device_preference(
                    instance,
                    &ID::parse(account)?,
                    target,
                ))
                .await
                && preference.sync_enabled
            {
                settings.push(preference);
            }
        }
        Ok(Some(merge_sync_settings(settings)))
    }
}

impl Sync {
    /// Rebuild only derived Account activation in the private restore image.
    /// No background engine or transport is started, and a failed rebuild
    /// prevents the caller from returning any image.
    pub(crate) async fn reconcile_account_restore(
        instance: &crate::Instance,
        sync_root: &ID,
        direct: &[(ID, ID)],
    ) -> Result<()> {
        let sync = Self::open(instance, sync_root).await?;
        let tx = sync.sync_tree.new_transaction().await?;
        let manager = AccountSyncManager::new(&tx);
        if manager.clear_derived_activation().await? {
            tx.commit().await?;
        }
        let tx = sync.sync_tree.new_transaction().await?;
        let manager = AccountSyncManager::new(&tx);
        // Import only the existence of direct policies, initially disabled.
        // A later device-authorized read may enable them. A denied read is
        // not evidence of absence and must never restore inheritance.
        for (account, target) in direct {
            manager
                .link_account_to_database(target, source_id(true, "", account))
                .await?;
            manager
                .set_combined_settings(target, &SyncSettings::disabled())
                .await?;
        }
        if !direct.is_empty() {
            tx.commit().await?;
        }
        sync.project_account_settings(Reconcile::Restore).await
    }

    // === AccountSession Synchronization Methods ===

    /// Synchronize a user's preferences with the sync system.
    ///
    /// This establishes tracking for a user's native local preferences and synchronizes
    /// their current local preferences to the sync tree. Native preference writers notify the
    /// sync coordinator, which configures replication according to those settings.
    ///
    /// This method ensures the user is tracked and reads their preferences database
    /// to update sync configuration. It detects changes via a token of sorted activation data and only
    /// processes updates when preferences have changed.
    ///
    /// This operation is idempotent and can be called multiple times safely.
    ///
    /// **CRITICAL**: All updates to the sync tree happen in a single transaction
    /// to ensure atomicity.
    ///
    /// # Arguments
    /// * `login_id` - The user's unique identifier
    /// * `preferences_db_id` - The ID of the user's private database
    ///
    /// # Returns
    /// A Result indicating success or an error.
    ///
    /// # Example
    /// ```rust,ignore
    /// // After creating or logging in a user
    /// let user = instance.login_account("alice", "password")?;
    /// sync.sync_account(user.login_id(), user.account().id())?;
    /// ```
    pub async fn sync_account(
        &self,
        login_id: impl AsRef<str>,
        preferences_db_id: &ID,
    ) -> Result<()> {
        self.project_account_settings(Reconcile::Changed(login_id.as_ref(), preferences_db_id))
            .await
    }

    /// Reconcile a committed managed working set. The Account is taken from
    /// the validated local database binding, not from a client parameter.
    pub(crate) async fn sync_managed_account(&self, account_id: &ID) -> Result<()> {
        self.project_account_settings(Reconcile::Changed("", account_id))
            .await
    }

    pub(crate) async fn reconcile_account_settings(&self) -> Result<()> {
        self.project_account_settings(Reconcile::All).await
    }

    async fn project_account_settings(&self, request: Reconcile<'_>) -> Result<()> {
        // Native CAS protects each login's inputs, not the shared scalar
        // linked-account lists derived from them. Serialize every entry point.
        let mut removed_aliases = self.reconciliation.lock().await;
        let instance = self.instance.upgrade().ok_or(SyncError::InstanceDropped)?;
        let managed = instance
            .require_local_engine()?
            .local_account_state_format()
            .await?
            == LocalAccountStateFormat::Managed;
        // Managed notifications also retry previously unreadable Accounts. A
        // removed login alias must be excluded before grouping exact Accounts.
        let removed_login = match request {
            Reconcile::Remove(login) => Some(login),
            _ => None,
        };
        let records = login_records(&instance).await?;
        if managed {
            removed_aliases.retain(|login| records.iter().any(|(id, _)| id == login));
            if let Some(login) = removed_login
                && records.iter().any(|(id, _)| id == login)
            {
                removed_aliases.insert(login.to_owned());
            }
            if let Reconcile::Changed(login, account) = request
                && records.iter().any(|(id, info)| {
                    id == login
                        && &info.account_id == account
                        && info.status == AccountStatus::Active
                })
            {
                removed_aliases.remove(login);
            }
        }
        let active: HashMap<_, _> = records
            .into_iter()
            .filter(|(login, info)| {
                if managed {
                    info.status == AccountStatus::Active && !removed_aliases.contains(login)
                } else {
                    removed_login != Some(login.as_str())
                }
            })
            .map(|(login, info)| {
                (
                    source_id(managed, &login, &info.account_id),
                    (login, info.account_id),
                )
            })
            .collect();
        let all = managed || matches!(request, Reconcile::All | Reconcile::Restore);
        let only = match request {
            Reconcile::All | Reconcile::Restore => None,
            Reconcile::Changed(login, account) => Some(source_id(managed, login, account)),
            Reconcile::Remove(login) => Some(login.to_owned()),
        };
        let selected = |source: &str| all || only.as_deref() == Some(source);

        let tx = self.sync_tree.new_transaction().await?;
        let manager = AccountSyncManager::new(&tx);
        let mut observations = HashMap::new();
        let mut tokens = BTreeMap::new();
        let mut unchanged_native = HashSet::new();
        let mut presence = HashMap::<String, HashSet<ID>>::new();
        let mut unknown_presence = false;
        let mut requested_error: Option<Error> = None;
        let mut additions = BTreeMap::<ID, Vec<String>>::new();
        for (source, (login, account)) in active.iter().filter(|(source, _)| selected(source)) {
            let requested = matches!(request, Reconcile::Restore)
                || matches!(request, Reconcile::Changed(_, id) if id == account);
            let rows = match read_tracked(&instance, login, account, managed).await {
                Ok(rows) => rows,
                Err(error) if managed => {
                    tracing::warn!(%account, %error, "local sync tracking unavailable");
                    if requested && requested_error.is_none() {
                        requested_error = Some(error);
                    }
                    None
                }
                Err(error) => return Err(error),
            };
            let token = rows
                .as_ref()
                .map(|rows| activation_token(rows, managed))
                .transpose()?;
            let old = manager.get_tracked_account_state(source).await?;
            // Native removals retain their last token so an unchanged login
            // does not relink. Managed tokens from older builds are not proof
            // that all contributors were read successfully.
            if !managed
                && old.as_ref().is_some_and(|(_, tips)| {
                    token.as_ref().is_some_and(|token| token.tips() == tips)
                })
            {
                unchanged_native.insert(source.clone());
            } else {
                if let Some(rows) = &rows {
                    for row in rows.values() {
                        additions
                            .entry(row.database_id.clone())
                            .or_default()
                            .push(source.clone());
                    }
                } else if managed {
                    match read_policy_presence(&instance, account).await {
                        Ok(targets) => {
                            for target in &targets {
                                additions
                                    .entry(target.clone())
                                    .or_default()
                                    .push(source.clone());
                            }
                            presence.insert(source.clone(), targets.into_iter().collect());
                        }
                        Err(error) => {
                            unknown_presence = true;
                            if requested {
                                requested_error.get_or_insert_with(|| {
                                    SyncError::AccountPolicyPresenceUnavailable.into()
                                });
                            }
                            tracing::warn!(%account, %error, "local sync policy presence unavailable");
                        }
                    }
                }
                tokens.insert(source.clone(), (account, old, token));
            }
            observations.insert(source.clone(), rows);
        }

        let mut changed =
            managed && manager.incomplete_policy_presence().await? != unknown_presence;
        if changed {
            manager
                .set_incomplete_policy_presence(unknown_presence)
                .await?;
        }
        let mut incomplete = HashSet::new();
        let mut targets: BTreeMap<_, _> = manager.linked_databases().await?.into_iter().collect();
        for target in additions.keys() {
            targets.entry(target.clone()).or_default();
        }
        for (target, previous) in targets {
            let added = additions.remove(&target).unwrap_or_default();
            let updates = |source: &str| selected(source) && !unchanged_native.contains(source);
            if added.is_empty() && !previous.iter().any(|source| updates(source)) {
                continue;
            }
            let key = target.to_string();
            let mut sources = previous.clone();
            sources.retain(|source| {
                !updates(source)
                    || match observations.get(source) {
                        // Preserve prior presence if even the verified local
                        // key set is unavailable; never use it to enable sync.
                        Some(None) => presence.get(source).is_none_or(|ids| ids.contains(&target)),
                        Some(Some(rows)) => rows.contains_key(&key),
                        None => false,
                    }
            });
            let existing: HashSet<_> = sources.iter().cloned().collect();
            let mut added = added;
            added.sort();
            sources.extend(
                added
                    .into_iter()
                    .filter(|source| !existing.contains(source)),
            );
            if sources != previous {
                manager.set_linked_accounts(&target, &sources).await?;
                changed = true;
            }
            if sources.is_empty() {
                continue;
            }
            let mut settings = Vec::new();
            let mut complete = true;
            for source in &sources {
                let Some((login, account)) = active.get(source) else {
                    continue;
                };
                if let std::collections::hash_map::Entry::Vacant(slot) =
                    observations.entry(source.clone())
                {
                    slot.insert(read_tracked(&instance, login, account, managed).await?);
                }
                match &observations[source] {
                    Some(rows) => {
                        settings.extend(rows.get(&key).map(|row| row.sync_settings.clone()))
                    }
                    None => complete = false,
                }
            }
            if !complete {
                incomplete.extend(sources);
            }
            if settings.iter().any(|policy| policy.sync_enabled) {
                settings.retain(|policy| policy.sync_enabled);
            }
            let combined = merge_sync_settings(settings);
            if manager.get_combined_settings(&target).await?.as_ref() != Some(&combined) {
                manager.set_combined_settings(&target, &combined).await?;
                changed = true;
            }
        }

        for (source, (account, old, token)) in tokens {
            let tips = token
                .as_ref()
                .filter(|_| !incomplete.contains(&source))
                .map_or(&[][..], Snapshot::tips);
            match old {
                Some((_, old_tips)) if old_tips != tips => {}
                None if !tips.is_empty() => {
                    manager.track_account_preferences(&source, account).await?
                }
                _ => continue,
            }
            manager.update_tracked_tips(&source, tips).await?;
            changed = true;
        }
        if changed {
            tx.commit().await?;
        }
        // Startup and unrelated edits can use confirmed direct policies.
        // Only the affected writer (or a strict restore) needs to retry.
        if let Some(error) = requested_error {
            return Err(error);
        }
        Ok(())
    }

    /// Remove a user from the sync system.
    ///
    /// Removes this login's contribution to combined sync settings. Other
    /// active aliases of the same managed Account still contribute. For a
    /// still-listed managed login, removal lasts for this Sync instance until
    /// explicitly synced again with [`Self::sync_account`]. Delete or disable
    /// the login in the directory to keep it inactive across restart.
    ///
    /// # Arguments
    /// * `login_id` - The user's unique identifier
    ///
    /// # Returns
    /// A Result indicating success or an error.
    pub async fn remove_account(&self, login_id: impl AsRef<str>) -> Result<()> {
        self.project_account_settings(Reconcile::Remove(login_id.as_ref()))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        NewAccount,
        account::SyncSettings,
        backend::{BackendImpl, database::InMemory},
        crdt::Doc,
    };
    use std::cell::{Cell, RefCell};

    #[derive(Default)]
    struct TrackingReads {
        counts: HashMap<ID, usize>,
        fail: Option<(ID, usize)>,
    }

    tokio::task_local! {
        pub(super) static LOGIN_SCANS: Cell<usize>;
        static TRACKING_READS: RefCell<TrackingReads>;
        static FAIL_POLICY_PRESENCE: ID;
    }

    pub(super) fn presence_read_fails(account: &ID) -> bool {
        FAIL_POLICY_PRESENCE
            .try_with(|id| id == account)
            .unwrap_or(false)
    }

    pub(super) fn fail_tracking_read(account: &ID) -> bool {
        TRACKING_READS
            .try_with(|reads| {
                let mut reads = reads.borrow_mut();
                let count = reads.counts.entry(account.clone()).or_default();
                *count += 1;
                let count = *count;
                reads
                    .fail
                    .as_ref()
                    .is_some_and(|(id, at)| id == account && *at == count)
            })
            .unwrap_or(false)
    }

    #[tokio::test]
    async fn startup_projection_includes_edits_after_scan() -> Result<()> {
        use std::{sync::Arc, time::Duration};
        use tokio::sync::Notify;

        let backend = InMemory::new();
        backend.activate_managed_local_account_state().await?;
        let (instance, mut owner) =
            Instance::create_backend(Box::new(backend), NewAccount::passwordless("owner")).await?;
        let key = owner.get_default_key()?;
        let target = owner.create_database(Doc::new(), &key).await?;
        owner
            .track_database(target.root_id(), &key, SyncSettings::disabled())
            .await?;
        let entered = Arc::new(Notify::new());
        let resume = Arc::new(Notify::new());
        let mut startup = Box::pin(
            crate::instance::SYNC_SCANNED
                .scope((entered.clone(), resume.clone()), instance.enable_sync()),
        );
        tokio::select! {
            () = entered.notified() => {},
            _ = &mut startup => panic!("missed startup scan"),
            () = tokio::time::sleep(Duration::from_secs(5)) => panic!("scan stalled"),
        }
        owner
            .track_database(target.root_id(), &key, SyncSettings::enabled())
            .await?;
        resume.notify_one();
        startup.await?;
        let sync = instance.sync().unwrap();
        let tx = sync.sync_tree.new_transaction().await?;
        assert!(
            AccountSyncManager::new(&tx)
                .get_combined_settings(target.root_id())
                .await?
                .unwrap()
                .sync_enabled,
            "enable_sync lost a managed change between scan and installation"
        );
        Ok(())
    }

    #[tokio::test]
    async fn startup_projection_uses_one_observation_per_source() -> Result<()> {
        let backend = InMemory::new();
        backend.activate_managed_local_account_state().await?;
        let (instance, mut owner) =
            Instance::create_backend(Box::new(backend), NewAccount::passwordless("owner")).await?;
        let key = owner.get_default_key()?;
        let mut targets = Vec::new();
        for _ in 0..3 {
            let target = owner.create_database(Doc::new(), &key).await?;
            owner
                .track_database(target.root_id(), &key, SyncSettings::enabled())
                .await?;
            targets.push(target.root_id().clone());
        }
        let account = owner.account().id().clone();
        owner
            .admin()
            .await?
            .register_account_login(
                &account,
                owner.get_signing_key(&key)?,
                NewAccount::passwordless("alias"),
            )
            .await?;
        TRACKING_READS
            .scope(
                RefCell::new(TrackingReads {
                    fail: Some((account.clone(), 2)),
                    ..TrackingReads::default()
                }),
                LOGIN_SCANS.scope(Cell::new(0), async {
                    instance.enable_sync().await?;
                    let sync = instance.sync().unwrap();
                    // A second pass has unchanged rows, and must not bless a partial first pass.
                    TRACKING_READS.with(|reads| reads.borrow_mut().fail = None);
                    sync.initialize_account_settings().await?;
                    let tx = sync.sync_tree.new_transaction().await?;
                    let manager = AccountSyncManager::new(&tx);
                    for target in targets {
                        assert!(
                            manager
                                .get_combined_settings(&target)
                                .await?
                                .unwrap()
                                .sync_enabled,
                            "startup persisted a disabled policy despite unchanged enabled tracking"
                        );
                    }
                    assert_eq!(
                        LOGIN_SCANS.with(Cell::get),
                        2,
                        "one directory scan per startup pass"
                    );
                    assert_eq!(
                        TRACKING_READS.with(|reads| reads.borrow().counts.clone()),
                        HashMap::from([(account, 2)]),
                        "one observation per exact Account per pass, including a failed read"
                    );
                    Ok(())
                }),
            )
            .await
    }

    #[tokio::test]
    async fn managed_projection_retries_unreadable_contributor_with_unchanged_rows() -> Result<()> {
        let backend = InMemory::new();
        backend.activate_managed_local_account_state().await?;
        let (instance, mut first) =
            Instance::create_backend(Box::new(backend), NewAccount::passwordless("first")).await?;
        first
            .admin()
            .await?
            .create_account(NewAccount::passwordless("second"))
            .await?;
        let mut second = instance.login_account("second", "").await?;
        let first_key = first.get_default_key()?;
        let second_key = second.get_default_key()?;
        let target = first.create_database(Doc::new(), &first_key).await?;
        let target_id = target.root_id();
        let tx = target.new_transaction().await?;
        tx.get_settings()?
            .set_auth_key(
                &second_key,
                crate::auth::AuthKey::active(None, crate::auth::Permission::Write(0)),
            )
            .await?;
        tx.commit().await?;
        first
            .track_database(target_id, &first_key, SyncSettings::enabled())
            .await?;
        second
            .track_database(target_id, &second_key, SyncSettings::on_commit())
            .await?;
        instance.enable_sync().await?;
        let sync = instance.sync().unwrap();
        let read = || async {
            let tx = sync.sync_tree.new_transaction().await?;
            let manager = AccountSyncManager::new(&tx);
            let settings = manager.get_combined_settings(target_id).await?.unwrap();
            assert_eq!(manager.get_linked_accounts(target_id).await?.len(), 2);
            Ok::<_, crate::Error>(settings)
        };
        assert!(read().await?.sync_on_commit);

        TRACKING_READS
            .scope(
                RefCell::new(TrackingReads {
                    fail: Some((second.account().id().clone(), 1)),
                    ..TrackingReads::default()
                }),
                async {
                    sync.sync_managed_account(first.account().id()).await?;
                    let partial = read().await?;
                    assert!(partial.sync_enabled, "readable peer must still contribute");
                    assert!(
                        !partial.sync_on_commit,
                        "unreadable contribution survived the pass"
                    );
                    assert_eq!(
                        TRACKING_READS.with(|reads| reads.borrow().counts.clone()),
                        HashMap::from([
                            (first.account().id().clone(), 1),
                            (second.account().id().clone(), 1)
                        ])
                    );
                    Ok::<_, crate::Error>(())
                },
            )
            .await?;

        sync.sync_managed_account(first.account().id()).await?;
        assert!(
            read().await?.sync_on_commit,
            "unchanged rows must restore the recovered contribution"
        );
        let before = sync.sync_tree.snapshot().await?;
        sync.initialize_account_settings().await?;
        let after = sync.sync_tree.snapshot().await?;
        assert_eq!(
            before, after,
            "complete unchanged projection rewrote the sync tree"
        );
        Ok(())
    }

    #[tokio::test]
    async fn managed_tracking_failure_with_known_presence_is_retryable() -> Result<()> {
        use crate::account::AccountError;

        let backend = InMemory::new();
        backend.activate_managed_local_account_state().await?;
        let (instance, mut parent_owner) =
            Instance::create_backend(Box::new(backend), NewAccount::passwordless("parent-owner"))
                .await?;
        parent_owner
            .admin()
            .await?
            .create_account(NewAccount::passwordless("child-owner"))
            .await?;
        let mut child_owner = instance.login_account("child-owner", "").await?;
        let parent_key = parent_owner.get_default_key()?;
        let child_key = child_owner.get_default_key()?;
        let parent = parent_owner
            .create_database(Doc::new(), &parent_key)
            .await?;
        let child = crate::Database::create(
            &instance,
            child_owner.get_signing_key(&child_key)?,
            Doc::new(),
        )
        .await?;
        parent_owner
            .track_database(parent.root_id(), &parent_key, SyncSettings::on_commit())
            .await?;
        instance.enable_sync().await?;
        let sync = instance.sync().unwrap();
        let tx = sync.sync_tree.new_transaction().await?;
        super::super::peer_manager::PeerManager::new(&tx)
            .add_dependency(parent.root_id(), child.root_id())
            .await?;
        tx.commit().await?;
        let inherited = || async {
            let tx = sync.sync_tree.new_transaction().await?;
            super::super::peer_manager::PeerManager::new(&tx)
                .inherited_settings(&instance, child.root_id(), &AccountSyncManager::new(&tx))
                .await
        };
        assert_eq!(inherited().await?, Some(SyncSettings::on_commit()));
        let account = child_owner.account().id().clone();
        let root = local_db::local_bound_root(&instance, &account)
            .await?
            .unwrap();
        let engine = instance.require_local_engine()?;
        let policy = SyncSettings::enabled().with_interval(43);
        let write = TRACKING_READS
            .scope(
                RefCell::new(TrackingReads {
                    fail: Some((account.clone(), 1)),
                    ..TrackingReads::default()
                }),
                child_owner.track_database(child.root_id(), &child_key, policy.clone()),
            )
            .await;
        let committed = engine.verified_snapshot(&root).await?;
        assert_eq!(
            local_db::direct_policy_targets(&instance, &account).await?,
            [child.root_id().clone()]
        );
        assert!(
            matches!(write, Err(crate::Error::Account(ref error))
            if matches!(error.as_ref(), AccountError::LocalStateSyncPending { entry_id, .. }
                if committed.tips() == std::slice::from_ref(entry_id))),
            "{write:?}"
        );
        assert_eq!(inherited().await?, Some(SyncSettings::disabled()));

        TRACKING_READS
            .scope(
                RefCell::new(TrackingReads {
                    fail: Some((account, 1)),
                    ..TrackingReads::default()
                }),
                parent_owner.track_database(
                    parent.root_id(),
                    &parent_key,
                    SyncSettings::enabled().with_interval(37),
                ),
            )
            .await?;
        let tx = sync.sync_tree.new_transaction().await?;
        assert_eq!(
            AccountSyncManager::new(&tx)
                .effective_settings(&instance, parent.root_id())
                .await?,
            Some(SyncSettings::enabled().with_interval(37))
        );
        child_owner
            .track_database(child.root_id(), &child_key, policy.clone())
            .await?;
        assert_eq!(engine.verified_snapshot(&root).await?, committed);
        assert_eq!(inherited().await?, Some(policy));
        Ok(())
    }

    #[tokio::test]
    async fn managed_import_with_committed_description_reports_sync_pending() -> Result<()> {
        use crate::account::AccountError;

        let backend = InMemory::new();
        backend.activate_managed_local_account_state().await?;
        let (instance, mut owner) =
            Instance::create_backend(Box::new(backend), NewAccount::passwordless("owner")).await?;
        instance.enable_sync().await?;
        let account = owner.account().id().clone();
        let root = local_db::local_bound_root(&instance, &account)
            .await?
            .unwrap();
        let engine = instance.require_local_engine()?;
        let before = engine.verified_snapshot(&root).await?;
        let (private, key) = crate::auth::crypto::generate_keypair();
        let imported = TRACKING_READS
            .scope(
                RefCell::new(TrackingReads {
                    fail: Some((account.clone(), 1)),
                    ..TrackingReads::default()
                }),
                owner.import_private_key(private, Some("imported")),
            )
            .await;
        let committed = engine.verified_snapshot(&root).await?;
        assert_ne!(committed, before);
        let working = crate::Database::open(&instance, &root).await?;
        let rows = local_db::WorkingSet::read_at(&working, &committed).await?;
        assert_eq!(
            rows.keys[&key.to_string()].display_name.as_deref(),
            Some("imported")
        );
        assert!(
            matches!(imported, Err(crate::Error::Account(ref error))
            if matches!(error.as_ref(), AccountError::LocalStateSyncPending { entry_id, .. }
                if committed.tips() == std::slice::from_ref(entry_id))),
            "{imported:?}"
        );

        let record = format!("account-credentials:{}", owner.login_id());
        let custody = engine.local_account_record(&record).await?;
        assert!(custody.is_some());
        instance
            .sync()
            .unwrap()
            .sync_managed_account(&account)
            .await?;
        assert!(engine.local_account_record(&record).await? == custody);
        assert_eq!(engine.verified_snapshot(&root).await?, committed);
        let recovered = instance.login_account("owner", "").await?;
        assert!(recovered.list_keys()?.contains(&key));
        assert_eq!(recovered.find_keys_by_display_name("imported"), [key]);
        Ok(())
    }

    #[tokio::test]
    async fn managed_remove_excludes_listed_login_but_keeps_other_alias() -> Result<()> {
        let backend = InMemory::new();
        backend.activate_managed_local_account_state().await?;
        let (instance, mut owner) =
            Instance::create_backend(Box::new(backend), NewAccount::passwordless("owner")).await?;
        let key = owner.get_default_key()?;
        let target = owner.create_database(Doc::new(), &key).await?;
        owner
            .track_database(target.root_id(), &key, SyncSettings::enabled())
            .await?;
        instance.enable_sync().await?;
        let sync = instance.sync().unwrap();
        let linked = || async {
            let tx = sync.sync_tree.new_transaction().await?;
            AccountSyncManager::new(&tx)
                .get_linked_accounts(target.root_id())
                .await
        };
        let source = source_id(true, "", owner.account().id());
        assert_eq!(linked().await?, std::slice::from_ref(&source));
        sync.remove_account(owner.login_id()).await?;
        assert!(
            linked().await?.is_empty(),
            "last alias is being removed even though still listed"
        );
        sync.reconcile_account_settings().await?;
        assert!(
            linked().await?.is_empty(),
            "unrelated reconciliation relinked the removed login"
        );

        owner
            .admin()
            .await?
            .register_account_login(
                owner.account().id(),
                owner.get_signing_key(&key)?,
                NewAccount::passwordless("alias"),
            )
            .await?;
        sync.reconcile_account_settings().await?;
        sync.remove_account(owner.login_id()).await?;
        assert_eq!(
            linked().await?,
            [source],
            "another active alias retains the exact Account"
        );
        Ok(())
    }

    #[tokio::test]
    async fn managed_new_unreadable_direct_policy_blocks_inheritance() -> Result<()> {
        use crate::auth::{AuthKey, Permission};

        let backend = InMemory::new();
        backend.activate_managed_local_account_state().await?;
        let (instance, mut parent_owner) =
            Instance::create_backend(Box::new(backend), NewAccount::passwordless("parent-owner"))
                .await?;
        parent_owner
            .admin()
            .await?
            .create_account(NewAccount::passwordless("child-owner"))
            .await?;
        let mut child_owner = instance.login_account("child-owner", "").await?;
        let parent_key = parent_owner.get_default_key()?;
        let child_key = child_owner.get_default_key()?;
        let parent = parent_owner
            .create_database(Doc::new(), &parent_key)
            .await?;
        let child = crate::Database::create(
            &instance,
            child_owner.get_signing_key(&child_key)?.clone(),
            Doc::new(),
        )
        .await?;
        parent_owner
            .track_database(parent.root_id(), &parent_key, SyncSettings::on_commit())
            .await?;
        instance.enable_sync().await?;
        let sync = instance.sync().unwrap();
        let tx = sync.sync_tree.new_transaction().await?;
        super::super::peer_manager::PeerManager::new(&tx)
            .add_dependency(parent.root_id(), child.root_id())
            .await?;
        tx.commit().await?;
        let inherited = || async {
            let tx = sync.sync_tree.new_transaction().await?;
            super::super::peer_manager::PeerManager::new(&tx)
                .inherited_settings(&instance, child.root_id(), &AccountSyncManager::new(&tx))
                .await
        };
        assert_eq!(inherited().await?, Some(SyncSettings::on_commit()));

        let account = child_owner.account().database().clone();
        let tx = account.new_transaction().await?;
        tx.get_settings()?.revoke_auth_key(&instance.id()).await?;
        tx.commit().await?;
        assert!(
            local_db::read_tracking(&instance, account.root_id())
                .await?
                .is_none()
        );
        let (write, decision) = FAIL_POLICY_PRESENCE
            .scope(account.root_id().clone(), async {
                let write = child_owner
                    .track_database(child.root_id(), &child_key, SyncSettings::disabled())
                    .await;
                let decision = inherited().await;
                Sync::load(instance.clone(), sync.sync_tree.root_id()).await?;
                for _ in 0..2 {
                    parent_owner
                        .track_database(
                            parent.root_id(),
                            &parent_key,
                            SyncSettings::enabled().with_interval(37),
                        )
                        .await?;
                    let tx = sync.sync_tree.new_transaction().await?;
                    let manager = AccountSyncManager::new(&tx);
                    assert!(manager.incomplete_policy_presence().await?);
                    assert_eq!(
                        manager
                            .effective_settings(&instance, parent.root_id())
                            .await?,
                        Some(SyncSettings::enabled().with_interval(37))
                    );
                    assert!(inherited().await.is_err());
                    assert!(sync.sync_managed_account(account.root_id()).await.is_err());
                }
                parent_owner
                    .track_database(parent.root_id(), &parent_key, SyncSettings::on_commit())
                    .await?;
                Ok::<_, crate::Error>((write, decision))
            })
            .await?;
        assert!(
            decision.is_err(),
            "unknown direct policy permitted a decision: {decision:?}"
        );
        assert!(matches!(write, Err(crate::Error::Account(error))
            if matches!(*error, crate::account::AccountError::LocalStateSyncPending { .. })));
        // Restoring reads alone does not certify the last projection. The
        // verified retry must publish the direct policy before fallback resumes.
        assert!(matches!(inherited().await, Err(crate::Error::Sync(error))
            if matches!(*error, SyncError::AccountPolicyPresenceUnavailable)));
        let tx = sync.sync_tree.new_transaction().await?;
        assert_eq!(
            AccountSyncManager::new(&tx)
                .effective_settings(&instance, parent.root_id())
                .await?,
            Some(SyncSettings::on_commit()),
            "a known enabled contributor remains usable"
        );
        sync.reconcile_account_settings().await?;
        assert_eq!(
            inherited().await?,
            Some(SyncSettings::disabled()),
            "unreadable direct policy must not inherit enabled settings"
        );

        child_owner
            .set_sync_preferences(child.root_id(), true, true, Some(43))
            .await?;
        assert_eq!(
            inherited().await?,
            Some(SyncSettings::disabled()),
            "policy existence is not authority to enable it"
        );
        let tx = account.new_transaction().await?;
        tx.get_settings()?
            .set_auth_key(&instance.id(), AuthKey::active(None, Permission::Read))
            .await?;
        tx.commit().await?;
        sync.reconcile_account_settings().await?;
        assert_eq!(
            inherited().await?,
            Some(SyncSettings::on_commit().with_interval(43)),
            "recovered direct policy must replace inheritance"
        );
        child_owner.untrack_database(child.root_id()).await?;
        assert_eq!(inherited().await?, Some(SyncSettings::on_commit()));
        let tx = sync.sync_tree.new_transaction().await?;
        assert!(
            AccountSyncManager::new(&tx)
                .get_combined_settings(child.root_id())
                .await?
                .is_none()
        );
        Ok(())
    }

    #[tokio::test]
    async fn native_disabled_login_still_projects_direct_policy_at_startup() -> Result<()> {
        let (instance, mut owner) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
                .await?;
        let key = owner.get_default_key()?;
        let target = owner.create_database(Doc::new(), &key).await?;
        owner
            .track_database(target.root_id(), &key, SyncSettings::disabled())
            .await?;
        let engine = instance.require_local_engine()?;
        let name = "login:owner";
        let original = engine.local_account_record(name).await?.unwrap();
        let mut disabled: serde_json::Value = serde_json::from_slice(&original)?;
        disabled["info"]["status"] = serde_json::to_value(AccountStatus::Disabled)?;
        assert!(
            engine
                .compare_exchange_local_account_record(
                    name,
                    Some(&original),
                    &serde_json::to_vec(&disabled)?
                )
                .await?
        );
        assert!(instance.login_account("owner", "").await.is_err());
        instance.enable_sync().await?;
        let sync = instance.sync().unwrap();
        let tx = sync.sync_tree.new_transaction().await?;
        assert_eq!(
            AccountSyncManager::new(&tx)
                .effective_settings(&instance, target.root_id())
                .await?,
            Some(SyncSettings::disabled())
        );
        Ok(())
    }

    #[tokio::test]
    async fn managed_activation_counts_an_account_once_and_requires_device_read() -> Result<()> {
        let backend = InMemory::new();
        backend.activate_managed_local_account_state().await?;
        let (instance, mut owner) =
            Instance::create_backend(Box::new(backend), NewAccount::passwordless("owner")).await?;
        let key = owner.get_default_key()?;
        owner
            .admin()
            .await?
            .register_account_login(
                owner.account().id(),
                owner.get_signing_key(&key)?,
                NewAccount::passwordless("alias"),
            )
            .await?;
        let target = owner.create_database(Doc::new(), &key).await?;
        let target_id = target.root_id().clone();
        let account = owner.account().database().clone();
        owner
            .track_database(&target_id, &key, SyncSettings::enabled())
            .await?;
        owner.logout()?;
        drop(target);

        instance.enable_sync().await?;
        let sync = instance.sync().unwrap();
        sync.reconcile_account_settings().await?;
        let tx = sync.sync_tree.new_transaction().await?;
        let manager = AccountSyncManager::new(&tx);
        assert_eq!(
            manager.get_linked_accounts(&target_id).await?,
            vec![source_id(true, "", account.root_id())]
        );
        assert!(
            manager
                .get_combined_settings(&target_id)
                .await?
                .unwrap()
                .sync_enabled
        );

        assert!(
            manager
                .effective_settings(&instance, &target_id)
                .await?
                .unwrap()
                .sync_enabled
        );
        // Keep the same derived snapshot across the authority change. A
        // preference read for a new decision must not wait for reconciliation.
        let tx = account.new_transaction().await?;
        tx.get_settings()?.revoke_auth_key(&instance.id()).await?;
        tx.commit().await?;
        assert!(
            local_db::read_tracking(&instance, account.root_id())
                .await?
                .is_none(),
            "the revoked device must not be able to read managed preferences"
        );
        assert!(
            !manager
                .effective_settings(&instance, &target_id)
                .await?
                .unwrap()
                .sync_enabled
        );
        sync.reconcile_account_settings().await?;
        let tx = sync.sync_tree.new_transaction().await?;
        let manager = AccountSyncManager::new(&tx);
        assert_eq!(
            manager.get_linked_accounts(&target_id).await?,
            [source_id(true, "", account.root_id())]
        );
        assert!(
            manager
                .get_combined_settings(&target_id)
                .await?
                .is_some_and(|settings| !settings.sync_enabled)
        );
        Ok(())
    }

    #[tokio::test]
    async fn offline_restore_rebuilds_activation_without_starting_sync() -> Result<()> {
        use crate::{Database, auth::crypto::PrivateKey, sync::SyncPeerInfo};
        use zeroize::Zeroizing;

        let (source, mut first) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("first"))
                .await?;
        first
            .admin()
            .await?
            .create_account(NewAccount::passwordless("second"))
            .await?;
        let mut second = source.login_account("second", "").await?;
        let first_key = first.get_default_key()?;
        let second_key = second.get_default_key()?;
        let denied = first.create_database(Doc::new(), &first_key).await?;
        let allowed = second.create_database(Doc::new(), &second_key).await?;
        first
            .track_database(denied.root_id(), &first_key, SyncSettings::enabled())
            .await?;
        second
            .track_database(allowed.root_id(), &second_key, SyncSettings::enabled())
            .await?;
        source.enable_sync().await?;
        let sync = source.sync().unwrap();
        let sync_root = sync.sync_tree_root_id().clone();
        let peer = PrivateKey::generate().public_key();
        sync.register_sync_peer(SyncPeerInfo {
            peer_pubkey: peer.clone(),
            tree_id: allowed.root_id().clone(),
            addresses: vec![],
            auth: None,
            display_name: Some("restore fixture".into()),
        })
        .await?;
        sync.set_setting("fixture", "preserved").await?;

        let tx = first.account().database().new_transaction().await?;
        tx.get_settings()?.revoke_auth_key(&source.id()).await?;
        tx.commit().await?;
        // Both effective settings were really enabled in native storage,
        // even though the device can no longer read the first Account.
        let tx = sync.sync_tree().new_transaction().await?;
        let manager = AccountSyncManager::new(&tx);
        for (db, owner) in [(&denied, &first), (&allowed, &second)] {
            assert_eq!(
                manager.get_linked_accounts(db.root_id()).await?,
                [owner.login_id()]
            );
            assert!(
                manager
                    .get_combined_settings(db.root_id())
                    .await?
                    .unwrap()
                    .sync_enabled
            );
        }

        let engine = source.require_local_engine()?;
        let backend = engine.as_any().downcast_ref::<InMemory>().unwrap();
        let input = Zeroizing::new(serde_json::to_vec(backend)?);
        let prepared = InMemory::prepare_managed_account_restore(&input, |_| {
            Ok(Zeroizing::new(String::new()))
        })
        .await?;
        assert!(*input == serde_json::to_vec(backend)?);
        let restored =
            Instance::open_backend(Box::new(serde_json::from_slice::<InMemory>(&prepared)?))
                .await?;
        assert!(restored.sync().is_none());
        assert!(
            local_db::read_tracking(&restored, first.account().id())
                .await?
                .is_none()
        );

        assert!(
            local_db::read_tracking(&restored, second.account().id())
                .await?
                .unwrap()
                .get(&allowed.root_id().to_string())
                .is_some_and(|row| row.sync_settings.sync_enabled),
            "the restored device must be able to read the imported enabled preference"
        );

        // Inspect the detached result without loading or starting Sync. A
        // later startup must not be what cleans up the legacy activation.
        let db = Database::open(&restored, &sync_root).await?;
        let tx = db.new_transaction().await?;
        let manager = AccountSyncManager::new(&tx);
        assert_eq!(
            manager.get_linked_accounts(denied.root_id()).await?,
            [source_id(true, "", first.account().id())]
        );
        assert!(
            manager
                .get_combined_settings(denied.root_id())
                .await?
                .is_some_and(|settings| !settings.sync_enabled)
        );
        assert_eq!(
            manager.get_linked_accounts(allowed.root_id()).await?,
            [source_id(true, "", second.account().id())]
        );
        assert!(
            manager
                .get_combined_settings(allowed.root_id())
                .await?
                .unwrap()
                .sync_enabled
        );
        for owner in [&first, &second] {
            assert!(
                manager
                    .get_tracked_account_state(owner.login_id())
                    .await?
                    .is_none()
            );
        }
        let peers = super::super::peer_manager::PeerManager::new(&tx);
        assert_eq!(
            peers.get_tree_peers(allowed.root_id()).await?,
            [crate::sync::PeerId::from(peer)]
        );
        assert_eq!(
            tx.get_store::<crate::store::DocStore>(super::super::SETTINGS_SUBTREE)
                .await?
                .get_string("fixture")
                .await?,
            "preserved"
        );

        assert!(
            manager
                .effective_settings(&restored, allowed.root_id())
                .await?
                .is_some_and(|settings| settings.sync_enabled)
        );
        // Revoke on the restored portable Account while retaining the same
        // activation snapshot. The next decision must not wait for reconciliation.
        let restored_second = restored.login_account("second", "").await?;
        let revoke = restored_second
            .account()
            .database()
            .new_transaction()
            .await?;
        revoke
            .get_settings()?
            .revoke_auth_key(&restored.id())
            .await?;
        revoke.commit().await?;
        assert!(
            local_db::read_tracking(&restored, second.account().id())
                .await?
                .is_none(),
            "the revoked restored device must not be able to read managed preferences"
        );
        assert!(restored.sync().is_none());
        assert!(
            manager
                .effective_settings(&restored, allowed.root_id())
                .await?
                .is_some_and(|settings| !settings.sync_enabled),
            "revocation must immediately disable the restored device's effective sync settings"
        );
        Ok(())
    }

    #[tokio::test]
    async fn direct_preference_refresh_serializes_shared_account_links() -> Result<()> {
        let (instance, mut first) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("first"))
                .await?;
        first
            .admin()
            .await?
            .create_account(NewAccount::passwordless("second"))
            .await?;
        let mut second = instance.login_account("second", "").await?;
        let first_key = first.get_default_key()?;
        let second_key = second.get_default_key()?;
        let target = first.create_database(Doc::new(), &first_key).await?;
        let tx = target.new_transaction().await?;
        tx.get_settings()?
            .set_auth_key(
                &second_key,
                crate::auth::AuthKey::active(None, crate::auth::Permission::Write(0)),
            )
            .await?;
        tx.commit().await?;
        // Both native choices exist before the coordinator is initialized.
        first
            .track_database(target.root_id(), &first_key, SyncSettings::enabled())
            .await?;
        second
            .track_database(target.root_id(), &second_key, SyncSettings::enabled())
            .await?;
        instance.enable_sync().await?;
        let sync = instance.sync().unwrap();
        {
            let guard = sync.reconciliation.lock().await;
            let refresh = sync.sync_account(first.login_id(), first.account().id());
            tokio::pin!(refresh);
            assert!(
                std::future::poll_fn(|cx| std::task::Poll::Ready(refresh.as_mut().poll(cx)))
                    .await
                    .is_pending(),
                "direct refresh bypassed shared reconciliation serialization"
            );
            drop(guard);
            refresh.await?;
        }
        first
            .set_sync_preferences(target.root_id(), false, false, None)
            .await?;
        second
            .set_sync_preferences(target.root_id(), false, false, None)
            .await?;
        let (a, b) = tokio::join!(
            first.set_sync_preferences(target.root_id(), true, true, None),
            second.set_sync_preferences(target.root_id(), true, true, None),
        );
        a?;
        b?;
        first
            .set_sync_preferences(target.root_id(), false, false, None)
            .await?;
        let tx = sync.sync_tree.new_transaction().await?;
        let manager = AccountSyncManager::new(&tx);
        let linked = manager.get_linked_accounts(target.root_id()).await?;
        assert_eq!(linked.len(), 2);
        assert!(linked.iter().any(|id| id == first.login_id()));
        assert!(linked.iter().any(|id| id == second.login_id()));
        assert!(
            manager
                .get_combined_settings(target.root_id())
                .await?
                .unwrap()
                .sync_enabled
        );
        sync.remove_account(second.login_id()).await?;
        let tx = sync.sync_tree.new_transaction().await?;
        let manager = AccountSyncManager::new(&tx);
        assert!(
            !manager
                .get_combined_settings(target.root_id())
                .await?
                .unwrap()
                .sync_enabled,
            "when the last enabled user leaves, the remaining disabled direct policy must win"
        );
        Ok(())
    }
}
