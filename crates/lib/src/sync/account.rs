//! AccountSession synchronization methods for the sync system.

use std::collections::{BTreeMap, HashMap};
use tracing::{debug, info};

use super::{Sync, SyncError, account_sync_manager::AccountSyncManager};
use crate::{
    Instance, Result, Snapshot,
    account::{AccountStatus, SyncSettings, TrackedDatabase, local_db, local_state},
    backend::LocalAccountStateFormat,
    entry::ID,
    instance::settings_merge::merge_sync_settings,
};

/// Tracked databases for one login, read without any unlocked key. Managed
/// working state is read through the Instance's device grant; when that read
/// is unavailable, reconciliation shares nothing for this login rather than
/// acting on unconfirmed preferences, and retries on the next reconciliation.
async fn read_tracked(
    instance: &crate::Instance,
    login_id: &str,
    account_id: &ID,
    managed: bool,
) -> Result<Option<BTreeMap<String, TrackedDatabase>>> {
    if !managed {
        let scope = local_state::LocalScope::background(login_id, account_id);
        return Ok(Some(local_state::read(instance, &scope).await?.databases));
    }
    match Box::pin(local_db::read_tracking(instance, account_id)).await {
        Ok(tracked) => Ok(Some(tracked)),
        Err(error) => {
            tracing::warn!(%login_id, %error, "local Account state reconciliation unavailable");
            Ok(None)
        }
    }
}

fn source_id(managed: bool, login: &str, account: &ID) -> String {
    if managed {
        format!("account:{account}")
    } else {
        login.to_owned()
    }
}

async fn active_sources(
    instance: &Instance,
    managed: bool,
) -> Result<HashMap<String, (String, ID)>> {
    Ok(crate::account::local_logins::records(instance)
        .await?
        .into_iter()
        .filter(|(_, info)| info.status == AccountStatus::Active)
        .map(|(login, info)| {
            (
                source_id(managed, &login, &info.account_id),
                (login, info.account_id),
            )
        })
        .collect())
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
        if !stored.as_ref().is_some_and(|s| s.sync_enabled)
            || instance
                .require_local_engine()?
                .local_account_state_format()
                .await?
                == LocalAccountStateFormat::Native
        {
            return Ok(stored);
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
        sync.reconcile_account_settings().await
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
        self.sync_preferences(login_id.as_ref(), preferences_db_id)
            .await
    }

    /// Reconcile a committed managed working set. The Account is taken from
    /// the validated local database binding, not from a client parameter.
    pub(crate) async fn sync_managed_account(&self, account_id: &ID) -> Result<()> {
        self.sync_preferences("", account_id).await
    }

    async fn sync_preferences(&self, login_id: &str, preferences_db_id: &ID) -> Result<()> {
        // Native CAS protects each login's inputs, not the shared scalar
        // linked-account lists derived from them. Serialize every entry point.
        let _guard = self.reconciliation.lock().await;
        let instance = self.instance.upgrade().ok_or(SyncError::InstanceDropped)?;
        let managed = instance
            .require_local_engine()?
            .local_account_state_format()
            .await?
            == LocalAccountStateFormat::Managed;
        let source = source_id(managed, login_id, preferences_db_id);
        let user_uuid_str = source.as_str();
        let login_accounts = active_sources(&instance, managed).await?;

        // CRITICAL: Single transaction for all sync tree updates
        let tx = self.sync_tree.new_transaction().await?;
        let user_mgr = AccountSyncManager::new(&tx);

        // Ensure user is tracked, get their current preferences state
        let old_tips = match user_mgr.get_tracked_account_state(user_uuid_str).await? {
            Some((_stored_prefs_db_id, tips)) => tips,
            None => {
                // AccountSession not yet tracked - register them
                user_mgr
                    .track_account_preferences(user_uuid_str, preferences_db_id)
                    .await?;
                Vec::new() // Empty tips means this is first sync
            }
        };

        let local = match login_accounts.get(user_uuid_str) {
            Some((login, account)) => read_tracked(&instance, login, account, managed).await?,
            None => Some(BTreeMap::new()),
        };
        let Some(local) = local else {
            // Keep existing links as direct policies. Their own unreadable
            // contributions are suppressed; other readable Accounts still count.
            // A fresh read must reconcile even if its rows have not changed.
            if old_tips.is_empty() {
                return Ok(());
            }
            for target in user_mgr.get_linked_databases(user_uuid_str).await? {
                refresh_combined_settings(&instance, &user_mgr, &target, managed, &login_accounts)
                    .await?;
            }
            user_mgr.update_tracked_tips(user_uuid_str, &[]).await?;
            tx.commit().await?;
            return Ok(());
        };
        let mut all_tracked: Vec<_> = local.into_values().collect();
        all_tracked.sort_by_key(|tracked| tracked.database_id.to_string());
        // Version the observer-local token: old projections omitted disabled
        // direct policies even when preferences have not changed.
        let bytes = serde_json::to_vec(&("direct-serving-policy-v1", &all_tracked))
            .map_err(|_| crate::account::AccountError::InvalidLocalState)?;
        let current_snapshot = Snapshot::from(vec![ID::from_bytes(bytes)]);
        if current_snapshot == Snapshot::from(old_tips) {
            return Ok(());
        }

        // Get databases user previously tracked
        let old_databases = user_mgr.get_linked_databases(user_uuid_str).await?;

        // Build set of current database IDs
        let current_databases: std::collections::HashSet<_> =
            all_tracked.iter().map(|t| t.database_id.clone()).collect();

        // Track which databases need settings recomputation
        let mut affected_databases = std::collections::HashSet::new();

        // Remove user from databases they no longer track
        for old_db in &old_databases {
            if !current_databases.contains(old_db) {
                user_mgr
                    .unlink_account_from_database(old_db, user_uuid_str)
                    .await?;
                affected_databases.insert(old_db.clone());
                debug!(login_id = %user_uuid_str, database_id = %old_db, "Removed user from database");
            }
        }

        // Add/update user for current databases
        // Disabled direct tracking is still an explicit policy. Dropping it
        // would incorrectly restore inherited dependency serving settings.
        for tracked in &all_tracked {
            user_mgr
                .link_account_to_database(&tracked.database_id, user_uuid_str)
                .await?;
            affected_databases.insert(tracked.database_id.clone());
        }

        // Recompute combined settings for all affected databases
        let affected_count = affected_databases.len();
        for db_id in affected_databases {
            refresh_combined_settings(&instance, &user_mgr, &db_id, managed, &login_accounts)
                .await?;
        }

        // Update stored tips to reflect processed state
        user_mgr
            .update_tracked_tips(user_uuid_str, current_snapshot.tips())
            .await?;

        // Commit all changes atomically
        tx.commit().await?;

        info!(login_id = %user_uuid_str, affected_count = affected_count, "Updated user database sync configuration");
        Ok(())
    }

    /// Remove a user from the sync system.
    ///
    /// Removes all tracking for this user and updates affected databases'
    /// combined settings. This should be called when a user is deleted.
    ///
    /// # Arguments
    /// * `login_id` - The user's unique identifier
    ///
    /// # Returns
    /// A Result indicating success or an error.
    pub async fn remove_account(&self, login_id: impl AsRef<str>) -> Result<()> {
        let instance = self.instance.upgrade().ok_or(SyncError::InstanceDropped)?;
        if instance
            .require_local_engine()?
            .local_account_state_format()
            .await?
            == LocalAccountStateFormat::Managed
        {
            // The current login directory, not a single alias teardown,
            // determines whether this source still has an active binding.
            return self.reconcile_account_settings().await;
        }
        let _guard = self.reconciliation.lock().await;
        let user_uuid_str = login_id.as_ref();
        let tx = self.sync_tree.new_transaction().await?;
        let user_mgr = AccountSyncManager::new(&tx);

        // Get all databases this user was tracking
        let databases = user_mgr.get_linked_databases(user_uuid_str).await?;

        let login_accounts = active_sources(&instance, false).await?;
        // Remove user from each database
        for db_id in &databases {
            user_mgr
                .unlink_account_from_database(db_id, user_uuid_str)
                .await?;

            refresh_combined_settings(&instance, &user_mgr, db_id, false, &login_accounts).await?;
        }

        tx.commit().await?;

        info!(login_id = %user_uuid_str, database_count = databases.len(), "Removed user from sync system");
        Ok(())
    }
}

/// Keep disabled direct preferences distinct from no tracking; otherwise a
/// remaining disabled user would inherit another database's serving policy.
async fn refresh_combined_settings(
    instance: &Instance,
    manager: &AccountSyncManager<'_>,
    database: &ID,
    managed: bool,
    login_accounts: &HashMap<String, (String, ID)>,
) -> Result<()> {
    let mut settings = Vec::new();
    let key = database.to_string();
    let sources = manager.get_linked_accounts(database).await?;
    if sources.is_empty() {
        return Ok(());
    } // The last unlink removed the record.
    for source in sources {
        let Some((login, account)) = login_accounts.get(&source) else {
            continue;
        };
        if let Some(rows) = read_tracked(instance, login, account, managed).await?
            && let Some(tracked) = rows.get(&key)
        {
            settings.push(tracked.sync_settings.clone());
        }
    }
    if settings.iter().any(|policy| policy.sync_enabled) {
        settings.retain(|policy| policy.sync_enabled);
    }
    manager
        .set_combined_settings(database, &merge_sync_settings(settings))
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NewAccount, account::SyncSettings, backend::database::InMemory, crdt::Doc};

    #[tokio::test]
    async fn managed_activation_counts_an_account_once_and_requires_device_read() -> Result<()> {
        use crate::backend::BackendImpl;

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
                .await
                .is_err(),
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
                .await
                .is_err()
        );

        assert!(
            local_db::read_tracking(&restored, second.account().id())
                .await?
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
                .await
                .is_err(),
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
