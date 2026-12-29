//! AccountSession synchronization methods for the sync system.

use std::collections::{BTreeMap, HashMap, HashSet, hash_map::Entry};

use tracing::{debug, info};

use super::{Sync, SyncError, account_sync_manager::AccountSyncManager};
use crate::{
    Instance, Result,
    account::{AccountError, TrackedDatabase, local_state},
    entry::ID,
    instance::settings_merge::merge_sync_settings,
};

type Activations = BTreeMap<String, TrackedDatabase>;

fn activation_token(activations: &Activations) -> Result<ID> {
    // Older tokens could describe inputs different from the committed policy.
    let mut value = serde_json::to_value(("direct-serving-policy-v2", activations))
        .map_err(|_| AccountError::InvalidLocalState)?;
    value.sort_all_objects(); // SyncSettings contains a HashMap.
    let bytes = serde_json::to_vec(&value).map_err(|_| AccountError::InvalidLocalState)?;
    Ok(ID::from_bytes(bytes))
}

impl Sync {
    // === AccountSession Synchronization Methods ===

    /// Synchronize a user's preferences with the sync system.
    ///
    /// This establishes tracking for a user's native local preferences and synchronizes
    /// their current local preferences to the sync tree. Native preference writers notify the
    /// sync coordinator, which configures replication according to those settings.
    ///
    /// This method ensures the user is tracked and reads their native activation data
    /// to update sync configuration. A token suppresses already projected updates.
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
        // Native CAS protects each login's inputs, not the shared scalar
        // linked-account lists derived from them. Serialize every entry point.
        let _guard = self.reconciliation.lock().await;
        let instance = self.instance.upgrade().ok_or(SyncError::InstanceDropped)?;
        let login = login_id.as_ref();
        let activations = local_state::read(&instance, login).await?.databases;
        self.project_account(&instance, login, preferences_db_id, activations)
            .await
    }

    /// Project the captured native inputs while holding the reconciliation lock.
    async fn project_account(
        &self,
        instance: &Instance,
        user_uuid_str: &str,
        preferences_db_id: &ID,
        activations: Activations,
    ) -> Result<()> {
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

        let token = [activation_token(&activations)?];
        if old_tips == token {
            return Ok(());
        }

        // Get databases user previously tracked
        let old_databases = user_mgr.get_linked_databases(user_uuid_str).await?;

        // Build set of current database IDs
        let current_databases: HashSet<_> = activations
            .values()
            .map(|t| t.database_id.clone())
            .collect();

        // Track which databases need settings recomputation
        let mut affected_databases = HashSet::new();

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
        for tracked in activations.values() {
            user_mgr
                .link_account_to_database(&tracked.database_id, user_uuid_str)
                .await?;
            affected_databases.insert(tracked.database_id.clone());
        }

        // Recompute combined settings for all affected databases
        let mut inputs = HashMap::from([(user_uuid_str.to_owned(), activations)]);
        let affected_count = affected_databases.len();
        for db_id in affected_databases {
            refresh_combined_settings(instance, &user_mgr, &db_id, &mut inputs).await?;
        }

        // Update stored tips to reflect processed state
        user_mgr.update_tracked_tips(user_uuid_str, &token).await?;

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
        let _guard = self.reconciliation.lock().await;
        let instance = self.instance.upgrade().ok_or(SyncError::InstanceDropped)?;
        let user_uuid_str = login_id.as_ref();
        let tx = self.sync_tree.new_transaction().await?;
        let user_mgr = AccountSyncManager::new(&tx);

        // Get all databases this user was tracking
        let databases = user_mgr.get_linked_databases(user_uuid_str).await?;

        // Remove user from each database
        let mut inputs = HashMap::new();
        for db_id in &databases {
            user_mgr
                .unlink_account_from_database(db_id, user_uuid_str)
                .await?;

            refresh_combined_settings(&instance, &user_mgr, db_id, &mut inputs).await?;
        }
        if user_mgr
            .get_tracked_account_state(user_uuid_str)
            .await?
            .is_some()
        {
            user_mgr.update_tracked_tips(user_uuid_str, &[]).await?;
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
    inputs: &mut HashMap<String, Activations>,
) -> Result<()> {
    let mut settings = Vec::new();
    let key = database.to_string();
    for login in manager.get_linked_accounts(database).await? {
        let activations = match inputs.entry(login) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let login = entry.key();
                let activations = local_state::read(instance, login).await?.databases;
                // We only project this login's contribution to affected databases,
                // not its full activation map. Invalidate rather than acknowledge
                // drift, so even a return to its old token must reconcile.
                if let Some((_, tips)) = manager.get_tracked_account_state(login).await?
                    && !tips.is_empty()
                    && tips != [activation_token(&activations)?]
                {
                    manager.update_tracked_tips(login, &[]).await?;
                }
                entry.insert(activations)
            }
        };
        if let Some(tracked) = activations.get(&key) {
            settings.push(tracked.sync_settings.clone());
        }
    }
    if settings.is_empty() {
        return manager.clear_combined_settings(database).await;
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

    // Write through the native CAS without running its follow-up sync callback,
    // so tests can control when a preference is observed by reconciliation.
    async fn write_native_settings(
        instance: &Instance,
        login: &str,
        target: &ID,
        settings: SyncSettings,
    ) -> Result<Activations> {
        let state = local_state::update(instance, login, |state| {
            state
                .databases
                .get_mut(&target.to_string())
                .unwrap()
                .sync_settings = settings.clone();
            Ok(())
        })
        .await?;
        Ok(state.databases)
    }

    async fn combined_enabled(sync: &Sync, target: &ID) -> Result<bool> {
        let tx = sync.sync_tree.new_transaction().await?;
        Ok(AccountSyncManager::new(&tx)
            .get_combined_settings(target)
            .await?
            .unwrap()
            .sync_enabled)
    }

    #[tokio::test]
    async fn account_token_describes_captured_policy_after_native_aba() -> Result<()> {
        let (instance, mut owner) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
                .await?;
        let key = owner.get_default_key()?;
        let target = owner.create_database(Doc::new(), &key).await?;
        let target = target.root_id();
        owner
            .track_database(target, &key, SyncSettings::enabled())
            .await?;
        instance.enable_sync().await?;
        let sync = instance.sync().unwrap();
        let login = owner.login_id();
        let account = owner.account().id();
        {
            let _guard = sync.reconciliation.lock().await;
            let captured =
                write_native_settings(&instance, login, target, SyncSettings::disabled()).await?;
            write_native_settings(&instance, login, target, SyncSettings::enabled()).await?;
            sync.project_account(&instance, login, account, captured)
                .await?;
            write_native_settings(&instance, login, target, SyncSettings::disabled()).await?;
        }
        sync.sync_account(login, account).await?;
        assert!(!combined_enabled(&sync, target).await?);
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

        second
            .set_sync_preferences(target.root_id(), false, false, None)
            .await?;
        write_native_settings(
            &instance,
            first.login_id(),
            target.root_id(),
            SyncSettings::enabled(),
        )
        .await?;
        // Second's projection observes first's temporary change. First then
        // returns to the disabled inputs that its prior token described.
        second
            .set_sync_preferences(target.root_id(), false, false, Some(60))
            .await?;
        assert!(combined_enabled(&sync, target.root_id()).await?);
        first
            .set_sync_preferences(target.root_id(), false, false, None)
            .await?;
        assert!(!combined_enabled(&sync, target.root_id()).await?);

        second
            .set_sync_preferences(target.root_id(), true, false, None)
            .await?;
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
