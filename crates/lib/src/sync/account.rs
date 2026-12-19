//! AccountSession synchronization methods for the sync system.

use tracing::{debug, info};

use super::{Sync, SyncError, account_sync_manager::AccountSyncManager};
use crate::{Instance, Result, Snapshot, entry::ID, instance::settings_merge::merge_sync_settings};

impl Sync {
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
        // Native CAS protects each login's inputs, not the shared scalar
        // linked-account lists derived from them. Serialize every entry point.
        let _guard = self.reconciliation.lock().await;
        let user_uuid_str = login_id.as_ref();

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

        let instance = self.instance.upgrade().ok_or(SyncError::InstanceDropped)?;
        let local = crate::account::local_state::read(&instance, user_uuid_str).await?;
        let mut all_tracked: Vec<_> = local.databases.into_values().collect();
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
            refresh_combined_settings(&instance, &user_mgr, &db_id).await?;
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
        let _guard = self.reconciliation.lock().await;
        let instance = self.instance.upgrade().ok_or(SyncError::InstanceDropped)?;
        let user_uuid_str = login_id.as_ref();
        let tx = self.sync_tree.new_transaction().await?;
        let user_mgr = AccountSyncManager::new(&tx);

        // Get all databases this user was tracking
        let databases = user_mgr.get_linked_databases(user_uuid_str).await?;

        // Remove user from each database
        for db_id in &databases {
            user_mgr
                .unlink_account_from_database(db_id, user_uuid_str)
                .await?;

            refresh_combined_settings(&instance, &user_mgr, db_id).await?;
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
) -> Result<()> {
    let mut settings = Vec::new();
    let key = database.to_string();
    for login in manager.get_linked_accounts(database).await? {
        let state = crate::account::local_state::read(instance, &login).await?;
        if let Some(tracked) = state.databases.get(&key) {
            settings.push(tracked.sync_settings.clone());
        }
    }
    if settings.is_empty() {
        return Ok(()); // Unlinking the last user already removed the record.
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

    #[cfg(all(unix, feature = "sqlite", feature = "service"))]
    async fn untrack_with_failed_blob_cleanup(connected: bool) -> Result<()> {
        use crate::{backend::database::sql::SqlxBackend, service::ServiceServer};
        use sqlx::Executor;
        use std::os::unix::fs::PermissionsExt;
        use tokio::sync::watch;

        let dir = tempfile::tempdir()?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))?;
        let backend = SqlxBackend::open_sqlite(dir.path().join("untrack.db")).await?;
        let pool = backend.pool().clone();
        let (instance, mut account) =
            Instance::create_backend(Box::new(backend), NewAccount::passwordless("owner")).await?;
        let key = account.get_default_key()?;
        let removed = account.create_database(Doc::new(), &key).await?;
        let retained = account.create_database(Doc::new(), &key).await?;
        let removed_cid = ID::from_bytes(b"removed wanted blob");
        let retained_cid = ID::from_bytes(b"retained wanted blob");
        for (database, cid) in [(&removed, &removed_cid), (&retained, &retained_cid)] {
            account
                .track_database_with_wanted_blobs(
                    database.root_id(),
                    &key,
                    SyncSettings::enabled(),
                    [cid.clone()],
                )
                .await?;
        }
        instance.enable_sync().await?;
        let sync = instance.sync().unwrap();
        let login_id = account.login_id().to_owned();
        {
            let tx = sync.sync_tree.new_transaction().await?;
            let manager = AccountSyncManager::new(&tx);
            for database in [&removed, &retained] {
                assert_eq!(
                    manager.get_linked_accounts(database.root_id()).await?,
                    std::slice::from_ref(&login_id)
                );
            }
        }

        // Fail pin release, but leave the account CAS and sync writes usable.
        pool.execute(
            "CREATE TRIGGER fail_untrack_cleanup BEFORE DELETE ON blob_pins
             BEGIN SELECT RAISE(ABORT, 'injected untrack cleanup failure'); END",
        )
        .await
        .unwrap();

        let (shutdown, rx) = watch::channel(());
        let mut server = None;
        if connected {
            let path = dir.path().join("untrack.sock");
            server = Some(tokio::spawn(
                ServiceServer::bind(instance.clone(), &path).await?.run(rx),
            ));
            account = Instance::connect(format!("unix://{}", path.display()))
                .await?
                .login_account("owner", "")
                .await?;
        }
        let error = account
            .untrack_database(removed.root_id())
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("injected untrack cleanup failure"),
            "{error}"
        );
        assert!(account.tracked_database(removed.root_id()).await?.is_none());
        assert_eq!(
            account.wanted_blobs(retained.root_id()).await?,
            [retained_cid]
        );

        let tx = sync.sync_tree.new_transaction().await?;
        let manager = AccountSyncManager::new(&tx);
        assert!(
            manager
                .get_linked_accounts(removed.root_id())
                .await?
                .is_empty(),
            "committed removal left a stale live sync link after cleanup failed"
        );
        assert!(
            manager
                .get_combined_settings(removed.root_id())
                .await?
                .is_none()
        );
        assert_eq!(
            manager.get_linked_accounts(retained.root_id()).await?,
            [login_id]
        );
        assert!(
            manager
                .get_combined_settings(retained.root_id())
                .await?
                .unwrap()
                .sync_enabled
        );

        drop((account, shutdown));
        if let Some(server) = server {
            server.await.unwrap()?;
        }
        Ok(())
    }

    #[cfg(all(unix, feature = "sqlite", feature = "service"))]
    #[tokio::test]
    async fn untrack_refreshes_sync_after_blob_cleanup_failure_local() -> Result<()> {
        untrack_with_failed_blob_cleanup(false).await
    }

    #[cfg(all(unix, feature = "sqlite", feature = "service"))]
    #[tokio::test]
    async fn untrack_refreshes_sync_after_blob_cleanup_failure_service() -> Result<()> {
        untrack_with_failed_blob_cleanup(true).await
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
