//! Internal user sync coordination for the sync module.
//!
//! This module handles user preference tracking, user-database relationships,
//! and combined sync settings computation. It operates on the sync tree but
//! doesn't own it.

use tracing::debug;

use super::error::SyncError;
use crate::{
    Error, Result, Transaction, account::types::SyncSettings, crdt::doc::path, entry::ID,
    store::DocStore,
};

/// AccountSession-aware sync subtree constants
pub(super) const DATABASE_USERS_SUBTREE: &str = "database_users"; // Maps database_id -> {users, combined_settings}
pub(super) const USER_TRACKING_SUBTREE: &str = "user_tracking"; // Maps login_id -> {preferences_db_id, preferences_tips}

/// Internal user sync manager for the sync module.
///
/// This struct manages all user sync coordination operations for the sync module,
/// operating on a Transaction to stage changes.
pub(super) struct AccountSyncManager<'a> {
    txn: &'a Transaction,
}

impl<'a> AccountSyncManager<'a> {
    /// Create a new AccountSyncManager that operates on the given Transaction.
    pub(super) fn new(txn: &'a Transaction) -> Self {
        Self { txn }
    }

    /// Track a user's preferences database for sync monitoring.
    ///
    /// This establishes the connection between the user and their preferences database
    /// for ongoing sync tracking. This operation is idempotent.
    ///
    /// # Arguments
    /// * `login_id` - The user's unique identifier
    /// * `preferences_db_id` - The ID of the user's private database
    ///
    /// # Returns
    /// A Result indicating success or an error.
    pub(super) async fn track_account_preferences(
        &self,
        login_id: impl AsRef<str>,
        preferences_db_id: &ID,
    ) -> Result<()> {
        let user_tracking = self
            .txn
            .get_store::<DocStore>(USER_TRACKING_SUBTREE)
            .await?;

        // Check if the user is already registered
        if user_tracking
            .get_path(path!(login_id.as_ref(), "preferences_db_id"))
            .await
            .is_ok()
        {
            return Ok(());
        }

        // Store the preferences database ID
        user_tracking
            .set_path(
                path!(login_id.as_ref(), "preferences_db_id"),
                preferences_db_id.to_string(),
            )
            .await?;

        // Initialize with empty tips (will be populated on first update)
        user_tracking
            .set_path(
                path!(login_id.as_ref(), "preferences_tips"),
                serde_json::to_string(&Vec::<String>::new()).unwrap(),
            )
            .await?;

        debug!(login_id = %login_id.as_ref(), "Tracking user preferences for sync");
        Ok(())
    }

    /// Get the current state of a tracked user's preferences database.
    ///
    /// Returns the preferences database ID and the tips that were last read,
    /// enabling change detection via tip comparison.
    ///
    /// # Arguments
    /// * `login_id` - The user's unique identifier
    ///
    /// # Returns
    /// A tuple of (preferences_db_id, preferences_tips) or None if user not tracked
    pub(super) async fn get_tracked_account_state(
        &self,
        login_id: impl AsRef<str>,
    ) -> Result<Option<(ID, Vec<ID>)>> {
        let user_tracking = self
            .txn
            .get_store::<DocStore>(USER_TRACKING_SUBTREE)
            .await?;

        // Check if user exists
        if !user_tracking.contains_path_str(login_id.as_ref()).await {
            return Ok(None);
        }

        // Get preferences DB ID
        let prefs_db_id_str = user_tracking
            .get_path_as::<String>(path!(login_id.as_ref(), "preferences_db_id"))
            .await
            .map_err(|_| {
                Error::Sync(Box::new(SyncError::SerializationError(
                    "Missing preferences_db_id field".to_string(),
                )))
            })?;
        let prefs_db_id = ID::parse(&prefs_db_id_str)?;

        // Get preferences tips
        let tips_json = user_tracking
            .get_path_as::<String>(path!(login_id.as_ref(), "preferences_tips"))
            .await
            .unwrap_or_else(|_| "[]".to_string());
        let tips_strings: Vec<String> = serde_json::from_str(&tips_json).unwrap_or_default();
        let tips: Vec<ID> = tips_strings
            .into_iter()
            .map(|s| ID::parse(&s))
            .collect::<crate::Result<Vec<_>>>()?;

        Ok(Some((prefs_db_id, tips)))
    }

    /// Update the tracked tips for a user's preferences database.
    ///
    /// This should be called after successfully processing a user's preferences
    /// to record which version of the preferences database has been integrated
    /// into the sync tree.
    ///
    /// # Arguments
    /// * `login_id` - The user's unique identifier
    /// * `new_tips` - The current tips of the user's preferences database
    ///
    /// # Returns
    /// A Result indicating success or an error.
    pub(super) async fn update_tracked_tips(
        &self,
        login_id: impl AsRef<str>,
        new_tips: &[ID],
    ) -> Result<()> {
        let user_tracking = self
            .txn
            .get_store::<DocStore>(USER_TRACKING_SUBTREE)
            .await?;

        // Convert tips to strings for JSON serialization
        let tips_strings: Vec<String> = new_tips.iter().map(|id| id.to_string()).collect();
        let tips_json = serde_json::to_string(&tips_strings).unwrap();

        user_tracking
            .set_path(path!(login_id.as_ref(), "preferences_tips"), tips_json)
            .await?;

        debug!(login_id = %login_id.as_ref(), tip_count = new_tips.len(), "Updated user preferences tips");
        Ok(())
    }

    /// Read the existing projection once, not once per login. Rows without
    /// links can hold standalone settings and are not owned by reconciliation.
    pub(super) async fn linked_databases(
        &self,
    ) -> Result<std::collections::BTreeMap<ID, Vec<String>>> {
        let store = self
            .txn
            .get_store::<DocStore>(DATABASE_USERS_SUBTREE)
            .await?;
        let all = store.get_all().await?;
        let mut result = std::collections::BTreeMap::new();
        for key in all.keys() {
            let path = path!(key, "users");
            if all.get(&path).is_some() {
                let text = all
                    .get_as::<String>(&path)
                    .ok_or_else(|| SyncError::SerializationError("Invalid sync links".into()))?;
                result.insert(ID::parse(key)?, Self::links(&text)?);
            }
        }
        Ok(result)
    }

    fn links(text: &str) -> Result<Vec<String>> {
        #[derive(serde::Deserialize)]
        struct Link {
            user_uuid: String,
        }
        Ok(serde_json::from_str::<Vec<Link>>(text)?
            .into_iter()
            .map(|link| link.user_uuid)
            .collect())
    }

    pub(super) async fn get_linked_accounts(&self, target: &ID) -> Result<Vec<String>> {
        let store = self
            .txn
            .get_store::<DocStore>(DATABASE_USERS_SUBTREE)
            .await?;
        match store
            .get_path_as::<String>(path!(target.to_string(), "users"))
            .await
        {
            Ok(text) => Self::links(&text),
            Err(Error::Store(error)) if error.is_not_found() => Ok(Vec::new()),
            Err(error) => Err(error),
        }
    }

    pub(super) async fn set_linked_accounts(&self, target: &ID, sources: &[String]) -> Result<()> {
        let store = self
            .txn
            .get_store::<DocStore>(DATABASE_USERS_SUBTREE)
            .await?;
        let key = target.to_string();
        if sources.is_empty() {
            store.delete(&key).await?;
        } else {
            let links: Vec<_> = sources
                .iter()
                .map(|source| serde_json::json!({"user_uuid": source}))
                .collect();
            store
                .set_path(path!(&key, "users"), serde_json::to_string(&links)?)
                .await?;
        }
        Ok(())
    }

    /// Set the combined sync settings for a database.
    ///
    /// This stores the merged settings computed from all users who are tracking
    /// this database. The background sync uses these combined settings to determine
    /// sync behavior.
    ///
    /// # Arguments
    /// * `database_id` - The ID of the database
    /// * `settings` - The combined sync settings
    ///
    /// # Returns
    /// A Result indicating success or an error.
    pub(super) async fn set_combined_settings(
        &self,
        database_id: &ID,
        settings: &SyncSettings,
    ) -> Result<()> {
        let database_users = self
            .txn
            .get_store::<DocStore>(DATABASE_USERS_SUBTREE)
            .await?;
        let db_id_str = database_id.to_string();

        let settings_json = serde_json::to_string(settings)
            .map_err(|e| Error::Sync(Box::new(SyncError::SerializationError(e.to_string()))))?;

        database_users
            .set_path(path!(&db_id_str, "combined_settings"), settings_json)
            .await?;

        debug!(database_id = %database_id, "Updated combined sync settings");
        Ok(())
    }

    /// Get the combined sync settings for a database.
    ///
    /// Returns the merged settings that should be used for syncing this database,
    /// or None if no settings are configured (no users tracking this database).
    ///
    /// # Arguments
    /// * `database_id` - The ID of the database
    ///
    /// # Returns
    /// The combined sync settings, or None if not found
    pub(super) async fn get_combined_settings(
        &self,
        database_id: &ID,
    ) -> Result<Option<SyncSettings>> {
        let database_users = self
            .txn
            .get_store::<DocStore>(DATABASE_USERS_SUBTREE)
            .await?;
        let db_id_str = database_id.to_string();

        let settings_path = path!(&db_id_str, "combined_settings");
        match database_users.get_path_as::<String>(&settings_path).await {
            Ok(settings_json) => {
                let settings = serde_json::from_str(&settings_json).map_err(|e| {
                    Error::Sync(Box::new(SyncError::SerializationError(format!(
                        "Failed to parse combined settings: {e}"
                    ))))
                })?;
                Ok(Some(settings))
            }
            // Only an absent policy permits dependency inheritance. A read
            // or type error must not restore an enabled ancestor's policy.
            Err(Error::Store(error)) if error.is_not_found() => Ok(None),
            Err(error) => Err(error),
        }
    }
}
