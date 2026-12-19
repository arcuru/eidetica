//! Internal user sync coordination for the sync module.
//!
//! This module handles user preference tracking, user-database relationships,
//! and combined sync settings computation. It operates on the sync tree but
//! doesn't own it.

use serde::{Deserialize, Serialize};
use tracing::debug;

use super::error::SyncError;
use crate::{
    Error, Result, Transaction,
    account::types::SyncSettings,
    crdt::{
        Doc,
        doc::{Value, path},
    },
    entry::ID,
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

pub(super) struct CombinedSettingsSnapshot(Doc);

impl CombinedSettingsSnapshot {
    pub(super) fn get(&self, database_id: &ID) -> Result<Option<SyncSettings>> {
        let Some(row) = self.0.get(path!(database_id.to_string())) else {
            return Ok(None);
        };
        let Value::Doc(row) = row else {
            return Err(SyncError::SerializationError(
                "Expected a database settings record".into(),
            )
            .into());
        };
        match row.get("combined_settings") {
            Some(Value::Text(json)) => decode_combined_settings(json).map(Some),
            Some(_) => Err(SyncError::SerializationError(
                "Expected combined settings JSON text".into(),
            )
            .into()),
            None => Ok(None),
        }
    }
}

fn decode_combined_settings(json: &str) -> Result<SyncSettings> {
    serde_json::from_str(json).map_err(|error| {
        SyncError::SerializationError(format!("Failed to parse combined settings: {error}")).into()
    })
}

#[derive(Deserialize, Serialize)]
struct LinkedAccount {
    user_uuid: String,
    #[serde(flatten)]
    extra: serde_json::Map<String, serde_json::Value>,
}

fn decode_linked_accounts(row: Option<&Value>) -> Result<Vec<LinkedAccount>> {
    let Some(row) = row else {
        return Ok(Vec::new());
    };
    let Value::Doc(row) = row else {
        return Err(
            SyncError::SerializationError("Expected a database users record".into()).into(),
        );
    };
    match row.get("users") {
        Some(Value::Text(json)) => serde_json::from_str(json).map_err(|error| {
            SyncError::SerializationError(format!("Failed to parse linked accounts: {error}"))
                .into()
        }),
        Some(_) => Err(SyncError::SerializationError("Expected users JSON text".into()).into()),
        None => Ok(Vec::new()),
    }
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
            .try_get_path(path!(login_id.as_ref(), "preferences_db_id"))
            .await?
            .is_some()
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
        let Some(row) = user_tracking.try_get(login_id.as_ref()).await? else {
            return Ok(None);
        };

        // Get preferences DB ID
        let Value::Doc(row) = row else {
            return Err(
                SyncError::SerializationError("Expected a user tracking record".into()).into(),
            );
        };
        let Some(Value::Text(prefs_db_id_str)) = row.get("preferences_db_id") else {
            return Err(
                SyncError::SerializationError("Expected preferences_db_id text".into()).into(),
            );
        };
        let prefs_db_id = ID::parse(prefs_db_id_str)?;

        // Get preferences tips
        let tips_strings: Vec<String> = match row.get("preferences_tips") {
            Some(Value::Text(json)) => serde_json::from_str(json).unwrap_or_default(),
            _ => Vec::new(),
        };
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

    /// Link a user to a database for sync tracking.
    ///
    /// This records that a specific user wants to sync a specific database.
    ///
    /// # Arguments
    /// * `database_id` - The ID of the database
    /// * `login_id` - The user's unique identifier
    ///
    /// # Returns
    /// A Result indicating success or an error.
    pub(super) async fn link_account_to_database(
        &self,
        database_id: &ID,
        login_id: impl AsRef<str>,
    ) -> Result<()> {
        let database_users = self
            .txn
            .get_store::<DocStore>(DATABASE_USERS_SUBTREE)
            .await?;
        let db_id_str = database_id.to_string();

        let row = database_users.try_get(&db_id_str).await?;
        let mut users = decode_linked_accounts(row.as_ref())?;
        if !users.iter().any(|user| user.user_uuid == login_id.as_ref()) {
            users.push(LinkedAccount {
                user_uuid: login_id.as_ref().to_owned(),
                extra: Default::default(),
            });
            let users_json = serde_json::to_string(&users).unwrap();
            database_users
                .set_path(path!(&db_id_str, "users"), users_json)
                .await?;

            debug!(database_id = %database_id, login_id = %login_id.as_ref(), "Linked user to database for sync tracking");
        }

        Ok(())
    }

    /// Unlink a user from a database's sync tracking.
    ///
    /// # Arguments
    /// * `database_id` - The ID of the database
    /// * `login_id` - The user's unique identifier
    ///
    /// # Returns
    /// A Result indicating success or an error.
    pub(super) async fn unlink_account_from_database(
        &self,
        database_id: &ID,
        login_id: impl AsRef<str>,
    ) -> Result<()> {
        let database_users = self
            .txn
            .get_store::<DocStore>(DATABASE_USERS_SUBTREE)
            .await?;
        let db_id_str = database_id.to_string();

        let row = database_users.try_get(&db_id_str).await?;
        let mut users = decode_linked_accounts(row.as_ref())?;
        let initial_len = users.len();
        users.retain(|user| user.user_uuid != login_id.as_ref());
        if users.len() != initial_len {
            if users.is_empty() {
                database_users.delete(&db_id_str).await?;
            } else {
                let updated_json = serde_json::to_string(&users).unwrap();
                database_users
                    .set_path(path!(&db_id_str, "users"), updated_json)
                    .await?;
            }

            debug!(database_id = %database_id, login_id = %login_id.as_ref(), "Unlinked user from database sync tracking");
        }

        Ok(())
    }

    /// Get all users linked to a specific database.
    ///
    /// Returns a list of user UUIDs for each user who has this database
    /// in their sync preferences.
    ///
    /// # Arguments
    /// * `database_id` - The ID of the database
    ///
    /// # Returns
    /// A vector of user UUIDs
    pub(super) async fn get_linked_accounts(&self, database_id: &ID) -> Result<Vec<String>> {
        let database_users = self
            .txn
            .get_store::<DocStore>(DATABASE_USERS_SUBTREE)
            .await?;
        let row = database_users.try_get(database_id.to_string()).await?;
        Ok(decode_linked_accounts(row.as_ref())?
            .into_iter()
            .map(|user| user.user_uuid)
            .collect())
    }

    /// Get all databases linked to a user.
    ///
    /// # Arguments
    /// * `login_id` - The user's unique identifier
    ///
    /// # Returns
    /// A vector of database IDs
    pub(super) async fn get_linked_databases(&self, login_id: impl AsRef<str>) -> Result<Vec<ID>> {
        let database_users = self
            .txn
            .get_store::<DocStore>(DATABASE_USERS_SUBTREE)
            .await?;
        let all_databases = database_users.get_all().await?;
        let mut result = Vec::new();

        for (db_id_str, row) in all_databases.iter() {
            if decode_linked_accounts(Some(row))?
                .iter()
                .any(|user| user.user_uuid == login_id.as_ref())
            {
                result.push(ID::parse(db_id_str)?);
            }
        }

        Ok(result)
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

    pub(super) async fn clear_combined_settings(&self, database_id: &ID) -> Result<()> {
        let store = self
            .txn
            .get_store::<DocStore>(DATABASE_USERS_SUBTREE)
            .await?;
        store
            .delete(path!(database_id.to_string(), "combined_settings").as_str())
            .await?;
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
            Ok(settings_json) => decode_combined_settings(&settings_json).map(Some),
            // Only an absent policy permits dependency inheritance. A read
            // or type error must not restore an enabled ancestor's policy.
            Err(Error::Store(error)) if error.is_not_found() => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Read the Store once; snapshot I/O and decoding individual rows have
    /// independent failure modes so one malformed row needn't hide siblings.
    pub(super) async fn combined_settings_snapshot(&self) -> Result<CombinedSettingsSnapshot> {
        let store = self
            .txn
            .get_store::<DocStore>(DATABASE_USERS_SUBTREE)
            .await?;
        Ok(CombinedSettingsSnapshot(store.get_all().await?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Instance, NewAccount, backend::database::InMemory};

    #[tokio::test]
    async fn linked_accounts_propagate_malformed_lists_and_store_read_errors() -> Result<()> {
        let (instance, _) =
            Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
                .await?;
        instance.enable_sync().await?;
        let sync = instance.sync().unwrap();
        let tx = sync.sync_tree.new_transaction().await?;
        let store = tx.get_store::<DocStore>(DATABASE_USERS_SUBTREE).await?;
        let manager = AccountSyncManager::new(&tx);
        let database = ID::from_bytes(b"linked accounts test");
        let users_path = path!(database.to_string(), "users");
        assert!(manager.get_linked_accounts(&database).await?.is_empty());

        for malformed in [
            Value::Int(1),
            Value::Text("[".into()),
            Value::Text("[{}]".into()),
            Value::Text(r#"[["owner"]]"#.into()),
        ] {
            store.set_path(&users_path, malformed.clone()).await?;
            assert!(
                manager
                    .link_account_to_database(&database, "owner")
                    .await
                    .is_err()
            );
            assert!(
                manager
                    .unlink_account_from_database(&database, "owner")
                    .await
                    .is_err()
            );
            assert!(manager.get_linked_accounts(&database).await.is_err());
            assert!(manager.get_linked_databases("owner").await.is_err());
            assert_eq!(store.try_get_path(&users_path).await?, Some(malformed));
        }

        // A Store read failure is not an absent users field.
        tx.update_subtree(DATABASE_USERS_SUBTREE, vec![0xff])
            .await?;
        let error = store.get_all().await.unwrap_err().to_string();
        for result in [
            manager.link_account_to_database(&database, "owner").await,
            manager
                .unlink_account_from_database(&database, "owner")
                .await,
            manager.get_linked_accounts(&database).await.map(drop),
            manager.get_linked_databases("owner").await.map(drop),
        ] {
            assert_eq!(result.unwrap_err().to_string(), error);
        }
        Ok(())
    }
}
