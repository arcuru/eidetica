//! AccountSession management
//!
//! Represents an authenticated account session with decrypted keys.
//!
//! # API Overview
//!
//! The AccountSession API is organized into three areas for managing Databases:
//!
//! ## Database Lifecycle
//!
//! - **`create_database()`** - Create a new database
//! - **`open_database()`** - Open an existing database
//! - **`open_database_with_key()`** - Open with an explicitly chosen account key
//! - **`try_verified_store_tips()`** - Observe one tracked database's Store without opening it
//! - **`join()`** - Join a database from a ticket and open it
//! - **`find_database()`** - Search for databases by name
//!
//! ## Application References
//!
//! - **`set_reference()`** - Store a direct database reference in the Account
//! - **`reference()`** - Read a reference (`None` only when absent)
//! - **`open_reference()`** - Read a reference and open its database
//!
//! ## Tracked Databases
//!
//! Manage your personal list of tracked databases:
//!
//! - **`databases()`** - List all tracked databases
//! - **`database()`** - Get a specific tracked database
//! - **`tracked_database()`** - Read one tracking row, distinguishing absence from failure
//! - **`track_database()`** - Add or update a tracked database (upsert)
//! - **`set_sync_preferences()`** - Update preferences without changing tracking or key mappings
//! - **`untrack_database()`** - Remove a database from your tracked list
//! - **`is_sync_enabled()`** - Check this account's sync preference for a database
//!
//! ## Key-Database Mappings
//!
//! Control which keys access which databases:
//!
//! - **`map_key()`** - Map a key to a SigKey identifier for a database
//! - **`key_mapping()`** - Get the SigKey mapping for a key-database pair
//! - **`find_key()`** - Find which key can access a database
//!
//! This explicit approach ensures predictable behavior and avoids ambiguity about which
//! keys have access to which databases.

use std::collections::HashMap;

use std::sync::Arc;

use super::{
    Account, AccountKeyManager,
    admin::InstanceAdmin,
    local_state::{MAPPING_VIEW_ATTEMPTS, MappingView, MappingWatches},
    types::AccountInfo,
};
use crate::{
    Database, Error, Instance, Result, Store, Transaction,
    account::{AccountError, SyncSettings, TrackedDatabase},
    auth::{Permission, SigKey, crypto::PublicKey},
    crdt::Doc,
    database::{DatabaseKey, VerifiedStoreTip},
    entry::ID,
    instance::{InstanceError, backend::Backend},
    store::{DocStore, Table},
    sync::{BootstrapRequest, DatabaseTicket, Sync, SyncError},
};

mod access_requests;
mod builder;
mod identity;
#[cfg(test)]
mod tests;

pub use builder::DatabaseBuilder;

/// Unlocked Account access, created by login or explicit caller-held credentials
///
/// Represents an authenticated account with decrypted private keys loaded in memory.
/// The AccountSession struct provides access to key management, tracked databases, and
/// bootstrap approval operations.
pub struct AccountSession {
    /// Separate even two caller-held sessions using the same key and Instance.
    writer_scope: uuid::Uuid,
    /// Stable internal account UUID (Table primary key)
    login_id: String,

    /// Username (login identifier)
    username: String,

    /// The Account, encapsulating its private references and public Auth
    account: Account,

    /// Instance reference for database operations
    instance: Instance,

    /// Decrypted account keys (in memory only during session)
    key_manager: AccountKeyManager,

    /// Account info (cached from the native login record)
    account_info: Option<AccountInfo>,

    /// Caller-held sessions have no daemon registration; their bookkeeping is
    /// session-local and never sent to the service credential store.
    caller_state: Option<tokio::sync::Mutex<super::local_state::LocalAccountState>>,

    /// A registered session's local state scope, shared with the database
    /// handles it opens. `None` for caller-held sessions.
    scope: Option<std::sync::Arc<super::local_state::LocalScope>>,

    /// Public signer mappings as of the latest completed local-state read,
    /// serving the synchronous lookups. Async opens read current state first.
    mapping_view: std::sync::Arc<MappingView>,
    mapping_watches: Option<std::sync::Arc<MappingWatches>>,
}

impl std::fmt::Debug for AccountSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountSession")
            .field("login_id", &self.login_id)
            .field("username", &self.username)
            .field("account", &self.account)
            .field("instance", &self.instance)
            .field("key_manager", &"<KeyManager [sensitive]>")
            .field("account_info", &self.account_info)
            .finish()
    }
}

impl AccountSession {
    /// Create a new AccountSession
    ///
    /// This is an internal constructor used after successful login.
    /// Use `Instance::login_account()` to create an AccountSession.
    ///
    /// # Arguments
    /// * `login_id` - Internal UUID (Table primary key)
    /// * `account_info` - Account information from the native login record
    /// * `account_database` - The account's private database
    /// * `instance` - Instance reference
    /// * `key_manager` - Initialized key manager with decrypted keys
    #[allow(dead_code)]
    pub(crate) fn new(
        login_id: String,
        account_info: AccountInfo,
        account_database: Database,
        instance: Instance,
        key_manager: AccountKeyManager,
        scope: std::sync::Arc<super::local_state::LocalScope>,
    ) -> Self {
        let writer_scope = uuid::Uuid::new_v4();
        let keys = key_manager
            .list_key_ids()
            .into_iter()
            .filter_map(|id| key_manager.get_key_metadata(&id).cloned())
            .map(|metadata| (metadata.key_id.to_string(), metadata))
            .collect();
        Self {
            writer_scope,
            login_id,
            username: account_info.username.clone(),
            account: Account::new(account_database.with_writer_scope(Some(writer_scope))),
            instance,
            key_manager,
            account_info: Some(account_info),
            caller_state: None,
            scope: Some(scope),
            mapping_view: MappingView::new(keys),
            mapping_watches: None,
        }
    }

    /// Open a full session using an explicit signer and Account locator, without
    /// reading or registering a daemon login. Ordinary Account Auth is checked.
    /// Key hints, activation and tracking live only for this session; background
    /// sync is not enabled. The signer may use an explicit delegation identity.
    /// For a service, supply a connection authenticated by [`super::AccountSigner::connect`];
    /// this constructor never reauthenticates or rebinds an existing connection.
    pub async fn from_signer(instance: &Instance, signer: super::AccountSigner) -> Result<Self> {
        let credentials = super::UnlockedCredentials::from_signer(
            signer.account_id().clone(),
            vec![signer.signing_key().clone()],
        )?;
        Self::from_unlocked(instance, signer, credentials).await
    }

    /// Consume caller-unlocked credentials using an explicitly selected Account
    /// key. No personal/default key fallback or daemon bundle lookup occurs.
    /// Persisting caller-owned credentials remains the caller's responsibility;
    /// session additions do not alter the original encrypted bundle.
    pub async fn from_credentials(
        instance: &Instance,
        credentials: super::UnlockedCredentials,
        account_key: &PublicKey,
    ) -> Result<Self> {
        let signer = super::AccountSigner::new(
            credentials.account_id().clone(),
            credentials.signer(account_key)?,
        );
        Self::from_unlocked(instance, signer, credentials).await
    }

    async fn from_unlocked(
        instance: &Instance,
        signer: super::AccountSigner,
        credentials: super::UnlockedCredentials,
    ) -> Result<Self> {
        let writer_scope = uuid::Uuid::new_v4();
        let signer = signer.with_writer_scope(writer_scope);
        let account = signer.open_account(instance).await?;
        let keys: std::collections::BTreeMap<_, _> = credentials
            .key_ids()
            .into_iter()
            .map(|id| {
                let is_default = id == signer.key_id();
                let metadata = super::AccountKey {
                    key_id: id.clone(),
                    display_name: None,
                    created_at: instance.clock().now_secs(),
                    last_used: None,
                    is_default,
                    database_sigkeys: if is_default {
                        HashMap::from([(account.id().clone(), Some(signer.identity().clone()))])
                    } else {
                        HashMap::new()
                    },
                };
                (id.to_string(), metadata)
            })
            .collect();
        let state = super::local_state::LocalAccountState {
            keys: keys.clone(),
            ..Default::default()
        };
        let key_manager =
            AccountKeyManager::new(credentials, keys.clone().into_values().collect())?;
        Ok(Self {
            writer_scope,
            login_id: String::new(),
            username: String::new(),
            account,
            instance: instance.clone(),
            key_manager,
            account_info: None,
            caller_state: Some(tokio::sync::Mutex::new(state)),
            scope: None,
            mapping_view: MappingView::new(keys),
            mapping_watches: None,
        })
    }

    async fn read_state_unpublished(&self) -> Result<super::local_state::LocalAccountState> {
        match &self.caller_state {
            Some(state) => Ok(state.lock().await.clone()),
            None => Box::pin(super::local_state::read(&self.instance, self.scope()?)).await,
        }
    }

    pub(crate) async fn observe_local_state(&mut self) -> Result<()> {
        let scope = self.scope.as_ref().ok_or(AccountError::InvalidLocalState)?;
        if let Some(database) = scope.managed_database(&self.instance).await? {
            self.mapping_watches = self
                .mapping_view
                .observe(database, self.account.database(), scope)
                .await?;
            // Register first, then baseline from the authorized handle. A
            // write in the startup gap cannot leave a quiet view stale.
            self.read_local_state().await?;
        }
        Ok(())
    }

    /// Read current local state and install its mappings: a barrier for the
    /// synchronous lookups. Each attempt starts a new read after this call, so
    /// a read that began earlier can never satisfy it.
    async fn read_local_state(&self) -> Result<super::local_state::LocalAccountState> {
        for _ in 0..MAPPING_VIEW_ATTEMPTS {
            let revision = self.mapping_view.revision();
            match self.read_state_unpublished().await {
                Ok(state) => {
                    if self
                        .mapping_view
                        .publish(revision, Some(state.keys.clone()))
                    {
                        return Ok(state);
                    }
                }
                Err(error) => {
                    if self.mapping_view.publish(revision, None) {
                        return Err(error);
                    }
                }
            }
        }
        Err(AccountError::LocalStateContended.into())
    }

    async fn update_local_state(
        &self,
        edit: impl FnMut(&mut super::local_state::LocalAccountState) -> Result<()>,
    ) -> Result<super::local_state::LocalAccountState> {
        let revision = self.mapping_view.revision();
        let next = self.persist_local_state(edit).await?;
        self.publish_local_state(revision, &next).await?;
        Ok(next)
    }

    async fn persist_local_state(
        &self,
        edit: impl FnMut(&mut super::local_state::LocalAccountState) -> Result<()>,
    ) -> Result<super::local_state::LocalAccountState> {
        if let Some(state) = &self.caller_state {
            let mut state = state.lock().await;
            let mut next = state.clone();
            let mut edit = edit;
            edit(&mut next)?;
            *state = next.clone();
            Ok(next)
        } else {
            // The managed edit nests signed transaction preparation in the
            // registered-session future. Keep that frame off the caller's stack.
            Box::pin(super::local_state::update(
                &self.instance,
                self.scope()?,
                edit,
            ))
            .await
        }
    }

    async fn publish_local_state(
        &self,
        revision: u64,
        next: &super::local_state::LocalAccountState,
    ) -> Result<()> {
        // A completed edit is visible to this session's lookups on return.
        if !self.mapping_view.publish(revision, Some(next.keys.clone())) {
            self.read_local_state().await?;
        }
        Ok(())
    }

    async fn refresh_local_sync(&self) -> Result<()> {
        if self.caller_state.is_none() {
            Box::pin(self.scope()?.refresh_sync(&self.instance)).await?;
        }
        Ok(())
    }

    fn scope(&self) -> Result<&super::local_state::LocalScope> {
        self.scope
            .as_deref()
            .ok_or_else(|| AccountError::InvalidLocalState.into())
    }

    fn with_local_account(&self, database: Database) -> Database {
        let database = database.with_writer_scope(Some(self.writer_scope));
        match &self.scope {
            Some(scope) => database.with_local_account(scope.sharing()),
            None => database,
        }
    }

    /// Bind a newly selected actual signer without changing existing handles.
    /// `None` selects direct-key Auth; delegation requires an explicit identity.
    /// References and key-to-Identity hints never supply authority here.
    pub fn acting_as(
        &self,
        key_id: &PublicKey,
        identity: Option<SigKey>,
    ) -> Result<super::AccountSigner> {
        let signer = self
            .key_manager
            .get_signing_key(key_id)
            .cloned()
            .ok_or_else(|| AccountError::KeyNotFound {
                key_id: key_id.to_string(),
            })?;
        let key = match identity {
            Some(identity) => DatabaseKey::with_identity(signer, identity),
            None => DatabaseKey::new(signer),
        };
        Ok(super::AccountSigner::new(self.account.id().clone(), key)
            .with_writer_scope(self.writer_scope))
    }

    // === Basic Session Methods ===

    /// Instance-local login record UUID, or empty for a caller-held session.
    /// This is not the Account's portable identity.
    /// Use [`Account::id`] (via [`Self::account`]) for the Account's identity.
    pub fn login_id(&self) -> &str {
        &self.login_id
    }

    /// Local login name, or empty for a caller-held session.
    pub fn username(&self) -> &str {
        &self.username
    }

    /// The Account this session unlocks.
    ///
    /// Its root ID is the Account's stable identity. Read and open application
    /// references with [`Self::reference`] and [`Self::open_reference`].
    pub fn account(&self) -> &Account {
        &self.account
    }

    /// Get a reference to the backend seam.
    pub fn backend(&self) -> &Arc<dyn Backend> {
        self.instance.backend()
    }

    /// Registered login metadata, or `None` for a caller-held session.
    pub fn account_info(&self) -> Option<&AccountInfo> {
        self.account_info.as_ref()
    }

    /// Whether this account is an instance admin.
    ///
    /// "Instance admin" means the account's default pubkey holds `Admin` in the
    /// `_users` system database's `auth_settings`. The `admin`/`admin` account
    /// created during instance bootstrap is auto-promoted; subsequent accounts
    /// land as non-admins until promoted via
    /// [`InstanceAdmin::grant_instance_admin`](crate::account::InstanceAdmin::grant_instance_admin).
    ///
    /// Returns `false` if the key resolution fails (key not in auth_settings,
    /// non-Admin permission, etc.). For the capability handle rather than a
    /// bool, use [`Self::admin`].
    pub async fn is_admin(&self) -> Result<bool> {
        self.admin_check().await
    }

    /// Obtain the instance-admin capability view.
    ///
    /// Returns an [`InstanceAdmin`] only if this account's default key holds
    /// `Admin` on the `_users` system database. All admin-gated operations
    /// (creating accounts, listing accounts, promoting admins) live on the
    /// returned view, so the privilege boundary is explicit at the call site
    /// and those operations need no further permission check of their own.
    ///
    /// # Errors
    /// - [`AccountError::InsufficientPermissions`] if this account is not an
    ///   instance admin.
    pub async fn admin(&self) -> Result<InstanceAdmin<'_>> {
        if self.admin_check().await? {
            Ok(InstanceAdmin::new(self))
        } else {
            Err(AccountError::InsufficientPermissions.into())
        }
    }

    /// Single source of truth for "is this account an instance admin".
    ///
    /// Reads the `_users` `auth_settings` snapshot via the account's **session
    /// key** (not the device key), so it behaves identically on local and
    /// remote instances. Returns `Ok(false)` for a non-admin or unresolved
    /// key; propagates real infrastructure errors. Shared by
    /// [`Self::is_admin`] and [`Self::admin`].
    async fn admin_check(&self) -> Result<bool> {
        let default_pubkey =
            self.key_manager
                .get_default_key_id()
                .ok_or_else(|| AccountError::KeyNotFound {
                    key_id: "<default>".to_string(),
                })?;
        let signing_key = self.default_signing_key()?;
        let users_db = self.instance.users_db_for_session(&signing_key).await?;
        let tx = users_db.new_transaction().await?;
        let settings = tx.get_settings()?;
        let auth = settings.auth_snapshot().await?;
        match auth.get_key_by_pubkey(&default_pubkey) {
            Ok(key) => Ok(matches!(key.permissions(), Permission::Admin(_))),
            Err(_) => Ok(false),
        }
    }

    /// The account's default signing key (decrypted, in-session).
    ///
    /// Shared by admin / system-DB paths that must sign as the account
    /// directly, rather than via a tracked-database SigKey mapping.
    pub(crate) fn default_signing_key(&self) -> Result<crate::auth::crypto::PrivateKey> {
        let key_id =
            self.key_manager
                .get_default_key_id()
                .ok_or_else(|| AccountError::KeyNotFound {
                    key_id: "<default>".to_string(),
                })?;
        self.key_manager
            .get_signing_key(&key_id)
            .cloned()
            .ok_or_else(|| {
                AccountError::KeyNotFound {
                    key_id: key_id.to_string(),
                }
                .into()
            })
    }

    /// Instance reference (internal — for admin / system-DB helpers).
    pub(crate) fn instance(&self) -> &Instance {
        &self.instance
    }

    /// Logout (consumes self and clears decrypted keys from memory)
    ///
    /// The session's key manager is cleared on drop. Independently retained
    /// signer/database handles own their own key clones and remain usable;
    /// logout is not revocation or invalidation of those handles.
    pub fn logout(self) -> Result<()> {
        // Consume self, all keys are stored in other Types that zeroize themselves on drop
        Ok(())
    }

    // === Key Manager Access (Internal) ===

    /// Get a reference to the key manager (for internal use)
    #[allow(dead_code)]
    pub(crate) fn key_manager(&self) -> &AccountKeyManager {
        &self.key_manager
    }

    /// Get a mutable reference to the key manager (for internal use)
    #[allow(dead_code)]
    pub(crate) fn key_manager_mut(&mut self) -> &mut AccountKeyManager {
        &mut self.key_manager
    }

    // === Database Operations (AccountSession Context) ===

    /// Start building a new database via the chainable [`DatabaseBuilder`] API.
    ///
    /// The builder collects settings, key policy, and store initializers, then
    /// produces a fully-initialized database in a single genesis entry when
    /// [`DatabaseBuilder::build`] is called.
    ///
    /// For the lower-level direct constructor see [`Self::create_database`].
    pub fn new_database(&mut self) -> DatabaseBuilder<'_> {
        DatabaseBuilder::new(self)
    }

    /// Create a new database with explicit key selection.
    ///
    /// This method requires you to specify which key should be used to create and manage
    /// the database, providing explicit control over key-database relationships.
    ///
    /// # Arguments
    /// * `settings` - Initial database settings (metadata, name, etc.)
    /// * `key_id` - The ID of the key to use for this database (public key string)
    ///
    /// # Returns
    /// The created Database
    ///
    /// # Errors
    /// - Returns an error if the specified key_id doesn't exist
    /// - Returns an error if the key cannot be retrieved
    /// - After genesis, returns [`crate::Error::DatabaseCreation`] with the
    ///   committed root and underlying setup failure; see [`Self::create_database_with_init`].
    ///
    /// # Example
    /// ```rust,ignore
    /// // Get available keys
    /// let keys = account.list_keys()?;
    /// let key_id = &keys[1]; // Use the second key
    ///
    /// // Create database with explicit key selection
    /// let mut settings = Doc::new();
    /// settings.set("name", "My Database");
    /// let database = account.new_database(settings, key_id)?;
    /// ```
    pub async fn create_database(&mut self, settings: Doc, key_id: &PublicKey) -> Result<Database> {
        self.create_database_with_init(settings, key_id, async |_| Ok(()))
            .await
    }

    /// Creates a new database with an initialization callback that runs inside
    /// the genesis transaction.
    ///
    /// This is the underlying constructor used by [`Self::create_database`] and by
    /// [`Self::new_database`] (the builder API). The callback receives the
    /// genesis transaction after `_settings` and `_root` have been staged but
    /// before commit, allowing additional subtrees to be written into the same
    /// entry that establishes the database root. See
    /// [`Database::create_with_init`] for details on the atomicity guarantee.
    ///
    /// After the genesis entry commits, this method performs the standard
    /// installation-local tracking write (key mapping and `TrackedDatabase`),
    /// separate from genesis. Native storage replaces one per-login state record;
    /// managed storage commits one signed edit to the Instance-local Account
    /// state database. Caller-held sessions update only their in-memory state.
    ///
    /// # Errors
    /// After genesis succeeds, failures in session-key registration, local
    /// tracking, key installation or sync setup carry the committed root in
    /// [`crate::Error::DatabaseCreation`], preserving the original cause. The
    /// same contract applies to [`Self::create_database`] and the builder.
    /// No automatic repair or replacement creation is performed.
    pub async fn create_database_with_init<F>(
        &mut self,
        settings: Doc,
        key_id: &PublicKey,
        init: F,
    ) -> Result<Database>
    where
        F: AsyncFnOnce(&Transaction) -> Result<()>,
    {
        use crate::account::types::SyncSettings;

        // Get the signing key from AccountKeyManager
        let signing_key = self
            .key_manager
            .get_signing_key(key_id)
            .ok_or_else(|| AccountError::KeyNotFound {
                key_id: key_id.to_string(),
            })?
            .clone();

        // Create the database with the provided key directly
        let database =
            Database::create_with_init(&self.instance, signing_key, settings, init).await?;

        let setup = async {
            let state = self
                .update_local_state(|state| {
                    let metadata = state.keys.get_mut(&key_id.to_string()).ok_or_else(|| {
                        AccountError::KeyNotFound {
                            key_id: key_id.to_string(),
                        }
                    })?;
                    metadata
                        .database_sigkeys
                        .insert(database.root_id().clone(), None);
                    state.databases.insert(
                        database.root_id().to_string(),
                        TrackedDatabase {
                            database_id: database.root_id().clone(),
                            key_id: key_id.clone(),
                            sync_settings: SyncSettings::disabled(),
                        },
                    );
                    Ok(())
                })
                .await?;
            self.install_key_metadata(&state, key_id)?;
            self.refresh_local_sync().await?;
            Ok::<_, crate::Error>(())
        }
        .await;
        setup.map_err(|error| error.after_database_creation(database.root_id()))?;
        Ok(self.with_local_account(database))
    }

    /// Open an existing database by its root ID using this account's keys.
    ///
    /// This method automatically:
    /// 1. Finds an appropriate key that has access to the database
    /// 2. Retrieves the decrypted SigningKey from the AccountKeyManager
    /// 3. Gets the SigKey mapping for this database
    /// 4. Creates a Database instance configured with the account's key
    ///
    /// The returned Database will use the account's provided key for all operations,
    /// without requiring backend key lookups.
    ///
    /// # Arguments
    /// * `root_id` - The root entry ID of the database
    ///
    /// # Returns
    /// The opened Database configured to use this account's keys
    ///
    /// # Errors
    /// - Returns an error if no key is found for the database
    /// - Returns an error if no SigKey mapping exists
    /// - Returns an error if the key is not in the AccountKeyManager
    pub async fn open_database(&self, root_id: &ID) -> Result<Database> {
        let key = self.select_database_key(root_id).await?;
        self.open_with_key(root_id, key).await
    }

    /// Observe one named Store's current verified tips in a tracked database.
    /// Uses the same account-held key and identity mapping as [`Self::open_database`],
    /// without opening the target or running verification. Tracking is not a Read grant.
    ///
    /// Returns [`AccountError::DatabaseNotTracked`] for an untracked database.
    /// See [`super::AccountSigner::try_verified_store_tips`] for the observation
    /// limits and the meaning of `None`.
    pub async fn try_verified_store_tips(
        &self,
        root_id: &ID,
        store: &str,
    ) -> Result<Option<Vec<VerifiedStoreTip>>> {
        if self.tracked_database(root_id).await?.is_none() {
            return Err(AccountError::DatabaseNotTracked {
                database_id: root_id.clone(),
            }
            .into());
        }
        let key = self.select_database_key(root_id).await?;
        super::AccountSigner::new(self.account.id().clone(), key)
            .try_verified_store_tips(&self.instance, root_id, store)
            .await
    }

    /// Open an existing database with an explicitly chosen key.
    ///
    /// Equivalent to `open_database`, but selects the account's signing key by
    /// public key instead of relying on `find_key`'s iteration order. Use this
    /// when the account holds multiple authorized keys for a database and you
    /// need writes signed by a specific one (e.g. agent-as-signer scenarios
    /// where cryptographic provenance matters, not just authorization).
    ///
    /// The `key_id` is purely a selector into this account's `AccountKeyManager`;
    /// no crypto material is passed in.
    ///
    /// # Arguments
    /// * `root_id` - The root entry ID of the database
    /// * `key_id` - Public key of the account-held key to sign with
    ///
    /// # Returns
    /// The opened Database configured to use the specified key
    ///
    /// # Errors
    /// - Returns an error if the root entry does not exist
    /// - Returns an error if the account does not hold a key with that pubkey
    /// - Returns an error if the key has no SigKey mapping for this database
    pub async fn open_database_with_key(
        &self,
        root_id: &ID,
        key_id: &PublicKey,
    ) -> Result<Database> {
        if self.key_manager.get_signing_key(key_id).is_none() {
            return Err(AccountError::KeyNotFound {
                key_id: key_id.to_string(),
            }
            .into());
        }
        let (_, sigkey) = self
            .resolve_mapping(root_id, Some(key_id))
            .await?
            .ok_or_else(|| AccountError::NoSigKeyMapping {
                key_id: key_id.to_string(),
                database_id: root_id.clone(),
            })?;
        let key = DatabaseKey::with_identity(self.get_signing_key(key_id)?, sigkey);
        self.open_with_key(root_id, key).await
    }

    async fn resolve_mapping(
        &self,
        root: &ID,
        key: Option<&PublicKey>,
    ) -> Result<Option<(PublicKey, SigKey)>> {
        let held = key.map_or_else(|| self.key_manager.list_key_ids(), |key| vec![key.clone()]);
        if let Some(scope) = &self.scope
            && let Some(database) = scope.managed_database(&self.instance).await?
        {
            for _ in 0..MAPPING_VIEW_ATTEMPTS {
                let revision = self.mapping_view.revision();
                let mapping = Box::pin(super::local_db::WorkingSet::resolve_mapping(
                    &database,
                    root,
                    held.iter().cloned(),
                ))
                .await;
                scope.require_live(&self.instance)?;
                match mapping {
                    Ok(mapping) => return Ok(mapping),
                    // An async open can see a denial before the corresponding
                    // watch frame arrives. Fence older fills and retire the
                    // compatibility view, but never overwrite a newer sample.
                    Err(error) if self.mapping_view.publish(revision, None) => {
                        return Err(error);
                    }
                    Err(_) => continue,
                }
            }
            return Err(AccountError::LocalStateContended.into());
        }
        let local = self.read_local_state().await?;
        Ok(held.into_iter().find_map(|key| {
            Self::mapping_in(&local.keys, &key, root).map(|identity| (key, identity))
        }))
    }

    async fn open_with_key(&self, root_id: &ID, key: DatabaseKey) -> Result<Database> {
        // A SigKey mapping exists (resolved above), so the database is one this
        // account has requested access to. If its root entry isn't present, the
        // access is still pending — the bootstrap request hasn't been approved or
        // the database hasn't synced yet. Surface that explicitly instead of a
        // bare backend "not found", on both the remote and local open paths.
        #[cfg(all(unix, feature = "service"))]
        if self.instance.remote_connection().is_some() {
            // Bind the mapped identity to the actual selected signer before
            // any probe; the connection login key is not a fallback.
            let signer = super::AccountSigner::new(self.account.id().clone(), key);
            return match signer.open_database(&self.instance, root_id).await {
                Ok(database) => Ok(self.with_local_account(database)),
                Err(e) if e.is_not_found() => {
                    Err(super::errors::AccountError::DatabaseAccessPending {
                        database_id: root_id.clone(),
                    }
                    .into())
                }
                Err(e) => Err(e),
            };
        }
        match Database::open(&self.instance, root_id).await {
            Ok(database) => {
                let database = database.with_key(key);
                if let Some(scope) = &self.scope
                    && scope.managed_database(&self.instance).await?.is_some()
                {
                    database.current_permission().await?;
                }
                Ok(self.with_local_account(database))
            }
            Err(e) if e.is_not_found() => Err(super::errors::AccountError::DatabaseAccessPending {
                database_id: root_id.clone(),
            }
            .into()),
            Err(e) => Err(e),
        }
    }

    async fn select_database_key(&self, root_id: &ID) -> Result<DatabaseKey> {
        // Another session may have mapped the target since this one began.
        let (key_id, identity) = self.resolve_mapping(root_id, None).await?.ok_or_else(|| {
            AccountError::NoKeyForDatabase {
                database_id: root_id.clone(),
            }
        })?;
        Ok(DatabaseKey::with_identity(
            self.get_signing_key(&key_id)?,
            identity,
        ))
    }

    /// Find databases by name among the account's tracked databases.
    ///
    /// Searches only the databases this account has tracked for those matching the given name.
    ///
    /// # Arguments
    /// * `name` - Database name to search for
    ///
    /// # Returns
    /// Vector of matching databases from the account's tracked list
    pub async fn find_database(&self, name: impl AsRef<str>) -> Result<Vec<Database>> {
        let name = name.as_ref();
        let tracked = self.databases().await?;
        let mut matching = Vec::new();

        for tracked_db in tracked {
            if let Ok(database) = self.open_database(&tracked_db.database_id).await
                && let Ok(db_name) = database.get_name().await
                && db_name == name
            {
                matching.push(database);
            }
        }

        if matching.is_empty() {
            Err(AccountError::DatabaseNotFoundByName {
                name: name.to_string(),
            }
            .into())
        } else {
            Ok(matching)
        }
    }

    /// Find which key can access a database.
    ///
    /// Searches this account's keys to find one that can access the specified database.
    /// Considers the SigKey mappings from this session's latest completed
    /// local-state read. Async reads such as [`Self::databases`] and this
    /// session's own edits refresh it. Managed storage also observes changes
    /// to the working state and its Account authority; Unix delivery can lag.
    /// [`Self::open_database`] reads current state without waiting for a watch.
    ///
    /// Returns the key_id of a suitable key, preferring keys with mappings for this database.
    ///
    /// # Arguments
    /// * `database_id` - The ID of the database
    ///
    /// # Returns
    /// Some(key_id) if a suitable key is found, None if no keys can access this database
    pub fn find_key(&self, database_id: &ID) -> Result<Option<PublicKey>> {
        if let Some(scope) = &self.scope {
            scope.require_live(&self.instance)?;
        }
        // Probe held keys in creation order against one published view.
        self.mapping_view.with_keys(|keys| {
            self.key_manager
                .list_key_ids()
                .into_iter()
                .find(|key_id| Self::mapping_in(keys, key_id, database_id).is_some())
        })
    }

    /// Get the resolved SigKey mapping for a key in a specific database.
    ///
    /// Users map their private keys to SigKey identifiers on a per-database basis.
    /// This retrieves the resolved SigKey that a specific key uses in
    /// a specific database's authentication settings.
    ///
    /// Internally, `None` in the stored mapping means "default pubkey identity",
    /// which this method resolves to the concrete `SigKey::from_pubkey(...)` value.
    ///
    /// # Arguments
    /// * `key_id` - The account's key identifier
    /// * `database_id` - The database ID
    ///
    /// # Returns
    /// `Ok(Some(sigkey))` if a mapping exists (resolved to concrete SigKey),
    /// `Ok(None)` if no mapping is configured for this database
    ///
    /// # Errors
    /// Returns an error if the key_id doesn't exist in the AccountKeyManager
    pub fn key_mapping(&self, key_id: &PublicKey, database_id: &ID) -> Result<Option<SigKey>> {
        if let Some(scope) = &self.scope {
            scope.require_live(&self.instance)?;
        }
        // Public mappings can select only a signer this session actually holds.
        if self.key_manager.get_signing_key(key_id).is_none() {
            return Err(super::errors::AccountError::KeyNotFound {
                key_id: key_id.to_string(),
            }
            .into());
        }
        self.mapping_view
            .with_keys(|keys| Self::mapping_in(keys, key_id, database_id))
    }

    fn mapping_in(
        keys: &std::collections::BTreeMap<String, super::AccountKey>,
        key: &PublicKey,
        database: &ID,
    ) -> Option<SigKey> {
        keys.get(&key.to_string())?
            .database_sigkeys
            .get(database)?
            .clone()
            .or_else(|| Some(SigKey::from_pubkey(key)))
    }

    /// Map a key to a SigKey identity for a specific database.
    ///
    /// Registers that this account's key should be used with a specific SigKey identity
    /// when interacting with a database. This is typically used when an account has been
    /// granted access to a database and needs to configure their local key to work with it.
    ///
    /// If the provided SigKey matches the default pubkey identity for this key,
    /// it is normalized to `None` internally (compact storage for the common case).
    ///
    /// # Multi-Key Support
    ///
    /// **Note**: A database may have mappings to multiple keys. This is useful for
    /// multi-device scenarios where the same account wants to access a database from
    /// different devices, each with their own key.
    ///
    /// # Arguments
    /// * `key_id` - The account's key identifier (public key)
    /// * `database_id` - The database ID
    /// * `sigkey` - The SigKey identity to use for this database
    ///
    /// # Errors
    /// Returns an error if the key_id doesn't exist in the account database
    pub async fn map_key(
        &mut self,
        key_id: &PublicKey,
        database_id: &ID,
        sigkey: SigKey,
    ) -> Result<()> {
        if self.key_manager.get_signing_key(key_id).is_none() {
            return Err(AccountError::KeyNotFound {
                key_id: key_id.to_string(),
            }
            .into());
        }
        let result = self
            .update_local_state(|state| {
                Self::map_key_in_state(state, key_id, database_id, sigkey.clone())
            })
            .await;
        let refreshed = self.refresh_key_metadata(key_id).await;
        result.and(refreshed)
    }

    fn map_key_in_state(
        state: &mut super::local_state::LocalAccountState,
        key_id: &PublicKey,
        database_id: &ID,
        sigkey: SigKey,
    ) -> Result<()> {
        let metadata =
            state
                .keys
                .get_mut(&key_id.to_string())
                .ok_or_else(|| AccountError::KeyNotFound {
                    key_id: key_id.to_string(),
                })?;
        let stored = if sigkey == SigKey::from_pubkey(key_id) {
            None
        } else {
            Some(sigkey)
        };
        metadata
            .database_sigkeys
            .insert(database_id.clone(), stored);
        Ok(())
    }

    async fn refresh_key_metadata(&mut self, key_id: &PublicKey) -> Result<()> {
        let state = self.read_local_state().await?;
        self.install_key_metadata(&state, key_id)
    }

    fn install_key_metadata(
        &mut self,
        state: &super::local_state::LocalAccountState,
        key_id: &PublicKey,
    ) -> Result<()> {
        let metadata =
            state
                .keys
                .get(&key_id.to_string())
                .ok_or_else(|| AccountError::KeyNotFound {
                    key_id: key_id.to_string(),
                })?;
        let mut metadata = metadata.clone();
        if state.shared_keys {
            metadata.is_default = self
                .account_info
                .as_ref()
                .is_some_and(|info| &info.credentials.root_key_id == key_id);
        }
        self.key_manager.add_key(metadata)
    }

    // === Application References ===
    //
    // Applications keep direct database IDs in their Account under names they
    // choose. `namespace` separates applications sharing one Account; `name` is
    // an application alias, independent of the target's display name. Each
    // namespace lives in its own replicated store. Keys and local tracking
    // are outside the DAG. A reference grants no access and activates nothing.

    /// Store a direct reference to a database in this Account.
    ///
    /// Names must be nonempty and contain no dots; they are aliases, not paths.
    /// Overwrites any existing reference with the same namespace and name.
    /// This is a plain CRDT write, not a compare-and-set: two initializers that
    /// both saw no reference can both create a target and both write. Serialize
    /// first-time initialization through one writer. To repair a partial
    /// initialization, write the ID of the target that was already created.
    pub async fn set_reference(&self, namespace: &str, name: &str, database_id: &ID) -> Result<()> {
        let store = Account::reference_store(namespace);
        Account::validate_reference_name(&store, name)?;
        let tx = self.account.database().new_transaction().await?;
        tx.get_store::<Table<ID>>(store)
            .await?
            .set(name, database_id.clone())
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Unlink a name in the Account. Returns `false` if it was already absent.
    /// This only writes a reference tombstone: it does not remove the target,
    /// change local tracking, revoke any key, or erase old history.
    pub async fn remove_reference(&self, namespace: &str, name: &str) -> Result<bool> {
        let store = Account::reference_store(namespace);
        Account::validate_reference_name(&store, name)?;
        let tx = self.account.database().new_transaction().await?;
        // As in reference(), use the underlying Doc, not the typed Table
        // projection. An explicit unlink can remove a malformed value too.
        if DocStore::load(&tx, store.clone())
            .await?
            .get_all()
            .await?
            .get_literal(name)
            .is_none()
        {
            return Ok(false);
        }
        tx.get_store::<Table<ID>>(store).await?.stage_delete(name)?;
        tx.commit().await?;
        Ok(true)
    }

    /// Read a reference stored with [`Self::set_reference`].
    ///
    /// Names must be nonempty and contain no dots.
    /// Returns `Ok(None)` only when the Account has no such reference. Every
    /// other failure, including unreadable or malformed reference data, is an
    /// error and must not be treated as permission to create a replacement.
    /// Reads only this reference; no other database is opened.
    pub async fn reference(&self, namespace: &str, name: &str) -> Result<Option<ID>> {
        self.account.reference(namespace, name).await
    }

    /// Open the database named by a reference.
    ///
    /// Returns `Ok(None)` only when the reference is absent. A present
    /// reference opens through [`Self::open_database`], so a missing key,
    /// pending access or unavailable target is an error, never `None`.
    pub async fn open_reference(&self, namespace: &str, name: &str) -> Result<Option<Database>> {
        match self.reference(namespace, name).await? {
            Some(id) => self.open_database(&id).await.map(Some),
            None => Ok(None),
        }
    }

    // === Key Management (AccountSession Context) ===

    /// Add a new private key to this account's keyring.
    ///
    /// Generates a new Ed25519 keypair. Registered sessions encrypt it in the
    /// native complete bundle, including for empty-password accounts. On
    /// managed storage the public description is written after private custody.
    /// Caller-held sessions update only their in-memory bundle.
    ///
    /// # Arguments
    /// * `display_name` - Optional display name for the key
    ///
    /// # Returns
    /// The key ID (public key string)
    pub async fn add_private_key(&mut self, display_name: Option<&str>) -> Result<PublicKey> {
        self.import_private_key(crate::auth::crypto::generate_keypair().0, display_name)
            .await
    }

    /// Add exactly one caller-supplied key to this local bundle. Duplicate keys
    /// fail without replacing metadata. This neither enrolls an Identity member
    /// nor creates target mappings; database Auth remains independent of custody.
    /// Caller-held sessions still require explicit external persistence.
    /// If the description committed but sync reconciliation failed, returns
    /// [`AccountError::LocalStateSyncPending`]. If the working state or session
    /// refresh is incomplete, [`AccountError::KeyMetadataIncomplete`] reports
    /// the held key ID. In either case, log in again to load the key; do not
    /// re-import it.
    pub async fn import_private_key(
        &mut self,
        private_key: crate::auth::crypto::PrivateKey,
        display_name: Option<&str>,
    ) -> Result<PublicKey> {
        let public_key = private_key.public_key();
        let metadata = super::AccountKey {
            key_id: public_key.clone(),
            display_name: display_name.map(str::to_owned),
            created_at: self.instance.clock().now_secs(),
            last_used: None,
            is_default: false,
            database_sigkeys: HashMap::new(),
        };
        // Caller-held keys remain in memory. No wrapping password or durable
        // credential record is required for explicit signer sessions.
        if let Some(state) = &self.caller_state {
            let mut state = state.lock().await;
            self.key_manager.import_key(private_key, metadata.clone())?;
            state.keys.insert(public_key.to_string(), metadata);
            return Ok(public_key);
        }
        let incomplete = |source| {
            Error::from(AccountError::KeyMetadataIncomplete {
                key_id: public_key.to_string(),
                source: Box::new(source),
            })
        };
        let revision = self.mapping_view.revision();
        let result = self
            .persist_local_state(|state| {
                let storage = state
                    .credentials
                    .as_ref()
                    .ok_or(AccountError::InvalidLocalState)?;
                // Merge against the observed complete bundle, not a stale key list:
                // concurrent key additions must not overwrite one another.
                let mut credentials = self.key_manager.unlock_storage(storage)?;
                credentials.add_key(private_key.clone())?;
                state.credentials = Some(credentials.storage()?);
                // Another login may already use this key. Importing custody
                // must not replace its description or remove its mappings.
                state
                    .keys
                    .entry(public_key.to_string())
                    .or_insert_with(|| metadata.clone());
                Ok(())
            })
            .await;
        let state = match result {
            Err(error) => {
                Box::pin(super::local_state::recover_key_description(
                    &self.instance,
                    self.scope()?,
                    &metadata,
                    error,
                ))
                .await
            }
            result => result,
        }
        .map_err(|error| match &error {
            Error::Account(account)
                if matches!(
                    account.as_ref(),
                    AccountError::LocalStatePartiallyUpdated { .. }
                ) =>
            {
                incomplete(error)
            }
            _ => error,
        })?;
        // Custody is now known durable. Neither publication nor installing
        // the manager may turn this into an apparent pre-persistence failure.
        self.publish_local_state(revision, &state)
            .await
            .map_err(incomplete)?;
        self.key_manager = (|| {
            let credentials = self.key_manager.unlock_storage(
                state
                    .credentials
                    .as_ref()
                    .ok_or(AccountError::InvalidLocalState)?,
            )?;
            let login_key = &self
                .account_info
                .as_ref()
                .ok_or(AccountError::InvalidLocalState)?
                .credentials
                .root_key_id;
            AccountKeyManager::from_state(credentials, &state, login_key)
        })()
        .map_err(incomplete)?;

        Ok(public_key)
    }

    /// Restore a missing public description for one key held by this managed login.
    ///
    /// After a partial import, log in again to load the persisted private bundle.
    /// The key must still be in that bundle and the login must currently have
    /// Account Write permission. An existing description is left unchanged,
    /// including its label. This does not rewrite the bundle, create a mapping,
    /// or grant access to any database.
    pub async fn repair_key_metadata(
        &mut self,
        key_id: &PublicKey,
        display_name: Option<&str>,
    ) -> Result<()> {
        match &self.scope {
            Some(scope) if scope.managed_database(&self.instance).await?.is_some() => {}
            _ => {
                return Err(AccountError::LocalStateUnavailable {
                    reason: "key metadata repair requires a managed login".to_owned(),
                }
                .into());
            }
        }
        // The working-set delegation cannot elevate Account permissions. Use the
        // direct Account handle for the live check, including on no-op repairs.
        if !self
            .account
            .database()
            .current_permission()
            .await?
            .can_write()
        {
            return Err(AccountError::InsufficientPermissions.into());
        }
        if self.key_manager.get_signing_key(key_id).is_none() {
            return Err(AccountError::KeyNotFound {
                key_id: key_id.to_string(),
            }
            .into());
        }
        let created_at = self.instance.clock().now_secs();
        let state = self
            .update_local_state(|state| {
                let storage = state
                    .credentials
                    .as_ref()
                    .ok_or(AccountError::InvalidLocalState)?;
                let credentials = self.key_manager.unlock_storage(storage)?;
                if credentials.get_signer(key_id).is_none() {
                    return Err(AccountError::KeyNotFound {
                        key_id: key_id.to_string(),
                    }
                    .into());
                }
                state
                    .keys
                    .entry(key_id.to_string())
                    .or_insert_with(|| super::AccountKey {
                        key_id: key_id.clone(),
                        display_name: display_name.map(str::to_owned),
                        created_at,
                        last_used: None,
                        is_default: false,
                        database_sigkeys: HashMap::new(),
                    });
                Ok(())
            })
            .await?;
        self.install_key_metadata(&state, key_id)
    }

    /// List all key IDs owned by this account.
    ///
    /// Keys are sorted by creation timestamp (oldest first), then public key ID
    /// for ties. Use [`Self::get_default_key`] for the explicit default.
    ///
    /// # Returns
    /// Vector of PublicKeys sorted by creation time
    pub fn list_keys(&self) -> Result<Vec<PublicKey>> {
        Ok(self.key_manager.list_key_ids())
    }

    /// Get the default key.
    ///
    /// Returns the key marked as is_default=true, or falls back to the oldest key
    /// by creation timestamp if no default is explicitly set.
    ///
    /// # Returns
    /// The PublicKey of the default key
    ///
    /// # Errors
    /// Returns an error if no keys exist
    pub fn get_default_key(&self) -> Result<PublicKey> {
        self.key_manager
            .get_default_key_id()
            .ok_or_else(|| Error::from(InstanceError::AuthenticationRequired))
    }

    /// Get the display name set for a key.
    ///
    /// Display names are caller-supplied human-readable labels passed to
    /// `add_private_key`. They have no cryptographic significance and are
    /// not unique across keys. Returns `None` if the account does not hold a
    /// key with this pubkey, or if it was added without a display name.
    ///
    /// # Arguments
    /// * `key_id` - Public key of a key held by this account
    pub fn key_display_name(&self, key_id: &PublicKey) -> Option<&str> {
        self.key_manager
            .get_key_metadata(key_id)
            .and_then(|metadata| metadata.display_name.as_deref())
    }

    /// Find account-held keys whose display name matches `name`.
    ///
    /// Display names are not unique, so this returns every key whose
    /// `display_name` exactly matches the provided string. Keys without a
    /// display name are never returned. Returns an empty `Vec` when there
    /// are no matches.
    ///
    /// # Arguments
    /// * `name` - Exact display name to match
    pub fn find_keys_by_display_name(&self, name: &str) -> Vec<PublicKey> {
        self.key_manager
            .list_key_ids()
            .into_iter()
            .filter(|key_id| {
                self.key_manager
                    .get_key_metadata(key_id)
                    .and_then(|metadata| metadata.display_name.as_deref())
                    == Some(name)
            })
            .collect()
    }

    /// Get a signing key by its ID.
    ///
    /// Hands out key material from this session's unlocked key manager. Callers
    /// that sign on the account's behalf need it — signing a sync request as the
    /// key whose access they are claiming, for example.
    ///
    /// # Arguments
    /// * `key_id` - The public key identifier
    ///
    /// # Returns
    /// The PrivateKey if found
    pub fn get_signing_key(&self, key_id: &PublicKey) -> Result<crate::auth::crypto::PrivateKey> {
        self.key_manager
            .get_signing_key(key_id)
            .cloned()
            .ok_or_else(|| {
                AccountError::KeyNotFound {
                    key_id: key_id.to_string(),
                }
                .into()
            })
    }

    // === Bootstrap Request Management (AccountSession Context) ===

    /// Get all pending bootstrap requests from the sync system.
    ///
    /// This is a convenience method that requires the Instance's Sync to be initialized.
    ///
    /// # Arguments
    /// * `sync` - Reference to the Instance's Sync object
    ///
    /// # Returns
    /// A vector of (request_id, bootstrap_request) pairs for pending requests
    pub async fn pending_bootstrap_requests(
        &self,
        sync: &Sync,
    ) -> Result<Vec<(String, BootstrapRequest)>> {
        sync.pending_bootstrap_requests().await
    }

    /// Approve a bootstrap request and add the requesting key to the target database.
    ///
    /// The approving key must have current Admin permission on the target database.
    /// Creating a grant also requires authority at least as high as the requested
    /// permission and priority; lower priority numbers have higher authority.
    ///
    /// # Arguments
    /// * `sync` - Mutable reference to the Instance's Sync object
    /// * `request_id` - The unique identifier of the request to approve
    /// * `approving_key_id` - The ID of this account's key to use for approval (must have Admin permission)
    ///
    /// # Returns
    /// Result indicating success or failure of the approval operation
    ///
    /// # Errors
    /// - Returns an error if the account doesn't own the specified approving key
    /// - Returns an error if the approving key doesn't have Admin permission on the target database
    /// - Returns an error if the request doesn't exist or was rejected
    /// - Reduced, removed or uncertain authority needs a fresh explicit grant
    /// - Returns an error if the key addition to the database fails
    pub async fn approve_bootstrap_request(
        &self,
        sync: &Sync,
        request_id: &str,
        approving_key_id: &PublicKey,
    ) -> Result<()> {
        // Get the signing key from the key manager
        let signing_key = self
            .key_manager
            .get_signing_key(approving_key_id)
            .ok_or_else(|| super::errors::AccountError::KeyNotFound {
                key_id: approving_key_id.to_string(),
            })?;

        // Delegate to Sync layer with the account-provided key
        // The Sync layer will validate permissions when committing the transaction
        let key = DatabaseKey::new(signing_key.clone());
        sync.approve_bootstrap_request_with_key(request_id, &key)
            .await?;

        Ok(())
    }

    /// Reject a bootstrap request.
    ///
    /// This method marks the request as rejected. The requesting device will not
    /// be granted access to the target database. Requires Admin permission on the
    /// target database to prevent unauthorized accounts from disrupting the bootstrap protocol.
    ///
    /// # Arguments
    /// * `sync` - Mutable reference to the Instance's Sync object
    /// * `request_id` - The unique identifier of the request to reject
    /// * `rejecting_key_id` - The ID of this account's key (for permission validation and audit trail)
    ///
    /// # Returns
    /// Result indicating success or failure of the rejection operation
    ///
    /// # Errors
    /// - Returns an error if the account doesn't own the specified rejecting key
    /// - Returns an error if the request doesn't exist or was approved
    /// - Returns an error if the rejecting key lacks Admin permission on the target database
    pub async fn reject_bootstrap_request(
        &self,
        sync: &Sync,
        request_id: &str,
        rejecting_key_id: &PublicKey,
    ) -> Result<()> {
        // Get the signing key from the key manager
        let signing_key = self
            .key_manager
            .get_signing_key(rejecting_key_id)
            .ok_or_else(|| super::errors::AccountError::KeyNotFound {
                key_id: rejecting_key_id.to_string(),
            })?;

        // Delegate to Sync layer with the account-provided key
        // The Sync layer will validate Admin permission on the target database
        let key = DatabaseKey::new(signing_key.clone());
        sync.reject_bootstrap_request_with_key(request_id, &key)
            .await?;

        Ok(())
    }

    /// Request access to a database from a peer (bootstrap sync).
    ///
    /// This convenience method initiates a bootstrap sync request to access a database
    /// that this account doesn't have locally yet. The account's key will be sent to the peer
    /// to request the specified permission level.
    ///
    /// This is useful for multi-device scenarios where an account wants to access their
    /// existing database from a new device, or when requesting access to a database
    /// shared by another account.
    ///
    /// On a successful (already-authorized) request the database is synced and its
    /// SigKey mapping is recorded, so [`open_database`](Self::open_database) works
    /// immediately — no separate [`track_database`](Self::track_database) call is
    /// needed just to open it. The supplied `sync_settings` are recorded with
    /// the database, including when a pending request is retried after approval.
    ///
    /// When approval is still pending the request returns
    /// [`SyncError::BootstrapPending`] without changing Account mappings or
    /// preferences. Supply the arguments again when retrying after approval.
    /// Existing legacy mappings are preserved rather than deleted.
    ///
    /// # Arguments
    /// * `sync` - Reference to the Instance's Sync object
    /// * `ticket` - A ticket containing the database ID and address hints
    /// * `key_id` - The ID of this account's key to use for the request
    /// * `requested_permission` - The permission level being requested
    /// * `sync_settings` - This account's durable synchronization preferences for
    ///   the database once its access mapping is recorded
    /// * `metadata` - Optional free-form context for the approver to inspect on
    ///   the stored bootstrap request when deciding whether to grant access
    ///
    /// # Returns
    /// Result indicating success or failure of the bootstrap request
    ///
    /// # Errors
    /// - Returns an error if the account doesn't own the specified key
    /// - Returns an error if all addresses in the ticket fail
    /// - Returns an error if the bootstrap sync fails
    ///
    /// # Example
    /// ```rust,ignore
    /// // Request write access to a shared database
    /// let user_key_id = account.get_default_key()?;
    /// let ticket: DatabaseTicket = "eidetica:?db=bafyr4i...&pr=http:192.168.1.1:8080".parse()?;
    /// account.request_database_access(
    ///     &sync,
    ///     &ticket,
    ///     &user_key_id,
    ///     Permission::Write(5),
    ///     SyncSettings::on_commit(),
    ///     None,
    /// ).await?;
    ///
    /// // On success (not BootstrapPending), the database can be opened
    /// let database = account.open_database(ticket.database_id()).await?;
    /// ```
    pub async fn request_database_access(
        &mut self,
        sync: &Sync,
        ticket: &DatabaseTicket,
        key_id: &PublicKey,
        requested_permission: Permission,
        sync_settings: SyncSettings,
        metadata: Option<Doc>,
    ) -> Result<()> {
        // The request is signed with this key, so the peer can tell an actual
        // key holder from someone naming a key they don't have.
        let signing_key = self
            .key_manager
            .get_signing_key(key_id)
            .ok_or_else(|| super::errors::AccountError::KeyNotFound {
                key_id: key_id.to_string(),
            })?
            .clone();

        let key_name = key_id.to_string();
        let database_id = ticket.database_id().clone();
        let original = self.tracked_database(&database_id).await?;

        let result = sync
            .bootstrap_with_ticket(
                ticket,
                &signing_key,
                &key_name,
                requested_permission,
                metadata,
            )
            .await;

        self.record_database_access_with_expected(
            &database_id,
            key_id,
            sync_settings,
            result,
            Some(original),
        )
        .await
    }

    /// Pull a database through an existing one-hop delegation to `agent`.
    ///
    /// Requires a connected service, a known peer identity and Verified agent
    /// history on both machines. The ticket selects the database; validate its
    /// root against the application reference before calling. No access request,
    /// Account mapping or sync preference is created. Repeat for every refresh.
    ///
    /// Read the returned handle with [`Database::new_transaction_at`] using the
    /// returned serving snapshot, not an arbitrary local frontier. The handle
    /// carries a scoped read identity but no transaction signing key.
    #[cfg(all(unix, feature = "service"))]
    pub async fn passive_read(
        &self,
        ticket: &DatabaseTicket,
        expected_peer: &PublicKey,
        agent: &ID,
        key_id: &PublicKey,
    ) -> Result<(Database, crate::Snapshot)> {
        let connection = self
            .instance
            .remote_connection()
            .ok_or(SyncError::SyncNotEnabled)?;
        let key = self.get_signing_key(key_id)?;
        let snapshot = connection
            .passive_read(ticket, expected_peer, agent, &key, &self.instance)
            .await?;
        let database = Database::open_remote(
            &self.instance,
            connection.with_signer(key),
            ticket.database_id(),
            crate::sync::passive::identity(agent, key_id),
        )
        .await?;
        Ok((database, snapshot))
    }

    /// Join a database from a ticket and open it.
    ///
    /// An embedded instance bootstraps through its own [`Sync`], which must
    /// be enabled.
    /// A connected instance asks the daemon to do it: the daemon chooses the
    /// route and owns the network exchange, while `key_id`'s private key
    /// stays in this process and signs only the peer-bound request proof. The
    /// call waits until the peer answers.
    ///
    /// A ticket locates a database; it does not grant access. The peer decides
    /// whether `key_id` may have `requested_permission`, exactly as for
    /// [`request_database_access`](Self::request_database_access), whose
    /// mapping and preference semantics this shares:
    ///
    /// - When access is granted, the database is synced, `key_id`'s SigKey
    ///   mapping and `sync_settings` are recorded, and the opened database is
    ///   returned.
    /// - When approval is pending, this returns [`SyncError::BootstrapPending`]
    ///   without changing Account mappings or preferences. Call `join` again with
    ///   the same arguments once the request is approved.
    /// - A rejected request returns [`SyncError::BootstrapRejected`] and
    ///   records nothing.
    ///
    /// Success is point-in-time usability of the verified supplied closure,
    /// not global catch-up. Identical completed settings are not written again;
    /// preferences changed during the network wait are preserved.
    /// Dropping the future, disconnecting, or an error may leave peer requests,
    /// replicated entries, routing or a persisted local account record without its ack.
    /// Retry explicitly; nothing automatically resumes a join after restart.
    /// Acquisition of a held database that the requesting key cannot read
    /// remains refused. Bootstrap attempts to fetch and verify bounded
    /// delegated history from the same peer, using the requesting key when
    /// embedded and the daemon's device key when connected. If required proof
    /// remains unavailable, the transfer is incomplete. This does not resolve
    /// conflicting authority or guarantee recovery after interruption.
    /// Joining grants user-key access, not device enrollment. Later daemon
    /// replication uses its device key and needs separate authorization (or a
    /// global grant); this call does not promise ongoing private replication.
    ///
    /// # Arguments
    /// * `ticket` - Database ID and address hints
    /// * `key_id` - This user's key to request access for
    /// * `requested_permission` - The permission level being requested
    /// * `sync_settings` - This user's replication preference for the database
    /// * `metadata` - Optional context for the approver
    ///
    /// # Errors
    /// - [`AccountError::KeyNotFound`] if this user does not hold `key_id`
    /// - [`SyncError::SyncNotEnabled`] on an embedded instance without sync
    /// - [`SyncError::BootstrapPending`] or [`SyncError::BootstrapRejected`]
    ///   as described above
    /// - Any network or sync error if no ticket address answered
    ///
    /// # Example
    /// ```rust,ignore
    /// let key_id = user.get_default_key()?;
    /// let database = user
    ///     .join(&ticket, &key_id, Permission::Write(10), SyncSettings::on_commit(), None)
    ///     .await?;
    /// ```
    pub async fn join(
        &mut self,
        ticket: &DatabaseTicket,
        key_id: &PublicKey,
        requested_permission: Permission,
        sync_settings: SyncSettings,
        metadata: Option<Doc>,
    ) -> Result<Database> {
        let database_id = ticket.database_id().clone();
        let original = self.tracked_database(&database_id).await?;
        let result = self
            .bootstrap_access(ticket, key_id, requested_permission, metadata, false)
            .await;
        self.record_database_access_if_unchanged(
            &database_id,
            key_id,
            sync_settings,
            result,
            original,
        )
        .await?;
        self.open_joined_database(&database_id, key_id, requested_permission)
            .await
    }

    // Network phase shared by generic joins and Identity membership registration.
    // Keeping it separate preserves request state after a successful peer exchange
    // even if a later local mapping/activation write fails.
    async fn bootstrap_access(
        &self,
        ticket: &DatabaseTicket,
        key_id: &PublicKey,
        requested_permission: Permission,
        metadata: Option<Doc>,
        require_direct_key: bool,
    ) -> Result<()> {
        let signing_key = self.get_signing_key(key_id)?;
        #[cfg(all(unix, feature = "service"))]
        if let Some(connection) = self.instance.remote_connection() {
            return connection
                .bootstrap_ticket(
                    ticket,
                    &signing_key,
                    &key_id.to_string(),
                    requested_permission,
                    metadata,
                    self.instance.clock().now_millis(),
                    require_direct_key,
                )
                .await;
        }
        let sync = self.instance.sync().ok_or(SyncError::SyncNotEnabled)?;
        if require_direct_key {
            sync.request_membership_with_ticket(
                ticket,
                &signing_key,
                &key_id.to_string(),
                requested_permission,
                metadata,
            )
            .await
        } else {
            sync.bootstrap_with_ticket(
                ticket,
                &signing_key,
                &key_id.to_string(),
                requested_permission,
                metadata,
            )
            .await
        }
    }

    async fn open_joined_database(
        &self,
        database_id: &ID,
        key_id: &PublicKey,
        requested_permission: Permission,
    ) -> Result<Database> {
        let database = self.open_database_with_key(database_id, key_id).await?;
        if database.current_permission().await? < requested_permission {
            return Err(SyncError::PermissionDenied(
                "requested permission is no longer available at join completion".to_string(),
            )
            .into());
        }
        Ok(database)
    }

    /// Record the Account-layer SigKey mapping for a bootstrap whose network phase
    /// has already completed, given the [`Result`] returned by
    /// [`Sync::bootstrap_with_ticket`](crate::sync::Sync::bootstrap_with_ticket).
    ///
    /// [`request_database_access`](Self::request_database_access) is the usual
    /// entry point and performs the network bootstrap for you. This split-out
    /// method exists for callers that hold a coarse lock around the `AccountSession` (e.g.
    /// a daemon's per-session lock): they can run the network round-trip without
    /// the lock held and re-acquire it only for this cheap, local mapping write,
    /// so a slow or hung peer never blocks the rest of the session. The mapping
    /// semantics are identical to `request_database_access`. The split form
    /// treats supplied preferences as current explicit intent; use
    /// [`record_database_access_if_unchanged`](Self::record_database_access_if_unchanged)
    /// to preserve a tracked row changed during the network wait.
    ///
    /// The `bootstrap_result` is consumed and its outcome re-raised unchanged so
    /// callers can react to [`SyncError::BootstrapPending`] et al.
    pub async fn record_database_access(
        &mut self,
        database_id: &ID,
        key_id: &PublicKey,
        sync_settings: SyncSettings,
        bootstrap_result: Result<()>,
    ) -> Result<()> {
        self.record_database_access_with_expected(
            database_id,
            key_id,
            sync_settings,
            bootstrap_result,
            None,
        )
        .await
    }

    /// Record a completed bootstrap without replacing tracked preferences changed
    /// since the caller observed `original` before its network wait.
    ///
    /// Like [`record_database_access`](Self::record_database_access), this reports
    /// Pending, Rejected and network errors without writing Account metadata.
    /// After successful access, SigKey mapping repair still proceeds; the tracked
    /// row is only updated if it still equals `original`. This is an observed-state
    /// check, not distributed compare-and-set. Local persistence errors remain
    /// errors even when the network grant or local record replacement already succeeded.
    pub async fn record_database_access_if_unchanged(
        &mut self,
        database_id: &ID,
        key_id: &PublicKey,
        sync_settings: SyncSettings,
        bootstrap_result: Result<()>,
        original: Option<TrackedDatabase>,
    ) -> Result<()> {
        self.record_database_access_with_expected(
            database_id,
            key_id,
            sync_settings,
            bootstrap_result,
            Some(original),
        )
        .await
    }

    async fn record_database_access_with_expected(
        &mut self,
        database_id: &ID,
        key_id: &PublicKey,
        sync_settings: SyncSettings,
        bootstrap_result: Result<()>,
        original: Option<Option<TrackedDatabase>>,
    ) -> Result<()> {
        // Pending, Rejected and failures do not create or delete AccountSession state.
        bootstrap_result?;
        self.track_database_with_expected(database_id.clone(), key_id, sync_settings, original)
            .await
    }

    // === Tracked Databases ===

    /// Read this account's local tracked state for one database.
    ///
    /// Returns `Ok(None)` only when the tracking row is absent. Authorization,
    /// storage read and decoding failures are returned unchanged, not treated as
    /// an untracked database or a disabled sync preference.
    ///
    /// Reads native per-login state, the managed Instance-local Account state
    /// database, or caller-held session state. This also refreshes the session's
    /// synchronous mapping view. Does not open the target database, track/join it, or
    /// change keys or sync settings. The returned settings are this account's
    /// local preference, not combined sync state or proof of target access.
    pub async fn tracked_database(&self, database_id: &ID) -> Result<Option<TrackedDatabase>> {
        Ok(self
            .read_local_state()
            .await?
            .databases
            .get(&database_id.to_string())
            .cloned())
    }

    /// Track a database, adding it to this account's list with auto-discovery of SigKeys.
    ///
    /// This method adds an existing database to your tracked list, or updates it if
    /// already tracked (upsert behavior).
    ///
    /// When tracking:
    /// 1. Uses Database::find_sigkeys() to discover which SigKey the account can use
    /// 2. Automatically selects the SigKey with highest permission
    /// 3. Stores the key mapping and sync settings
    ///
    /// The sync_settings indicate your sync preferences, but do not automatically
    /// configure sync. Use the Sync module's peer and tree methods to set up actual
    /// sync relationships.
    ///
    /// # Arguments
    /// * `database_id` - ID of the database to track
    /// * `key_id` - Which account key to use for this database
    /// * `sync_settings` - Sync preferences for this database
    ///
    /// # Returns
    /// Result indicating success or failure
    ///
    /// # Errors
    /// - Returns `NoSigKeyFound` if no SigKey can be found for the specified key
    /// - Returns `KeyNotFound` if the specified key_id doesn't exist
    /// - Returns `InvalidSyncInterval` if the explicit interval is zero
    pub async fn track_database(
        &mut self,
        database_id: impl Into<ID>,
        key_id: &PublicKey,
        sync_settings: SyncSettings,
    ) -> Result<()> {
        self.track_database_with_expected(database_id.into(), key_id, sync_settings, None)
            .await
    }

    async fn track_database_with_expected(
        &mut self,
        database_id: ID,
        key_id: &PublicKey,
        sync_settings: SyncSettings,
        original: Option<Option<TrackedDatabase>>,
    ) -> Result<()> {
        let tracked = TrackedDatabase {
            database_id,
            key_id: key_id.clone(),
            sync_settings,
        };
        if self.key_manager.get_signing_key(key_id).is_none() {
            return Err(AccountError::KeyNotFound {
                key_id: key_id.to_string(),
            }
            .into());
        }
        // Discovery can read delegated databases, so do it before holding the
        // AccountSession write lock. Even an unchanged tracked key needs a valid identity.
        let available = Database::find_sigkeys(&self.instance, &tracked.database_id, key_id).await;
        #[cfg(all(unix, feature = "service"))]
        let available = match available {
            Err(original) if self.instance.remote_connection().is_some() => {
                // The default socket login may not be able to read a database
                // whose Auth admits the selected key. Prove that key and apply
                // the normal per-tree read gate, without changing the login.
                // Keep the additional wire futures out of the embedded
                // bootstrap/registration state machine's inline storage.
                Box::pin(async {
                    let signer = self.acting_as(key_id, None)?;
                    let database = signer
                        .open_database(&self.instance, &tracked.database_id)
                        .await?;
                    let auth = database.live_auth_settings().await?;
                    Ok::<_, Error>(auth.find_all_sigkeys_for_pubkey(key_id))
                })
                .await
                .or(Err(original))
            }
            result => result,
        };
        let available = available?;
        let (sigkey, _) = available
            .first()
            .ok_or_else(|| AccountError::NoSigKeyFound {
                key_id: key_id.to_string(),
                database_id: tracked.database_id.clone(),
            })?;
        SyncSettings::validate_interval(tracked.sync_settings.interval_seconds)?;
        let result = self
            .update_local_state(|state| {
                Self::map_key_in_state(state, key_id, &tracked.database_id, sigkey.clone())?;
                let key = tracked.database_id.to_string();
                let existing = state.databases.get(&key).cloned();
                // Preserve choices changed by another session while bootstrap waited.
                if original.as_ref().is_none_or(|before| *before == existing) {
                    state.databases.insert(key, tracked.clone());
                }
                Ok(())
            })
            .await;
        // A lost acknowledgement is not rollback: reconcile from persisted
        // local bytes before reporting the original persistence outcome.
        let refreshed = self.refresh_key_metadata(key_id).await;
        result.and(refreshed)?;
        self.refresh_local_sync().await?;
        Ok(())
    }

    /// List all tracked databases.
    ///
    /// Returns all databases this account has added to their tracked list.
    ///
    /// # Returns
    /// Vector of TrackedDatabase entries
    pub async fn databases(&self) -> Result<Vec<TrackedDatabase>> {
        Ok(self
            .read_local_state()
            .await?
            .databases
            .into_values()
            .collect())
    }

    /// Get a specific tracked database by ID.
    ///
    /// # Arguments
    /// * `database_id` - The ID of the database
    ///
    /// # Returns
    /// The TrackedDatabase if it's in the account's tracked list
    ///
    /// # Errors
    /// Returns `DatabaseNotTracked` if the database is not in the account's list
    pub async fn database(&self, database_id: &ID) -> Result<TrackedDatabase> {
        self.tracked_database(database_id).await?.ok_or_else(|| {
            AccountError::DatabaseNotTracked {
                database_id: database_id.clone(),
            }
            .into()
        })
    }

    /// Check whether this account has sync enabled for a tracked database.
    ///
    /// Returns this account's own preference, not the host's combined state.
    /// A `false` result means this account is not personally sharing the database;
    /// another account on the same instance may still have sync enabled for it.
    ///
    /// Returns `Ok(false)` for databases not tracked by this account.
    pub async fn is_sync_enabled(&self, database_id: &ID) -> Result<bool> {
        Ok(self
            .tracked_database(database_id)
            .await?
            .is_some_and(|tracked| tracked.sync_settings.sync_enabled))
    }

    /// Update this account's sync preferences for an already tracked database.
    ///
    /// Requires the recorded key/mapping to still authorize reading the database.
    /// Does not discover or repair mappings, track a new database, or change
    /// additional sync properties. Native local compare/exchange preserves other
    /// sessions' edits and triggers ordinary sync reconciliation; this is not
    /// global runtime control or distributed CAS. Caller-held sessions only
    /// update their session-local state, without enabling background sync.
    /// A failed acknowledgement is not proof of rollback; reload before retrying.
    /// An explicit interval must be greater than zero, even when sync is disabled.
    pub async fn set_sync_preferences(
        &mut self,
        database_id: &ID,
        enabled: bool,
        on_commit: bool,
        interval_seconds: Option<u64>,
    ) -> Result<()> {
        let tracked = self.database(database_id).await?;
        let database = self
            .open_database_with_key(database_id, &tracked.key_id)
            .await?;
        if database.current_permission().await? < Permission::Read {
            return Err(AccountError::InsufficientPermissions.into());
        }
        SyncSettings::validate_interval(interval_seconds)?;
        self.update_local_state(|state| {
            let current = state
                .databases
                .get_mut(&database_id.to_string())
                .ok_or_else(|| AccountError::DatabaseNotTracked {
                    database_id: database_id.clone(),
                })?;
            // Do not apply a preference edit to a mapping replaced while the
            // recorded key's live authority was being checked.
            if current.key_id != tracked.key_id {
                return Err(AccountError::InsufficientPermissions.into());
            }
            current.sync_settings.sync_enabled = enabled;
            current.sync_settings.sync_on_commit = on_commit;
            current.sync_settings.interval_seconds = interval_seconds;
            Ok(())
        })
        .await?;
        self.refresh_local_sync().await?;
        Ok(())
    }

    /// Stop tracking a database.
    ///
    /// This removes the database from the account's tracked list.
    /// It does not delete the database itself, remove key mappings, or delete any data.
    ///
    /// # Arguments
    /// * `database_id` - The ID of the database to stop tracking
    ///
    /// # Errors
    /// Returns `DatabaseNotTracked` if the database is not in the account's list
    /// and sync reconciliation succeeds. Retrying after a committed removal
    /// can repair sync policy even though the database is already untracked.
    pub async fn untrack_database(&mut self, database_id: &ID) -> Result<()> {
        let result = self
            .update_local_state(|state| {
                state
                    .databases
                    .remove(&database_id.to_string())
                    .ok_or_else(|| AccountError::DatabaseNotTracked {
                        database_id: database_id.clone(),
                    })?;
                Ok(())
            })
            .await;
        if result.is_ok()
            || matches!(&result, Err(Error::Account(error))
                if matches!(error.as_ref(), AccountError::DatabaseNotTracked { .. }))
        {
            self.refresh_local_sync().await?;
        }
        result.map(|_| ())
    }
}
