//! Database module provides functionality for managing collections of related entries.
//!
//! A `Database` represents a hierarchical structure of entries, like a traditional database
//! or a branch in a version control system. Each database has a root entry and maintains
//! the history and relationships between entries. Database holds a weak reference to its
//! parent Instance, accessing storage and coordination services through that handle.

use std::{future::Future, sync::Arc};

use rand::{Rng, RngCore, distributions::Alphanumeric};
use serde_json;

#[cfg(all(unix, feature = "service"))]
use crate::instance::backend::RemoteBackend;
#[cfg(all(unix, feature = "service"))]
use crate::service::client::RemoteConnection;
use crate::{
    Error, Instance, Result, Snapshot, Transaction, WeakInstance,
    account::{AccountError, SyncSettings, TrackedDatabase},
    auth::{
        crypto::{PrivateKey, PublicKey},
        errors::AuthError,
        settings::AuthSettings,
        types::{AuthKey, Permission, SigKey},
        validation::AuthValidator,
    },
    backend::VerificationStatus,
    constants::{ROOT, SETTINGS},
    crdt::{CRDT, Codec, Doc},
    entry::{Entry, ID},
    instance::{WriteCallback, WriteSource, backend::Backend, errors::InstanceError},
    store::{SettingsStore, Store},
    sync::DatabaseTicket,
};

pub(crate) mod store_tips;
#[cfg(test)]
mod store_tips_tests;
#[cfg(test)]
mod tests;
mod validation;

pub use store_tips::VerifiedStoreTip;
use validation::ParentSettings;

tokio::task_local! {
    /// Set while a `verify()`/validation pass is on the call stack.
    ///
    /// Verification reads the database (delegation resolution opens trees,
    /// reads settings → tips), and the access-time auto-verify hook in
    /// [`Database::snapshot`] would otherwise re-enter verification
    /// unboundedly. While this is set, the hook is suppressed and reads
    /// return raw (still `Failed`-filtered) tips.
    static IN_VERIFY: bool;
}

fn auto_verify_suppressed() -> bool {
    IN_VERIFY.try_with(|v| *v).unwrap_or(false)
}

/// Outcome of reconstructing the `_settings` state an entry pins.
///
/// An entry records, in its signed metadata, the `_settings` tips its
/// signature must be validated against. We can only verify it if this node
/// holds that full pinned `_settings` ancestor set.
enum PinnedSettings {
    /// The pinned `_settings` set is fully present; here is its auth config.
    Complete(AuthSettings),
    /// The pin contradicts the authenticated main-parent history.
    Invalid,
    /// This node does not yet hold the full pinned `_settings` set, so the
    /// entry cannot be verified yet (it stays `Unverified`).
    Incomplete,
}

/// Reconstruct a settings document from a complete, root-first sequence of
/// `_settings` entries. This is shared by ordinary historical validation and
/// delegated snapshot resolution so both paths classify missing history and
/// deserialize settings identically.
pub(crate) fn fold_settings_entries(entries: &[Entry]) -> Result<AuthSettings> {
    let mut settings_doc = Doc::default();
    for entry in entries {
        if let Ok(data) = entry.data(SETTINGS) {
            let part = Doc::decode(data)?;
            settings_doc = settings_doc.merge(&part)?;
        }
    }
    Ok(match settings_doc.get("auth") {
        Some(crate::crdt::doc::Value::Doc(auth_doc)) => auth_doc.clone().into(),
        _ => AuthSettings::new(),
    })
}

/// Summary of a [`Database::verify`] pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifyReport {
    /// Entries promoted `Unverified` → `Verified` this pass.
    pub verified: usize,
    /// Entries marked `Unverified` → `Failed` (definitively bad) this pass.
    pub failed: usize,
    /// Entries left `Unverified` (main/settings ancestry or locally Verified
    /// delegated proof is not yet available).
    pub still_unverified: usize,
    /// Delegated database replicas that must be completed before verification
    /// can continue. Multiple blocked entries that name the same database are
    /// coalesced, as are duplicate missing entry IDs.
    pub dependencies: Vec<VerificationDependency>,
}

/// A delegated database replica needed by an unverified entry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerificationDependency {
    /// Root ID of the delegated database.
    pub database_id: ID,
    /// First known missing entries in that database's history.
    pub missing: Vec<ID>,
}

/// A signing key bound to its identity in a database's auth settings.
///
/// Pairs the cryptographic signing key with information about how to look up
/// permissions in the database's auth configuration. The identity determines
/// which entry in `_settings.auth` this key maps to.
#[derive(Clone, Debug)]
pub struct DatabaseKey {
    signing_key: Box<PrivateKey>,
    identity: SigKey,
}

impl DatabaseKey {
    /// Identity = pubkey derived from signing key. Most common case.
    pub fn new(signing_key: PrivateKey) -> Self {
        let pubkey = signing_key.public_key();
        Self {
            signing_key: Box::new(signing_key),
            identity: SigKey::from_pubkey(&pubkey),
        }
    }

    /// Identity = explicit SigKey (name, global, delegation, etc.)
    pub fn with_identity(signing_key: PrivateKey, identity: SigKey) -> Self {
        Self {
            signing_key: Box::new(signing_key),
            identity,
        }
    }

    /// Identity = global permission with actual pubkey embedded for verification.
    pub fn global(signing_key: PrivateKey) -> Self {
        let pubkey = signing_key.public_key();
        Self {
            signing_key: Box::new(signing_key),
            identity: SigKey::global(&pubkey),
        }
    }

    /// Identity = key name lookup.
    pub fn with_name(signing_key: PrivateKey, name: impl Into<String>) -> Self {
        Self {
            signing_key: Box::new(signing_key),
            identity: SigKey::from_name(name),
        }
    }

    /// Get the signing key.
    pub fn signing_key(&self) -> &PrivateKey {
        &self.signing_key
    }

    /// Get the public key.
    pub fn public_key(&self) -> PublicKey {
        self.signing_key.public_key()
    }

    /// Get the identity used for auth settings lookup.
    pub fn identity(&self) -> &SigKey {
        &self.identity
    }

    /// Consume self and return the parts.
    pub fn into_parts(self) -> (PrivateKey, SigKey) {
        (*self.signing_key, self.identity)
    }
}

impl From<PrivateKey> for DatabaseKey {
    /// Convert a `PrivateKey` into a `DatabaseKey` with pubkey-derived identity.
    ///
    /// This is equivalent to [`DatabaseKey::new`] and covers the most common case
    /// where the key's identity in auth settings is its own public key.
    fn from(signing_key: PrivateKey) -> Self {
        Self::new(signing_key)
    }
}

/// Represents a collection of related entries, like a traditional database or a branch in a version control system.
///
/// Each `Database` is identified by the ID of its root `Entry` and manages the history of data
/// associated with that root. It interacts with the underlying storage through the Instance handle.
#[derive(Clone, Debug)]
pub struct Database {
    root: ID,
    instance: WeakInstance,
    /// Storage seam `Transaction`/`Store` reads flow through. On a local
    /// instance this is a clone of the instance's own [`Backend`] (forwarding
    /// to the backing engine); on a connected instance a per-handle
    /// [`RemoteBackend`] bound to this database's acting identity. Derived from
    /// `instance`/construction only — carrying it across
    /// `with_key`/`allow_unverified` (`..self`) rebuilds is correct.
    ops: Arc<dyn Backend>,
    /// Signing key bound to its auth identity for this database
    key: Option<DatabaseKey>,
    /// Private user context carried only by handles opened or created through
    /// an [`AccountSession`](crate::account::AccountSession) session. This owns caller-local sharing
    /// preferences; ordinary database handles remain context-free.
    local_account: Option<(String, ID)>,
    /// When `false` (default), reads expose only the maximal all-`Verified`
    /// prefix of the DAG (the "Verified frontier"). When `true`, reads also
    /// include `Unverified` entries. `Failed` entries are dropped regardless.
    /// Set via [`Database::allow_unverified`].
    allow_unverified: bool,
    /// Account-session partition within the backend's writer checkpoints.
    pub(crate) writer_scope: Option<uuid::Uuid>,
}

impl Database {
    pub(crate) fn from_parts(root: ID, instance: WeakInstance, ops: Arc<dyn Backend>) -> Self {
        Self {
            root,
            instance,
            ops,
            key: None,
            local_account: None,
            allow_unverified: false,
            writer_scope: None,
        }
    }

    /// Creates a new `Database` instance with a user-provided signing key.
    ///
    /// This constructor creates a new database using a signing key that's already in memory
    /// (e.g., from AccountKeyManager), without requiring the key to be stored in the backend.
    /// This is the preferred method for creating databases in an AccountSession context where keys
    /// are managed separately from the backend.
    ///
    /// The created database will use a `DatabaseKey` for all subsequent operations,
    /// meaning transactions will use the provided key directly rather than looking it up
    /// from backend storage.
    ///
    /// # Auth Bootstrapping
    ///
    /// When `initial_settings` contains `auth`, that configuration is used exactly:
    /// no creator grant is inserted. The actual signer must have active Admin authority
    /// in that Auth, with locally Verified proof for every configured delegation.
    /// A lower-priority administrator may initialize stronger owner grants at genesis;
    /// subsequent changes must satisfy the ordinary Auth priority rules.
    ///
    /// Without `auth`, the convenience default grants the signer `Admin(0)`.
    /// Pass a [`DatabaseKey`] to select an explicit name, global or delegation identity;
    /// a [`PrivateKey`] selects its own direct public key. The returned handle retains
    /// that exact signer and identity. Identity creation is separate and optional.
    ///
    /// # Arguments
    /// * `instance` - Instance handle for storage and coordination
    /// * `signing_key` - An unlocked private key or explicit [`DatabaseKey`] used for
    ///   genesis and subsequent operations. No backend/default signer is selected.
    /// * `initial_settings` - `Doc` CRDT containing the initial settings for the database.
    ///   Use `Doc::new()` for an empty settings document.
    ///
    /// # Returns
    /// A `Result` containing the new `Database` instance configured with a `DatabaseKey`.
    /// See [`Self::create_with_init`] for post-genesis error context.
    ///
    /// # Example
    /// ```rust,no_run
    /// # use eidetica::*;
    /// # use eidetica::backend::database::InMemory;
    /// # use eidetica::auth::crypto::generate_keypair;
    /// # use eidetica::crdt::Doc;
    /// # #[tokio::main]
    /// # async fn main() -> Result<()> {
    /// let instance = Instance::open_backend(Box::new(InMemory::new())).await?;
    /// let (signing_key, _public_key) = generate_keypair();
    ///
    /// let mut settings = Doc::new();
    /// settings.set("name", "my_database");
    ///
    /// // Create database with user-managed key (no backend storage needed)
    /// let database = Database::create(&instance, signing_key, settings).await?;
    ///
    /// // All transactions automatically use the provided key
    /// let tx = database.new_transaction().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn create(
        instance: &Instance,
        signing_key: impl Into<DatabaseKey>,
        initial_settings: Doc,
    ) -> Result<Self> {
        Self::create_with_init(instance, signing_key, initial_settings, async |_| Ok(())).await
    }

    /// Creates a new database with an initialization callback that runs inside
    /// the genesis transaction.
    ///
    /// This is the underlying constructor used by [`Self::create`] and by
    /// `AccountSession::new_database()` (the builder API). The callback receives the
    /// genesis transaction after `_settings` and `_root` have been staged but
    /// before commit, allowing additional subtrees — stores, initial doc data,
    /// records — to be written into the same entry that establishes the
    /// database root.
    ///
    /// All writes performed in the callback become part of the single genesis
    /// entry: one signed entry, one backend write, atomic. If the callback
    /// returns an error, the transaction is dropped without committing and no
    /// database is created.
    ///
    /// # Arguments
    /// * `instance` - Instance handle for storage and coordination
    /// * `signing_key` - Actual signer and optional explicit Auth identity, as in [`Self::create`]
    /// * `initial_settings` - Initial settings, including optional explicit Auth
    /// * `init` - Callback run against the genesis transaction before commit
    ///
    /// # Errors
    /// If genesis succeeds but connected session-key registration fails, returns
    /// [`Error::DatabaseCreation`] with the committed root and original cause.
    /// Failures before genesis succeeds are returned unchanged. This does not
    /// resolve an unknown commit outcome after transport loss.
    pub async fn create_with_init<F>(
        instance: &Instance,
        signing_key: impl Into<DatabaseKey>,
        initial_settings: Doc,
        init: F,
    ) -> Result<Self>
    where
        F: AsyncFnOnce(&Transaction) -> Result<()>,
    {
        let mut initial_settings = initial_settings;
        let (signing_key, mut identity) = signing_key.into().into_parts();
        let pubkey = signing_key.public_key();
        // Pin name-only hints to the actual signer, including on connected handles
        // whose login key may be unrelated. Never change the chosen authority path.
        if identity.hint().pubkey.is_none() {
            identity.hint_mut().pubkey = Some(pubkey.clone());
        }
        let key = DatabaseKey::with_identity(signing_key.clone(), identity.clone());

        // Only absent Auth opts into the convenience default. Explicit empty,
        // malformed or unauthorized Auth must fail native validation, not gain
        // a fallback creator grant. A tombstone is also explicit, not absence.
        if initial_settings.get("auth").is_none() && !initial_settings.is_tombstone("auth") {
            let mut auth_settings = AuthSettings::new();
            auth_settings.add_key(&pubkey, AuthKey::active(None, Permission::Admin(0)))?;
            initial_settings.set("auth", auth_settings.as_doc().clone());
        }

        // Create the initial root entry using a temporary Database and Transaction.
        // This placeholder ID should not exist in the backend, so snapshot will be empty.
        let bootstrap_placeholder_id = format!(
            "bootstrap_root_{}",
            rand::thread_rng()
                .sample_iter(&Alphanumeric)
                .take(10)
                .map(char::from)
                .collect::<String>()
        );

        // Create temporary database for bootstrap with DatabaseKey.
        // This allows the bootstrap transaction to use the provided key directly.
        let temp_database_for_bootstrap = Database {
            root: ID::from_bytes(bootstrap_placeholder_id.as_bytes()),
            instance: instance.downgrade(),
            ops: instance.backend().clone(),
            key: Some(key.clone()),
            local_account: None,
            allow_unverified: false,
            writer_scope: None,
        };

        // Create the transaction - it will use the provided key automatically
        let txn = temp_database_for_bootstrap.new_transaction().await?;

        // IMPORTANT: For the root entry, we need to set the database root to empty/default
        // so that is_root() returns true and all_roots() can find it
        txn.set_entry_root(ID::default())?;

        // Populate the SETTINGS and ROOT subtrees for the very first entry
        txn.update_subtree(SETTINGS, initial_settings.encode()?)
            .await?;
        txn.update_subtree(ROOT, serde_json::to_vec("")?).await?; // Standard practice for root entry's _root

        // Add entropy to the entry metadata to ensure unique database IDs even with identical settings
        txn.set_metadata_entropy(rand::thread_rng().next_u64())?;

        // Lock system subtrees (`_settings`, `_root`, `_index`) for the
        // duration of the init callback. The callback gets a `&Transaction`
        // that rejects `_*` opens via `get_store` / `Store::open`, so callers
        // can't accidentally clobber subtrees that `create_with_init` itself
        // manages. Internal paths (Registry, Store::register's `_index`
        // writes) bypass `get_store` and remain functional. The guard releases
        // on drop, so the lock lifts on both early-return and panic-unwind.
        {
            let _lock = txn.lock_system_subtrees();
            init(&txn).await?;
        }

        // Commit the initial entry
        let new_root_id = txn.commit().await?;

        // Connected reads must use the same proven signer and authority path as
        // genesis, never the connection's unrelated login key or a direct-key
        // fallback. Registration proves possession; it does not grant tree Auth.
        #[cfg(all(unix, feature = "service"))]
        if let Some(conn) = instance.remote_connection() {
            conn.register_session_key(&signing_key)
                .await
                .map_err(|error| error.after_database_creation(&new_root_id))?;
            return Ok(Self {
                root: new_root_id.clone(),
                instance: instance.downgrade(),
                ops: Arc::new(RemoteBackend::new(
                    conn.with_signer(signing_key.clone()),
                    Some(identity),
                )),
                key: Some(key),
                local_account: None,
                allow_unverified: false,
                writer_scope: None,
            });
        }

        Ok(Self {
            root: new_root_id,
            instance: instance.downgrade(),
            ops: instance.backend().clone(),
            key: Some(key),
            local_account: None,
            allow_unverified: false,
            writer_scope: None,
        })
    }

    /// Opens an existing database by its root ID.
    ///
    /// Verifies the root entry exists in the backend, then returns a handle
    /// for read-only access. To perform authenticated writes, chain
    /// `.with_key(key)` after opening.
    ///
    /// On a connected Instance, both the root check and the backing handle use
    /// the connection's session identity. Neither `open` nor `with_key` binds
    /// a per-database service identity. Use
    /// [`AccountSession::open_database`](crate::AccountSession::open_database)
    /// or [`AccountSession::open_database_with_key`](crate::AccountSession::open_database_with_key)
    /// to open with an account-held key and its database identity.
    ///
    /// # Arguments
    /// * `instance` - Instance handle for storage and coordination
    /// * `root_id` - The root entry ID of the database to open
    ///
    /// # Errors
    /// Returns an error if the backend cannot read the root entry, including
    /// when the entry is missing or the service denies access.
    ///
    /// # Example
    /// ```rust,no_run
    /// # use eidetica::*;
    /// # use eidetica::backend::database::InMemory;
    /// # use eidetica::auth::crypto::generate_keypair;
    /// # #[tokio::main]
    /// # async fn main() -> Result<()> {
    /// # let instance = Instance::open_backend(Box::new(InMemory::new())).await?;
    /// # let (signing_key, _verifying_key) = generate_keypair();
    /// # let root_id = ID::from_bytes(b"existing_database_root_id");
    /// // Open database for reading
    /// let db = Database::open(&instance, &root_id).await?;
    ///
    /// // Open database with a signing key for writes
    /// let db = Database::open(&instance, &root_id).await?.with_key(signing_key);
    /// let tx = db.new_transaction().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn open(instance: &Instance, root_id: &ID) -> Result<Self> {
        // Verify the root entry exists. Surfaces "database doesn't exist"
        // at open time instead of at first read/write.
        instance.backend().get(root_id).await?;

        Ok(Self {
            root: root_id.clone(),
            instance: instance.downgrade(),
            ops: instance.backend().clone(),
            key: None,
            local_account: None,
            allow_unverified: false,
            writer_scope: None,
        })
    }

    /// Open a database for remote access through a service connection.
    ///
    /// Constructs a [`Database`] handle whose backing
    /// [`Backend`](crate::instance::backend::Backend) is a
    /// [`RemoteBackend`](crate::instance::backend::RemoteBackend) bound to
    /// `identity`, so every [`Transaction`]/[`Store`] read and write travels
    /// over the connection as a `DatabaseOp` under that identity. The
    /// `identity` must match the database's auth settings for the caller's
    /// key. `Instance::connect` must be used to create the instance.
    #[cfg(all(unix, feature = "service"))]
    pub async fn open_remote(
        instance: &Instance,
        conn: RemoteConnection,
        root_id: &ID,
        identity: SigKey,
    ) -> Result<Self> {
        // Probe through the identity-bound backend, not `instance.backend()`.
        // The instance-level backend carries no per-handle identity, so it acts
        // as the connection's login pubkey — and a user's login key is not a
        // member of every tree they hold a key for. A database created under a
        // per-database key (`AccountSession::add_private_key` + `create_database`) grants
        // only that key, so probing as the login identity denies the existence
        // check on a database the caller is authorised to open. `identity` has
        // already been proof-of-possession registered into the connection's
        // session keyset by the caller, so this is the same identity every
        // subsequent read and write on the handle travels as.
        let database = Self::remote_handle(instance, conn, root_id, identity);
        database.ops.get(root_id).await?;
        Ok(database)
    }

    /// Construct only after a successful root probe or to perform that probe.
    #[cfg(all(unix, feature = "service"))]
    pub(crate) fn remote_handle(
        instance: &Instance,
        conn: RemoteConnection,
        root_id: &ID,
        identity: SigKey,
    ) -> Self {
        Self {
            root: root_id.clone(),
            instance: instance.downgrade(),
            ops: Arc::new(RemoteBackend::new(conn, Some(identity))),
            key: None,
            local_account: None,
            allow_unverified: false,
            writer_scope: None,
        }
    }

    /// Attach a signing key to this database handle.
    ///
    /// The key is stored for use by future transactions. No validation is
    /// performed; invalid keys will cause errors at commit time or when
    /// calling [`current_permission`](Self::current_permission).
    ///
    /// Calling `with_key` again replaces any previously-attached key — the
    /// most recent call wins. It does not register the key on a service
    /// connection or change the handle's bound service identity.
    ///
    /// To discover which `SigKey` identity to use for a given public key,
    /// use [`Database::find_sigkeys`].
    pub fn with_key(self, key: impl Into<DatabaseKey>) -> Self {
        Self {
            key: Some(key.into()),
            ..self
        }
    }

    pub(crate) fn with_writer_scope(self, writer_scope: Option<uuid::Uuid>) -> Self {
        Self {
            writer_scope,
            ..self
        }
    }

    pub(crate) fn with_local_account(self, login_id: &str, account_id: &ID) -> Self {
        Self {
            local_account: Some((login_id.to_owned(), account_id.clone())),
            ..self
        }
    }

    /// Include `Unverified` entries in this handle's reads.
    ///
    /// By default a `Database` exposes only the **Verified frontier**: the
    /// maximal prefix of the DAG (an ancestor-closed set, starting at the
    /// root) in which every entry is `Verified`. Tips that are still
    /// `Unverified` — and everything reachable only through them — are hidden,
    /// so a default read never reflects state this node could not authenticate.
    ///
    /// Calling `allow_unverified` opts this handle into the looser view that
    /// also includes `Unverified` entries (everything except `Failed`, which
    /// is always dropped). Use it when you explicitly want to observe
    /// not-yet-verified data — e.g. freshly synced entries whose pinned
    /// `_settings` this node does not hold yet.
    ///
    /// This is a per-handle setting and composes with [`with_key`](Self::with_key):
    ///
    /// ```rust,no_run
    /// # use eidetica::*;
    /// # use eidetica::auth::crypto::generate_keypair;
    /// # async fn example(instance: Instance, root_id: ID) -> Result<()> {
    /// # let (signing_key, _) = generate_keypair();
    /// let db = Database::open(&instance, &root_id)
    ///     .await?
    ///     .with_key(signing_key)
    ///     .allow_unverified();
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Note on CRDT coherence
    ///
    /// The Verified frontier is a *prefix* cut, not a per-value filter. An
    /// interior `Unverified` entry hides all of its descendants from the
    /// default view even if those descendants are themselves `Verified`,
    /// because exposing them without their unverifiable ancestor would yield
    /// an incoherent CRDT state. Run [`verify`](Self::verify) to promote the
    /// blocking entry, or `allow_unverified` to read past it.
    pub fn allow_unverified(self) -> Self {
        Self {
            allow_unverified: true,
            ..self
        }
    }

    /// Validate a `DatabaseKey` against this database's auth settings.
    ///
    /// Checks that:
    /// 1. The signing key derives to the public key claimed by the identity
    /// 2. The identity exists in the database's auth settings
    ///
    /// Returns the effective permission for the validated key. Callers wanting
    /// to fail fast on an invalid key should call
    /// [`current_permission`](Self::current_permission), which wraps this.
    async fn validate_key(&self, key: &DatabaseKey) -> Result<Permission> {
        let auth_settings = self.live_auth_settings().await?;
        let actual_pubkey = key.public_key();
        let instance = match key.identity() {
            // Delegation resolution needs an Instance for cross-tree lookups;
            // direct identities resolve from `auth_settings` alone.
            SigKey::Delegation { .. } => Some(self.instance()?),
            _ => None,
        };
        crate::auth::validation::permissions::resolve_identity_permission(
            &actual_pubkey,
            key.identity(),
            &auth_settings,
            instance.as_ref(),
        )
        .await
    }

    /// Live authority ignores diagnostic read scopes and verification's raw view.
    /// Pin the accepted frontier before reading settings; never cache a permission
    /// verdict or recursively verify another database under the caller's lock.
    pub(crate) async fn live_auth_settings(&self) -> Result<AuthSettings> {
        let instance = self.instance()?;
        let snapshot = match instance.backend().local_engine() {
            Some(backend) => {
                // Preserve access-time verification of completed local writes
                // (including retries after interrupted status publication), but
                // never use a raw diagnostic/verification view as authority.
                if !auto_verify_suppressed() {
                    self.snapshot().await?;
                }
                backend.verified_snapshot(self.root_id()).await?
            }
            None => self.snapshot().await?, // The service returns its Verified frontier.
        };
        self.auth_settings_at(&snapshot).await
    }

    pub(crate) async fn auth_settings_at(&self, snapshot: &Snapshot) -> Result<AuthSettings> {
        self.new_transaction_at(snapshot)
            .await?
            .get_settings()?
            .auth_snapshot()
            .await
    }

    /// Find all SigKeys that a public key can use to access a database.
    ///
    /// This static helper method loads a database's authentication settings and returns
    /// all possible SigKeys that can be used with the given public key. This is useful for
    /// discovering authentication options before opening a database.
    ///
    /// Returns all matching SigKeys including:
    /// - Specific key names where the pubkey matches
    /// - Global permission if available
    /// - Single-hop delegation paths (pubkey found in a directly delegated tree)
    ///
    /// The results are **sorted by permission level, highest first**, making it easy to
    /// select the most privileged access available.
    ///
    /// # Arguments
    /// * `instance` - Instance handle for storage and coordination
    /// * `root_id` - Root entry ID of the database to check
    /// * `pubkey` - Public key string (e.g., "Ed25519:abc123...") to look up
    ///
    /// # Returns
    /// A vector of (SigKey, Permission) tuples, sorted by permission (highest first).
    /// Returns empty vector if no valid access methods are found.
    ///
    /// # Errors
    /// Returns an error if:
    /// - Database cannot be loaded
    /// - Auth settings cannot be parsed
    ///
    /// # Example
    /// ```rust,no_run
    /// # use eidetica::*;
    /// # use eidetica::database::DatabaseKey;
    /// # use eidetica::backend::database::InMemory;
    /// # use eidetica::auth::crypto::generate_keypair;
    /// # use eidetica::auth::types::SigKey;
    /// # #[tokio::main]
    /// # async fn main() -> Result<()> {
    /// # let instance = Instance::open_backend(Box::new(InMemory::new())).await?;
    /// # let (signing_key, pubkey) = generate_keypair();
    /// # let root_id = ID::from_bytes(b"database_root_id");
    /// // Find all SigKeys this pubkey can use (sorted highest permission first)
    /// let sigkeys = Database::find_sigkeys(&instance, &root_id, &pubkey).await?;
    ///
    /// // Use the first available SigKey (highest permission)
    /// if let Some((sigkey, _permission)) = sigkeys.first() {
    ///     let key = DatabaseKey::with_identity(signing_key, sigkey.clone());
    ///     let database = Database::open(&instance, &root_id).await?.with_key(key);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn find_sigkeys(
        instance: &Instance,
        root_id: &ID,
        pubkey: &PublicKey,
    ) -> Result<Vec<(SigKey, Permission)>> {
        use crate::auth::{
            types::{DelegationStep, KeyHint},
            validation::permissions::resolve_identity_permission,
        };

        // Create temporary database to load settings (no key source needed for reading)
        let temp_db = Self::open(instance, root_id).await?;

        let auth_settings = temp_db.live_auth_settings().await?;

        // Find direct SigKeys for this pubkey
        let mut results = auth_settings.find_all_sigkeys_for_pubkey(pubkey);

        // Discovery remains single-hop; authorization uses the same current-
        // accepted-state resolver as retained identities and service requests.
        // A delegated wildcard is metadata access, not concrete membership.
        if let Ok(delegated_trees) = auth_settings.get_all_delegated_trees() {
            for delegated_root_id in delegated_trees.keys() {
                let Ok(delegated_db) = Self::open(instance, delegated_root_id).await else {
                    continue;
                };
                let Ok(tips) = delegated_db.verified_frontier().await else {
                    continue;
                };
                let delegation_sigkey = SigKey::Delegation {
                    path: vec![DelegationStep {
                        tree: delegated_root_id.clone(),
                        tips,
                    }],
                    hint: KeyHint::from_pubkey(pubkey),
                };
                if let Ok(permission) = resolve_identity_permission(
                    pubkey,
                    &delegation_sigkey,
                    &auth_settings,
                    Some(instance),
                )
                .await
                {
                    results.push((delegation_sigkey, permission));
                }
            }
        }

        // Sort by permission, highest first
        results.sort_by_key(|b| std::cmp::Reverse(b.1));
        Ok(results)
    }

    /// Whether `pubkey` may access the database at `root_id` with at least
    /// `permission`.
    ///
    /// This is the **pubkey-only** access decision — the caller holds a key but
    /// has not presented a signing identity (bootstrap deciding whether a key
    /// already qualifies, for example). It resolves the same authority
    /// [`find_sigkeys`](Self::find_sigkeys) does — direct grants, the global
    /// `*` grant, and delegated authority — and never counts revoked keys.
    ///
    /// Delegated authority is discovered **one hop deep**: only databases this
    /// one delegates to directly are searched, so a key reachable through a
    /// chain of delegations answers `false` here. The limit belongs to
    /// discovery, not to delegation — when an identity *is* presented (signing
    /// an entry, a service operation), authorization goes through the resolver
    /// behind [`validate_key`](Self::validate_key), which walks a delegation
    /// path of any length because the signer names the path rather than making
    /// the resolver search for it.
    pub async fn can_access(
        instance: &Instance,
        root_id: &ID,
        pubkey: &PublicKey,
        permission: &Permission,
    ) -> Result<bool> {
        let sigkeys = Self::find_sigkeys(instance, root_id, pubkey).await?;
        Ok(sigkeys
            .first()
            .is_some_and(|(_, granted)| *granted >= *permission))
    }

    /// Get the auth identity for this database's configured key.
    pub fn auth_identity(&self) -> Option<&SigKey> {
        self.key.as_ref().map(|k| &k.identity)
    }

    /// Watch this handle's selected frontier, initially and whenever it changes.
    ///
    /// The payload is the latest [`Snapshot`] only. Visibility is inherited
    /// from this handle: Verified by default, or the non-Failed frontier with
    /// [`allow_unverified`](Self::allow_unverified). Registrations are distinct
    /// even on the same tree. The callback receives a read-only handle with
    /// the same view and remote acting identity as the registering handle.
    ///
    /// Initial selection and registration are atomic with tree mutations. The
    /// initial Snapshot is delivered first, even on a quiet tree; subsequent
    /// pending updates may coalesce latest-wins. Each registration has at most
    /// one initial, one in-flight and one pending Snapshot. User work (including
    /// the closure's synchronous prefix) runs outside tree locks, sequentially
    /// per registration. Neither local nor service commits await application
    /// callbacks. Different registrations progress independently.
    ///
    /// Keep your own last-successfully-processed checkpoint. There is no replay,
    /// acknowledgment, removed-entry stream or every-transition promise. A
    /// failure is logged; it does not advance your checkpoint on your behalf.
    /// Snapshot identity is immutable: selection excludes Failed vertices, but
    /// materializing a previously selected Snapshot still uses its ancestry.
    ///
    /// Drop the returned [`WriteCallback`] to cancel, including pending and
    /// in-flight work; [`WriteCallback::detach`] keeps it for the Instance's life.
    /// Service notification transport queues remain asynchronous to commits.
    ///
    /// ```rust,no_run
    /// # use eidetica::*;
    /// # async fn example(db: Database) -> Result<()> {
    /// let callback = db.on_write(|latest, db| {
    ///     let latest = latest.clone();
    ///     let db = db.clone();
    ///     async move {
    ///         println!("{}: {:?}", db.root_id(), latest);
    ///         Ok(())
    ///     }
    /// }).await?;
    /// # Ok(()) }
    /// ```
    pub async fn on_write<F, Fut>(&self, callback: F) -> Result<WriteCallback>
    where
        F: Fn(&Snapshot, &Database) -> Fut + Send + std::marker::Sync + 'static,
        Fut: std::future::Future<Output = Result<()>> + Send + 'static,
    {
        let instance = self.instance()?;
        let mut database = self.clone();
        database.key = None;
        database.local_account = None;
        #[cfg(all(unix, feature = "service"))]
        if let Some(conn) = self.ops().remote_connection() {
            let id = instance.register_write_callback(database, callback);
            let cb = WriteCallback::new_per_database(instance.downgrade(), self.root.clone(), id);
            let identity = self.ops().remote_identity();
            conn.subscribe_writes(id, self.root.clone(), identity, self.read_scope())
                .await?;
            return Ok(cb);
        }
        // Allow opportunistic verification before taking the mutation lock.
        // Re-select under the lock so any intervening write is included.
        self.snapshot().await?;
        let lock = instance.tree_lock(self.root_id());
        let _guard = lock.lock().await;
        let initial = self.selected_snapshot().await?;
        let id = instance.register_write_callback(database, callback);
        instance.deliver_snapshot(self.root_id(), id, initial);
        Ok(WriteCallback::new_per_database(
            instance.downgrade(),
            self.root.clone(),
            id,
        ))
    }

    #[cfg(all(unix, feature = "service"))]
    pub(crate) fn read_scope(&self) -> crate::service::protocol::ReadScope {
        use crate::service::protocol::ReadScope;
        if self.allow_unverified {
            ReadScope::AllowUnverified
        } else {
            ReadScope::Verified
        }
    }

    #[cfg(all(unix, feature = "service"))]
    async fn remote_snapshot(
        &self,
        scope: crate::service::protocol::ReadScope,
    ) -> Result<Snapshot> {
        self.ops()
            .remote_connection()
            .expect("remote snapshot requires connection")
            .get_snapshot(self.root.clone(), self.ops().remote_identity(), scope)
            .await
    }

    pub(crate) fn includes_unverified(&self) -> bool {
        self.allow_unverified
    }

    /// Retained selected state only: safe while the tree lock is held.
    pub(crate) async fn selected_snapshot(&self) -> Result<Snapshot> {
        let instance = self.instance()?;
        let backend = instance.require_local_engine()?;
        if self.allow_unverified {
            backend.non_failed_snapshot(self.root_id()).await
        } else {
            backend.verified_snapshot(self.root_id()).await
        }
    }

    /// Get the ID of the root entry
    pub fn root_id(&self) -> &ID {
        &self.root
    }

    /// Upgrade the weak instance reference to a strong reference.
    ///
    /// `Database` holds a [`WeakInstance`](crate::WeakInstance), so this can
    /// fail if the owning [`Instance`] has already been dropped.
    pub fn instance(&self) -> Result<Instance> {
        self.instance
            .upgrade()
            .ok_or_else(|| Error::Instance(Box::new(InstanceError::InstanceDropped)))
    }

    /// Get a clone of the backend seam.
    pub fn backend(&self) -> Result<Arc<dyn Backend>> {
        Ok(self.instance()?.backend().clone())
    }

    /// The storage seam this handle's `Transaction`/`Store` reads/writes flow
    /// through (a [`LocalBackend`](crate::instance::backend::LocalBackend) clone
    /// of the instance's backend, or a per-handle
    /// [`RemoteBackend`](crate::instance::backend::RemoteBackend)).
    pub(crate) fn ops(&self) -> &dyn Backend {
        self.ops.as_ref()
    }

    /// Retrieve the root entry from the backend
    pub async fn get_root(&self) -> Result<Entry> {
        let instance = self.instance()?;
        instance.get(&self.root).await
    }

    /// Get a read-only settings store for the database.
    ///
    /// Returns a SettingsStore that provides access to the database's settings.
    /// Since this creates an internal transaction that is never committed, any
    /// modifications made through the returned store will not persist.
    ///
    /// For making persistent changes to settings, create a transaction and use
    /// `Transaction::get_settings()` instead.
    ///
    /// # Returns
    /// A `Result` containing the `SettingsStore` for settings or an error.
    ///
    /// # Example
    /// ```rust,no_run
    /// # use eidetica::Database;
    /// # async fn example(database: Database) -> eidetica::Result<()> {
    /// // Read-only access
    /// let settings = database.get_settings().await?;
    /// let name = settings.get_name().await?;
    ///
    /// // For modifications, use a transaction:
    /// let txn = database.new_transaction().await?;
    /// let settings = txn.get_settings()?;
    /// settings.set_name("new_name").await?;
    /// txn.commit().await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn get_settings(&self) -> Result<SettingsStore> {
        let txn = self.new_transaction().await?;
        txn.get_settings()
    }

    /// Read this handle owner's private synchronization preferences.
    ///
    /// Database settings belong to the replicated database. Synchronization
    /// preferences instead live in the owning login's native local record, so only
    /// handles returned by [`AccountSession::create_database`](crate::account::AccountSession::create_database)
    /// or [`AccountSession::open_database`](crate::account::AccountSession::open_database) carry this
    /// capability.
    pub async fn sync_settings(&self) -> Result<SyncSettings> {
        self.authorize_sharing().await?;
        Ok(self.tracked_database().await?.sync_settings)
    }

    /// Whether this handle owner has enabled sharing for this database.
    pub async fn is_shared(&self) -> Result<bool> {
        Ok(self.sync_settings().await?.sync_enabled)
    }

    /// Set this handle owner's durable sharing preference.
    ///
    /// If the connection fails while committing, the write may have succeeded.
    /// Callers can safely retry this idempotent write or read
    /// [`Self::sync_settings`] again.
    pub async fn set_shared(&self, shared: bool) -> Result<()> {
        self.authorize_sharing().await?;
        let (login_id, account_id) = self.account()?;
        let instance = self.instance()?;
        crate::account::local_state::update(&instance, login_id, |state| {
            let tracked = state
                .databases
                .get_mut(&self.root_id().to_string())
                .ok_or_else(|| AccountError::DatabaseNotTracked {
                    database_id: self.root_id().clone(),
                })?;
            tracked.sync_settings.sync_enabled = shared;
            Ok(())
        })
        .await?;
        crate::account::local_state::refresh_sync(&instance, login_id, account_id).await?;
        Ok(())
    }

    /// Enable this handle owner's sharing preference.
    pub async fn share(&self) -> Result<()> {
        self.set_shared(true).await
    }

    /// Enable sharing for this tracked root and return its ordinary bootstrap ticket.
    ///
    /// The ticket locates this database; it does not grant the recipient access.
    /// If ticket creation fails after sharing was enabled, sharing remains enabled.
    /// Retry [`Self::ticket`] or explicitly call [`Self::stop_sharing`].
    pub async fn share_ticket(&self) -> Result<DatabaseTicket> {
        self.share().await?;
        self.ticket().await
    }

    /// Disable this handle owner's sharing preference.
    pub async fn stop_sharing(&self) -> Result<()> {
        self.set_shared(false).await
    }

    /// Return a point-in-time locator when this handle owner is sharing.
    pub async fn ticket(&self) -> Result<DatabaseTicket> {
        if !self.is_shared().await? {
            return Err(AccountError::DatabaseNotShared {
                database_id: self.root_id().clone(),
            }
            .into());
        }

        #[cfg(all(unix, feature = "service"))]
        if let Some(conn) = self.instance()?.remote_connection() {
            return conn
                .database_ticket(
                    self.root_id(),
                    self.auth_identity().cloned().unwrap_or_default(),
                )
                .await;
        }

        crate::account::ticket_locator(&self.instance()?, self.root_id()).await
    }

    /// Receive a verified byte range of a blob from this Database's peers.
    ///
    /// Reads local storage first; otherwise asks this Database's peers, not
    /// every peer the Instance knows. The range is verified against `cid`
    /// and returned without being stored, since a range is not the whole
    /// blob. `Ok(None)` requires complete preparation for the bounded round and
    /// an absent answer from every peer asked; an inconclusive round returns
    /// [`SyncError::BlobUnavailable`](crate::sync::SyncError::BlobUnavailable).
    pub async fn get_blob_range(
        &self,
        cid: &ID,
        range: std::ops::Range<u64>,
    ) -> Result<Option<Vec<u8>>> {
        crate::backend::validate_blob_cid(cid)?;
        let instance = self.instance()?;
        #[cfg(all(unix, feature = "service"))]
        if let Some(conn) = self.ops().remote_connection() {
            return conn
                .fetch_blob_range_remote(
                    self.root_id().clone(),
                    self.ops().remote_identity(),
                    cid.clone(),
                    range,
                )
                .await;
        }
        if self.current_permission().await? < Permission::Read {
            return Err(AccountError::InsufficientPermissions.into());
        }
        instance
            .fetch_blob_range_for_database(self.root_id(), cid, range, |_| Ok(()))
            .await
    }

    // === Wanted blobs ===
    //
    // Part of this handle owner's registration of the Database, like its
    // sharing preference. The set is kept on the Instance that holds the
    // registration (the daemon, for a connected handle) and does not
    // replicate with the Account.

    /// The registration owner of this handle's wanted blobs.
    fn blob_owner(&self) -> Result<crate::instance::wanted_blobs::BlobOwner> {
        let (login_id, account_id) = self.account()?;
        crate::instance::wanted_blobs::BlobOwner::new(login_id, account_id)
    }

    // A connected handle's identity-bound backend gates reads on the
    // daemon, where delegated trees are available. The daemon separately
    // checks the registration's proven key and live mapping on admission.
    async fn authorize_wanted(&self) -> Result<()> {
        #[cfg(all(unix, feature = "service"))]
        if let Some(conn) = self.instance()?.remote_connection() {
            // The daemon checks the supplied signer at admission. Also check
            // Read through this handle's bound service identity.
            let key = self
                .key
                .as_ref()
                .ok_or(AccountError::InsufficientPermissions)?;
            conn.register_session_key(key.signing_key()).await?;
            self.ops.get(self.root_id()).await?;
            return Ok(());
        }
        self.authorize_sharing().await
    }

    /// Replace the set of blobs this registration wants the Instance to keep.
    ///
    /// The Instance retains every named blob while this (or any other)
    /// registration wants it and, while this registration is sharing,
    /// fetches missing ones from this Database's peers. Naming blobs that are
    /// not yet available is valid: success records durable intent, not that
    /// the bytes are local; observe that with [`Self::wanted_blob_status`].
    /// CIDs dropped from the set are released by this registration only.
    /// Pausing sharing keeps the set and any held bytes. Untracking the
    /// Database releases the whole set.
    ///
    /// Duplicates are ignored. Every CID must be a raw-codec blob address,
    /// and the set holds at most [`MAX_WANTED_BLOBS`](crate::blob::MAX_WANTED_BLOBS).
    /// Requires a handle opened through an
    /// [`AccountSession`](crate::account::AccountSession) whose registration is
    /// stored on the Instance.
    pub async fn set_wanted_blobs(&self, cids: impl IntoIterator<Item = ID>) -> Result<()> {
        let wanted = crate::instance::wanted_blobs::normalize_wanted(cids)?;
        let owner = self.blob_owner()?;
        if !wanted.is_empty() {
            self.authorize_wanted().await?;
        }
        let instance = self.instance()?;
        #[cfg(all(unix, feature = "service"))]
        if let Some(conn) = instance.remote_connection() {
            let (login_id, _) = self.account()?;
            if wanted.is_empty() {
                return conn
                    .set_wanted_blobs_remote(login_id, self.root_id().clone(), vec![])
                    .await;
            }
            let key = self
                .key
                .as_ref()
                .ok_or(AccountError::InsufficientPermissions)?;
            return conn
                .set_wanted_blobs_as(
                    login_id,
                    self.root_id().clone(),
                    key.public_key(),
                    wanted.into_iter().collect(),
                )
                .await;
        }
        instance
            .set_wanted_blobs_local(
                &owner,
                self.root_id(),
                wanted,
                crate::instance::wanted_blobs::BlobAccess::Key(
                    self.key.as_ref().map(DatabaseKey::signing_key),
                ),
            )
            .await
    }

    /// The blobs this registration currently wants, sorted. Like clearing
    /// the set, listing local intent does not require continued target Read.
    pub async fn wanted_blobs(&self) -> Result<Vec<ID>> {
        let owner = self.blob_owner()?;
        let instance = self.instance()?;
        #[cfg(all(unix, feature = "service"))]
        if let Some(conn) = instance.remote_connection() {
            let (login_id, _) = self.account()?;
            return conn
                .wanted_blobs_remote(login_id, self.root_id().clone())
                .await;
        }
        instance.wanted_blobs_local(&owner, self.root_id()).await
    }

    /// Local status of every blob this registration wants.
    ///
    /// Independent of Database synchronization: the Database is usable while
    /// wanted blobs are pending, and its sync state says nothing about them.
    pub async fn wanted_blob_status(&self) -> Result<Vec<crate::blob::WantedBlobStatus>> {
        let wanted = self.wanted_blobs().await?;
        self.blob_status(&wanted).await
    }

    /// Local status of explicitly named blobs, in the given order.
    ///
    /// A blob is [`Available`](crate::blob::WantedBlobState::Available) only
    /// after verified whole publication; partial ranges never count. This
    /// observation does not rehash stored payloads. A backing file recorded
    /// but missing is an error, not an availability result.
    /// Naming a blob here neither requests nor retains it.
    pub async fn blob_status(&self, cids: &[ID]) -> Result<Vec<crate::blob::WantedBlobStatus>> {
        crate::instance::wanted_blobs::validate_status_cids(cids)?;
        let instance = self.instance()?;
        #[cfg(all(unix, feature = "service"))]
        if let Some(conn) = instance.remote_connection() {
            return conn.blob_status_remote(cids.to_vec()).await;
        }
        instance.blob_status_local(cids).await
    }

    /// Run one fetch round for this registration's missing wanted blobs now.
    ///
    /// Does nothing while this registration is not sharing. Returns when the
    /// round ends; outcomes are reported by [`Self::wanted_blob_status`]. A
    /// CID that another round is already fetching is skipped, not awaited. On
    /// a connected Instance this occupies the service connection until the
    /// round returns.
    pub async fn fetch_wanted_blobs(&self) -> Result<()> {
        let owner = self.blob_owner()?;
        self.authorize_wanted().await?;
        let instance = self.instance()?;
        #[cfg(all(unix, feature = "service"))]
        if let Some(conn) = instance.remote_connection() {
            let (login_id, _) = self.account()?;
            let key = self
                .key
                .as_ref()
                .ok_or(AccountError::InsufficientPermissions)?;
            return conn
                .fetch_wanted_blobs_remote(login_id, self.root_id().clone(), key.public_key())
                .await;
        }
        instance
            .fetch_registration_blobs(
                &owner,
                self.root_id(),
                crate::instance::wanted_blobs::BlobAccess::Key(
                    self.key.as_ref().map(DatabaseKey::signing_key),
                ),
            )
            .await
    }

    /// Wait until every named blob is reported available as a whole blob.
    ///
    /// The set is fixed by the caller: changing the wanted set later does not
    /// change what this call waits for. This polls local status with backoff
    /// from 200ms to 5s, without driving network fetches. Automatic fetches
    /// continue independently for wanted blobs of sharing registrations.
    /// This waits indefinitely; wrap it in a timeout. Cancelling it releases
    /// nothing.
    pub async fn wait_for_blobs(&self, cids: &[ID]) -> Result<()> {
        const FIRST_DELAY: std::time::Duration = std::time::Duration::from_millis(200);
        const MAX_DELAY: std::time::Duration = std::time::Duration::from_secs(5);
        crate::instance::wanted_blobs::validate_status_cids(cids)?;
        let mut delay = FIRST_DELAY;
        loop {
            if self
                .blob_status(cids)
                .await?
                .iter()
                .all(|status| status.is_available())
            {
                return Ok(());
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(MAX_DELAY);
        }
    }

    fn account(&self) -> Result<(&str, &ID)> {
        self.local_account
            .as_ref()
            .map(|(login, account)| (login.as_str(), account))
            .ok_or_else(|| {
                AccountError::MissingDatabaseCapability {
                    database_id: self.root_id().clone(),
                }
                .into()
            })
    }

    async fn tracked_database(&self) -> Result<TrackedDatabase> {
        let (login_id, _) = self.account()?;
        crate::account::local_state::read(&self.instance()?, login_id)
            .await?
            .databases
            .get(&self.root_id().to_string())
            .cloned()
            .ok_or_else(|| {
                AccountError::DatabaseNotTracked {
                    database_id: self.root_id().clone(),
                }
                .into()
            })
    }

    async fn authorize_sharing(&self) -> Result<()> {
        self.account()?;
        if self.current_permission().await? >= Permission::Read {
            Ok(())
        } else {
            Err(AccountError::InsufficientPermissions.into())
        }
    }

    /// Get the name of the database from its settings store
    pub async fn get_name(&self) -> Result<String> {
        let settings = self.get_settings().await?;
        settings.get_name().await
    }

    /// Create a new atomic transaction on this database
    ///
    /// This creates a new atomic transaction containing a new Entry.
    /// The atomic transaction will be initialized with the current state of the database.
    /// If a default authentication key is set, the transaction will use it for signing.
    ///
    /// # Returns
    /// A `Result<Transaction>` containing the new atomic transaction
    pub async fn new_transaction(&self) -> Result<Transaction> {
        let snapshot = self.snapshot().await?;
        self.new_transaction_at(&snapshot).await
    }

    /// Create a new atomic transaction on this database anchored at a specific snapshot.
    ///
    /// The transaction's parents are taken from the provided snapshot's tips instead of
    /// the database's current state. This allows creating complex DAG structures
    /// like diamond patterns for testing and advanced use cases.
    ///
    /// # Arguments
    /// * `snapshot` - The snapshot to anchor the transaction at
    ///
    /// # Returns
    /// A `Result<Transaction>` containing the new atomic transaction
    pub async fn new_transaction_at(&self, snapshot: &Snapshot) -> Result<Transaction> {
        let mut txn = Transaction::new_at(self, snapshot).await?;

        // Set provided signing key from DatabaseKey
        if let Some(key) = &self.key {
            txn.set_provided_key(*key.signing_key.clone(), key.identity.clone());
        }

        Ok(txn)
    }

    /// Legacy write-preparation bundle for the JSON service.
    /// For a lightweight, authorized boundary with no prepared write data,
    /// use [`crate::state::StateReader::capture`] instead.
    ///
    /// Gather everything a client needs to build and sign a transaction
    /// locally for the given stores, with parents drawn from `scope`'s
    /// projection.
    ///
    /// This is **single-sourced**: both the server's `BeginTransaction`
    /// handler and the Phase-3 remote seam call it, so
    /// `Transaction::commit`'s build-sign path has one source of truth for
    /// context gathering.
    ///
    /// `scope=AllowUnverified` selects the retained non-Failed frontier;
    /// the default `Verified` scope uses the Verified frontier.
    /// The returned [`TransactionContext`] carries everything needed for
    /// one round-trip transaction build: main parents + heights, per-store
    /// subtree parents + heights, settings tips, and the merged `_settings`
    /// CRDT state this entry is authored against.
    #[cfg(all(unix, feature = "service"))]
    pub async fn transaction_context(
        &self,
        stores: &[String],
        scope: crate::service::protocol::ReadScope,
    ) -> Result<crate::service::protocol::TransactionContext> {
        use crate::service::protocol::{ReadScope, TransactionContext};

        // -- scope-sensitive main tips --------------------------------
        let db_for_tips = Database {
            allow_unverified: matches!(scope, ReadScope::AllowUnverified),
            ..self.clone()
        };
        let main_snapshot = db_for_tips.snapshot().await?;
        let main_tips = main_snapshot.tips();

        // -- main parents: (tip, height) ------------------------------
        let mut main_parents = Vec::with_capacity(main_tips.len());
        for tip in main_tips {
            let entry = self.ops().get(tip).await?;
            main_parents.push((tip.clone(), entry.height()));
        }

        // -- per-store subtree parents: (tip, subtree_height) ---------
        let mut subtree_parents = std::collections::BTreeMap::new();
        for store in stores {
            let child_snap = self
                .ops()
                .store_snapshot_at(self.root_id(), store, &main_snapshot)
                .await?;
            let mut pairs = Vec::with_capacity(child_snap.len());
            for tip in child_snap.tips() {
                let entry = self.ops().get(tip).await?;
                let height = entry.subtree_height(store).unwrap_or(0);
                pairs.push((tip.clone(), height));
            }
            subtree_parents.insert(store.clone(), pairs);
        }

        // -- settings tips (pinned in entry metadata) -----------------
        let settings_tips = self
            .ops()
            .store_snapshot_at(self.root_id(), SETTINGS, &main_snapshot)
            .await?
            .into_tips();

        // -- merged _settings state as serde_json::Value --------------
        let txn = Transaction::new_at(self, &main_snapshot).await?;
        let settings_doc: Doc = txn.get_full_state(SETTINGS).await?;
        let settings_value = serde_json::to_value(&settings_doc)?;

        Ok(TransactionContext {
            main_parents,
            subtree_parents,
            settings_tips,
            settings_value,
        })
    }

    /// Legacy trusted-engine helper for merged state of an **unencrypted** store, as a
    /// `serde_json::Value` against the database's Verified frontier.
    /// This assumes a Doc-encoded Store. For authorized, checked projection
    /// reads use [`crate::state::StateReader::read_doc`] instead.
    ///
    /// Creates an ephemeral transaction, deserializes every entry's
    /// store data as [`Doc`], and merges them via Doc's LWW merge —
    /// the same merge Doc-backed Stores perform client-side. Other Stores,
    /// including `StructuredStore`, require a client-side reader.
    ///
    /// # Encrypted stores
    ///
    /// Encrypted stores cannot be materialized this way (the ephemeral
    /// transaction has no encryptor, so `Doc::decode`
    /// would fail on ciphertext). The caller must use
    /// [`get_store_entries`](Self::get_store_entries) for encrypted
    /// stores and decrypt+merge client-side.
    pub async fn get_store_state(&self, store: &str) -> Result<serde_json::Value> {
        let txn = self.new_transaction().await?;
        let state: Doc = txn.get_full_state(store).await?;
        Ok(serde_json::to_value(&state)?)
    }

    /// Replay opaque Entries from explicit Store tips in ascending Store
    /// height, breaking ties by ID. Follows Store parents, not main parents.
    ///
    /// Locally and over the legacy service, `scope` neither selects tips nor
    /// filters or verifies Entries. For a Verified read, use Store tips derived
    /// from the Verified frontier, for example a `Some` snapshot from
    /// [`Self::try_verified_store_snapshot`]. [`Self::snapshot`] returns main
    /// tips instead. Passing `Verified` cannot upgrade an unverified selection.
    ///
    /// Known tips outside this tree or Store contribute nothing. A missing
    /// tip or reached parent gives `BackendError::EntryNotFound`, never a
    /// partial replay. A named Store parent outside this tree or Store is
    /// an error even though the same ID would be ignored as a tip.
    #[cfg(all(unix, feature = "service"))]
    pub async fn get_store_entries(
        &self,
        store: &str,
        tips: &[ID],
        _scope: crate::service::protocol::ReadScope,
    ) -> Result<Vec<Entry>> {
        let snapshot = Snapshot::from(tips.to_vec());
        self.ops().store_at(self.root_id(), store, &snapshot).await
    }

    /// Execute a closure within a transaction and commit the result.
    ///
    /// This is a convenience wrapper for the common pattern of creating a transaction,
    /// performing store operations, and committing. The transaction is committed after
    /// the closure returns `Ok`. If the closure returns `Err`, the transaction is
    /// dropped without committing.
    ///
    /// For read-only access, use [`get_store_viewer`](Self::get_store_viewer) instead.
    ///
    /// # Arguments
    /// * `f` - A closure that receives the [`Transaction`] and performs store operations.
    ///   The closure should return `Ok(R)` on success.
    ///
    /// # Returns
    /// On success, returns the value produced by the closure after committing.
    /// The commit ID is not returned; use [`new_transaction`](Self::new_transaction)
    /// directly if you need it.
    ///
    /// # Errors
    /// Returns an error if transaction creation, the closure, or commit fails.
    /// If the closure fails, the transaction is not committed.
    ///
    /// # Example
    /// ```rust,no_run
    /// # use eidetica::*;
    /// # use eidetica::store::Table;
    /// # use serde::{Serialize, Deserialize};
    /// # #[derive(Clone, Serialize, Deserialize)]
    /// # struct Todo { title: String }
    /// # async fn example(db: Database) -> Result<()> {
    /// // Insert a record and get its generated key
    /// let key = db.with_transaction(|txn| async move {
    ///     let store = txn.get_store::<Table<Todo>>("todos").await?;
    ///     store.insert(Todo { title: "Buy milk".into() }).await
    /// }).await?;
    ///
    /// // Multiple operations in one atomic transaction
    /// db.with_transaction(|txn| async move {
    ///     let store = txn.get_store::<Table<Todo>>("todos").await?;
    ///     store.insert(Todo { title: "First".into() }).await?;
    ///     store.insert(Todo { title: "Second".into() }).await?;
    ///     Ok(())
    /// }).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn with_transaction<F, Fut, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(Transaction) -> Fut + Send,
        Fut: Future<Output = Result<R>> + Send,
    {
        let txn = self.new_transaction().await?;
        let commit_handle = txn.clone();
        let result = f(txn).await?;
        commit_handle.commit().await?;
        Ok(result)
    }

    /// Import an entry without modifying it.
    ///
    /// On an embedded instance, this stages a new entry as `Unverified` and
    /// returns its ID without validating it. Use [`Self::verify`] for a report
    /// of what the local verification pass did.
    ///
    /// On a connected instance, this submits the entry to the daemon, which
    /// verifies it and returns success only if the entry is `Verified`. A
    /// `TransactionError::EntryValidationFailed` can mean incomplete proof or
    /// definitive rejection; it does not undo staging.
    pub async fn insert_raw(&self, entry: Entry) -> Result<ID> {
        let instance = self.instance()?;
        let id = entry.id();

        let tree = entry.root().unwrap_or_else(|| id.clone());
        instance
            .put_entry(
                &tree,
                VerificationStatus::Unverified,
                entry,
                WriteSource::Local,
            )
            .await?;

        Ok(id)
    }

    /// Get a Store type that will handle accesses to the Store
    /// This will return a Store initialized to point at the current state of the database.
    ///
    /// The returned store should NOT be used to modify the database, as it intentionally does not
    /// expose the Transaction. Since the Transaction is never committed, it does not have any
    /// effect on the database.
    pub async fn get_store_viewer<T>(&self, name: impl Into<String>) -> Result<T>
    where
        T: Store,
    {
        let txn = self.new_transaction().await?;
        T::load(&txn, name.into()).await
    }

    /// Get the current tips (leaf entries) of the main database branch.
    ///
    /// Tips represent the latest entries in the database's main history, forming the heads of the DAG.
    ///
    /// If any raw tip is `Unverified`, an opportunistic [`Self::verify`] pass
    /// runs first (entries arrive `Unverified` from sync; this promotes the
    /// ones whose pinned `_settings` are now held).
    ///
    /// The returned tips then depend on the handle's view:
    ///
    /// - **default** — the **Verified frontier**: the tips of the maximal
    ///   ancestor-closed, all-`Verified` prefix of the DAG. A still-`Unverified`
    ///   tip is replaced by its nearest `Verified` ancestors; anything reachable
    ///   only through an `Unverified` entry is excluded.
    /// - **[`allow_unverified`](Self::allow_unverified)** — the retained
    ///   non-Failed frontier. Rejection removes a tip and can restore its
    ///   surviving parents. This selects vertices, not sanitized ancestry;
    ///   materializing any Snapshot still follows its immutable history.
    ///
    /// While a [`verify`](Self::verify) pass is on the stack the frontier is
    /// bypassed (its own reads must see the raw DAG to reconstruct pinned
    /// `_settings`). A remote handle returns the server's selected frontier;
    /// the server owns verification, not the client.
    ///
    /// # Returns
    /// A `Result` containing the [`Snapshot`] of tip entries or an error.
    pub async fn snapshot(&self) -> Result<Snapshot> {
        let instance = self.instance()?;

        // On a remote instance the server owns verification: `snapshot`
        // returns the server-side selected frontier (or empty for a
        // not-yet-propagated tree, e.g. `Database::create`'s bootstrap
        // placeholder root — `EntryNotFound` is mapped to empty to match
        // `Backend::snapshot`'s contract). Return it directly: the local
        // verification machinery below (status probe, auto-verify,
        // retained verified reads) is local-only and would fail on a remote
        // backend anyway.
        //
        // Delegate to `self.ops()` rather than calling the connection
        // directly: when this handle was built via `Database::create` or
        // `Database::open_remote` its `ops` is a `RemoteBackend` carrying the
        // *per-database* identity (the new tree's own member key, or the
        // caller's chosen identity), which the server's per-tree gate accepts.
        // Routing through `conn.session_identity()` here would instead use the
        // connection's (caller's) session pubkey, which is not a member of a
        // freshly-created tree and gets denied. A handle from `Database::open`
        // on a connected instance instead clones the instance's session
        // backend, keeping the session-identity semantics for that path.
        #[cfg(all(unix, feature = "service"))]
        if instance.remote_connection().is_some() {
            return match self.remote_snapshot(self.read_scope()).await {
                Ok(snap) => Ok(snap),
                Err(e) if e.is_not_found() => Ok(Snapshot::EMPTY),
                Err(e) => Err(e),
            };
        }

        // Local path: verification-status probing needs the concrete engine.
        let backend = instance.require_local_engine()?;
        let raw = self.ops().snapshot(&self.root).await?;

        // While a verify pass is on the stack its reads must see the raw DAG
        // to reconstruct pinned `_settings` (the frontier filter itself
        // depends on verification status, which is exactly what verify is
        // computing): keep Unverified tips, drop only Failed.
        if auto_verify_suppressed() {
            return self.drop_failed(&raw.into_tips()).await;
        }

        let verified = backend.verified_snapshot(self.root_id()).await?;

        // Hot path: raw and verified agree, so nothing new can need
        // verification (an Unverified or Failed entry always surfaces a
        // non-verified raw tip) and there is nothing to cut. Two retained
        // lookups, no history scan, no per-entry status reads.
        if raw == verified {
            return Ok(verified);
        }

        // Access-time opportunistic verification: if any tip is still
        // Unverified, attempt to resolve it now. Best-effort — a failure or a
        // still-incomplete pin must not block the read.
        let mut any_unverified = false;
        for t in raw.tips() {
            if backend
                .get_verification_status(t)
                .await
                .unwrap_or(VerificationStatus::Unverified)
                == VerificationStatus::Unverified
            {
                any_unverified = true;
                break;
            }
        }
        if any_unverified {
            // Boxed: this call closes a snapshot → verify →
            // validate_entry → delegation → get_settings → snapshot
            // async cycle; the box gives it a finite future size.
            let _ = Box::pin(self.verify()).await;
            if !self.allow_unverified {
                return backend.verified_snapshot(self.root_id()).await;
            }
            return backend.non_failed_snapshot(self.root_id()).await;
        }

        // Default view: the retained Verified frontier — a single indexed
        // lookup maintained incrementally at the status-update boundary.
        if !self.allow_unverified {
            return Ok(verified);
        }

        backend.non_failed_snapshot(self.root_id()).await
    }

    /// Keep every tip except `Failed` ones.
    pub(crate) async fn drop_failed(&self, tips: &[ID]) -> Result<Snapshot> {
        let instance = self.instance()?;
        let backend = instance.require_local_engine()?;
        let mut visible = Vec::with_capacity(tips.len());
        for t in tips {
            if backend.get_verification_status(t).await? != VerificationStatus::Failed {
                visible.push(t.clone());
            }
        }
        Ok(Snapshot::new(visible))
    }

    /// The retained tips of the maximal all-`Verified` prefix of the DAG.
    ///
    /// An entry is in the prefix iff it is `Verified` **and** every one of its
    /// parents is in the prefix (the prefix is ancestor-closed). The frontier
    /// is the set of prefix entries that are not the parent of any other
    /// prefix entry — i.e. the tips of the verified subgraph.
    ///
    /// This is an accepted-only read: unlike [`Self::snapshot`] it never runs
    /// opportunistic verification. It reads the backend's retained frontier,
    /// maintained atomically with verification status, so it costs no history
    /// scan or per-entry status reads.
    ///
    /// Returns an empty vector if the root itself is not `Verified` (nothing
    /// is observable in the default view until verification reaches the root).
    pub(crate) async fn verified_frontier(&self) -> Result<Vec<ID>> {
        let instance = self.instance()?;
        let backend = instance.require_local_engine()?;
        Ok(backend.verified_snapshot(self.root_id()).await?.into_tips())
    }

    /// Get the full `Entry` objects for the current tips of the main database branch.
    ///
    /// # Returns
    /// A `Result` containing a vector of the tip `Entry` objects or an error.
    pub async fn get_tip_entries(&self) -> Result<Vec<Entry>> {
        let snapshot = self.snapshot().await?;
        let mut entries = Vec::new();
        for id in snapshot.tips() {
            entries.push(self.get_entry(id).await?);
        }
        Ok(entries)
    }

    /// Try to read the indexed tips of one named Store without walking its history.
    ///
    /// `None` means no indexed verified tips are available, for example when
    /// the Store is absent or the raw and verified database frontiers differ.
    /// It does not prove the Store is empty.
    /// This lookup only returns verified tips, even on a handle that permits
    /// unverified reads. An empty Store name returns `None`.
    ///
    /// Use [`Self::get_entry`] to read a returned tip's metadata. This loads
    /// the whole Entry, not just its metadata. A tip may participate in the
    /// Store without changing its data; see [`Entry::data`].
    pub async fn try_verified_store_snapshot(&self, store: &str) -> Result<Option<Snapshot>> {
        if store.is_empty() {
            return Ok(None);
        }
        self.ops()
            .try_verified_store_snapshot(self.root_id(), store)
            .await
    }

    /// Get a single entry by ID from this database.
    ///
    /// This is the primary method for retrieving entries after commit operations.
    /// It provides safe, high-level access to entry data without exposing backend details.
    ///
    /// The method verifies that the entry belongs to this database by checking its root ID.
    /// If the entry exists but belongs to a different database, an error is returned.
    ///
    /// # Arguments
    /// * `entry_id` - The ID of the entry to retrieve (accepts anything that converts to ID/String)
    ///
    /// # Returns
    /// A `Result` containing the `Entry` or an error if not found or not part of this database
    ///
    /// # Example
    /// ```rust,no_run
    /// # use eidetica::*;
    /// # use eidetica::Instance;
    /// # use eidetica::backend::database::InMemory;
    /// # use eidetica::crdt::Doc;
    /// # #[tokio::main]
    /// # async fn main() -> Result<()> {
    /// # let (_instance, mut user) = Instance::create_backend(
    /// #     Box::new(InMemory::new()),
    /// #     NewAccount::passwordless("test"),
    /// # ).await?;
    /// # let key_id = user.add_private_key(None).await?;
    /// # let tree = user.create_database(Doc::new(), &key_id).await?;
    /// # let txn = tree.new_transaction().await?;
    /// let entry_id = txn.commit().await?;
    /// let entry = tree.get_entry(&entry_id).await?;           // Using &ID
    /// let entry = tree.get_entry(entry_id.clone()).await?;    // Using ID
    /// println!("Entry signature: {:?}", entry.auth());
    /// # Ok(())
    /// # }
    /// ```
    pub async fn get_entry<I: Into<ID>>(&self, entry_id: I) -> Result<Entry> {
        let id = entry_id.into();
        // Route through `self.ops()` so handles built via `Database::create`
        // or `Database::open_remote` read with the per-DB identity from
        // their `RemoteBackend`. Going through `instance.get(id)` would
        // use the connection's login pubkey, which on a remote instance is
        // denied by the per-tree gate when the login key isn't a member of
        // this tree (e.g. user-tree key created via `AccountSession::add_private_key`
        // and used to author a database that doesn't grant the root key).
        let entry = self.ops().get(&id).await?;

        // Check if the entry belongs to this database
        if !entry.in_tree(&self.root) {
            return Err(InstanceError::EntryNotInDatabase {
                entry_id: id,
                database_id: self.root.clone(),
            }
            .into());
        }

        Ok(entry)
    }

    /// Get multiple entries by ID efficiently.
    ///
    /// This method retrieves multiple entries more efficiently than multiple `get_entry()` calls
    /// by minimizing conversion overhead and pre-allocating the result vector.
    ///
    /// The method verifies that all entries belong to this database by checking their root IDs.
    /// If any entry exists but belongs to a different database, an error is returned.
    ///
    /// # Parameters
    /// * `entry_ids` - An iterable of entry IDs to retrieve
    ///
    /// # Returns
    /// A `Result` containing a vector of `Entry` objects or an error if any entry is not found or not part of this database
    ///
    /// # Example
    /// ```rust,no_run
    /// # use eidetica::*;
    /// # use eidetica::Instance;
    /// # use eidetica::backend::database::InMemory;
    /// # use eidetica::crdt::Doc;
    /// # #[tokio::main]
    /// # async fn main() -> Result<()> {
    /// # let (_instance, mut user) = Instance::create_backend(
    /// #     Box::new(InMemory::new()),
    /// #     NewAccount::passwordless("test"),
    /// # ).await?;
    /// # let key_id = user.add_private_key(None).await?;
    /// # let tree = user.create_database(Doc::new(), &key_id).await?;
    /// let entry_ids = vec![ID::from_bytes("id1"), ID::from_bytes("id2")];
    /// let entries = tree.get_entries(entry_ids).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn get_entries<I, T>(&self, entry_ids: I) -> Result<Vec<Entry>>
    where
        I: IntoIterator<Item = T>,
        T: std::borrow::Borrow<ID>,
    {
        let ids: Vec<ID> = entry_ids.into_iter().map(|t| t.borrow().clone()).collect();
        let instance = self.instance()?;
        let mut entries = Vec::with_capacity(ids.len());

        for id in ids {
            let entry = instance.get(&id).await?;

            // Check if the entry belongs to this database
            if !entry.in_tree(&self.root) {
                return Err(InstanceError::EntryNotInDatabase {
                    entry_id: id,
                    database_id: self.root.clone(),
                }
                .into());
            }

            entries.push(entry);
        }

        Ok(entries)
    }

    // === AUTHENTICATION HELPERS ===

    /// Verify an entry's signature and authentication against the database's configuration that was valid at the time of entry creation.
    ///
    /// This method validates that:
    /// 1. The entry belongs to this database
    /// 2. The entry is properly signed with a key that was authorized in the database's authentication settings at the time the entry was created
    /// 3. The signature is cryptographically valid
    ///
    /// The method uses the entry's metadata to determine which authentication settings were active when the entry was signed,
    /// ensuring that entries remain valid even if keys are later revoked or settings change.
    /// On a service connection the daemon runs the same native validator, including
    /// complete delegated ancestry and inherited floors. The handle's acting identity
    /// needs current Read permission on this database and each claimed delegated tree.
    /// This is a historical authentication verdict, not current signing authority or
    /// a substitute for verifying the Entry with a concrete operating public key.
    ///
    /// # Arguments
    /// * `entry_id` - The ID of the entry to verify (accepts anything that converts to ID/String)
    ///
    /// # Returns
    /// A `Result` containing `true` if the entry is valid and properly authenticated, `false` if authentication fails
    ///
    /// # Errors
    /// Returns an error if:
    /// - The entry is not found
    /// - The entry does not belong to this database
    /// - The entry's metadata cannot be parsed
    /// - The historical authentication settings cannot be retrieved
    pub async fn verify_entry_signature<I: Into<ID>>(&self, entry_id: I) -> Result<bool> {
        let entry_id = entry_id.into();
        // The daemon owns local verification evidence and derived floors.
        // Use this handle's acting identity, never the instance's login key.
        #[cfg(all(unix, feature = "service"))]
        if let Some(conn) = self.ops().remote_connection() {
            return conn
                .verify_entry_signature(self.root.clone(), self.ops().remote_identity(), entry_id)
                .await;
        }
        let entry = self.get_entry(entry_id).await?;

        // Validate against the `_settings` the entry pins, not current
        // settings — so a later key revocation cannot retroactively
        // invalidate (or validate) historical entries.
        match self.get_historical_settings_for_entry(&entry).await? {
            // We do not hold the pinned `_settings` set, so we cannot make a
            // verification decision: report not-verified rather than guess.
            PinnedSettings::Incomplete | PinnedSettings::Invalid => Ok(false),
            PinnedSettings::Complete(auth_settings) => {
                let instance = self.instance()?;
                let mut validator = AuthValidator::new();
                validator
                    .validate_entry(&entry, &auth_settings, Some(&instance))
                    .await
            }
        }
    }

    /// Get the permission level for this database's configured signing key.
    ///
    /// Returns the effective permission for the key that was configured when opening
    /// or creating this database. This uses the already-resolved identity stored in
    /// the database's `DatabaseKey`.
    ///
    /// # Returns
    /// The effective Permission for the configured signing key.
    ///
    /// # Errors
    /// Returns an error if:
    /// - No signing key is configured (database opened without authentication)
    /// - The database settings cannot be retrieved
    /// - The key is no longer valid in the current auth settings
    ///
    /// # Example
    /// ```rust,no_run
    /// # use eidetica::*;
    /// # use eidetica::crdt::Doc;
    /// # use eidetica::backend::database::InMemory;
    /// # use eidetica::auth::crypto::generate_keypair;
    /// # #[tokio::main]
    /// # async fn main() -> Result<()> {
    /// # let instance = Instance::open_backend(Box::new(InMemory::new())).await?;
    /// # let (signing_key, _public_key) = generate_keypair();
    /// # let database = Database::create(&instance, signing_key, Doc::new()).await?;
    /// // Check if the current key has Admin permission
    /// let permission = database.current_permission().await?;
    /// if permission.can_admin() {
    ///     println!("Current key has Admin permission!");
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn current_permission(&self) -> Result<Permission> {
        let key = self
            .key
            .as_ref()
            .ok_or(AuthError::InvalidAuthConfiguration {
                reason: "No signing key configured for this database".to_string(),
            })?;
        self.validate_key(key).await
    }

    /// Reconstruct the `_settings` auth config an entry's signature is pinned
    /// to, from the `settings_snapshot` recorded in its signed metadata.
    ///
    /// Validation must run against the settings the entry pinned — not the
    /// current settings. The signed pin must match the independently derived
    /// main-parent frontier: a revocation in those parents cannot be evaded by
    /// choosing an older pin, while unrelated newer settings do not invalidate
    /// a historical sibling.
    ///
    /// Returns [`PinnedSettings::Incomplete`] when this node does not hold the
    /// full pinned `_settings` ancestor set; the caller must then leave the
    /// entry `Unverified` rather than guess against whatever it does hold.
    async fn get_historical_settings_for_entry(&self, entry: &Entry) -> Result<PinnedSettings> {
        let instance = self.instance()?;
        let backend = instance.backend();

        let expected = match self.validate_parent_settings(entry).await? {
            ParentSettings::Incomplete(_) => return Ok(PinnedSettings::Incomplete),
            ParentSettings::Invalid => return Ok(PinnedSettings::Invalid),
            ParentSettings::Complete(settings) => settings,
        };

        // The pin: `_settings` snapshot recorded in the entry's signed metadata.
        let settings_tips: Vec<ID> = match entry.metadata() {
            Some(raw) => match serde_json::from_slice::<crate::transaction::EntryMetadata>(raw) {
                Ok(md) => md.settings_snapshot.into_tips(),
                // Unparsable metadata ⇒ we cannot establish the pin.
                Err(_) => return Ok(PinnedSettings::Incomplete),
            },
            None => Vec::new(),
        };

        // A signed pin is not a declaration of authority: derive the complete
        // pre-write settings frontier from the entry's MAIN parents. This
        // remains historical even if a revocation has landed on another branch.
        let parents = entry.parents()?;
        if Snapshot::from(settings_tips) != expected {
            return Ok(PinnedSettings::Invalid);
        }
        let effective_tips = if entry.id() == *self.root_id()
            && parents.is_empty()
            && expected.is_empty()
            && entry.in_subtree(SETTINGS)
        {
            // Genesis alone bootstraps its own auth; later settings writes
            // must validate against their pre-write context.
            vec![entry.id()]
        } else if expected.is_empty() {
            return Ok(PinnedSettings::Complete(AuthSettings::new()));
        } else {
            expected.into_tips()
        };

        // Classify a missing pinned `_settings` tip or ancestor as incomplete
        // before computing the auth config, not as a failed verification.
        let mut stack: Vec<ID> = effective_tips.clone();
        let mut seen: std::collections::HashSet<ID> = std::collections::HashSet::new();
        while let Some(id) = stack.pop() {
            if !seen.insert(id.clone()) {
                continue;
            }
            let e = match backend.get(&id).await {
                Ok(entry) => entry,
                Err(e) if e.is_not_found() => return Ok(PinnedSettings::Incomplete),
                Err(e) => return Err(e),
            };
            if !e.in_tree(self.root_id()) {
                return Ok(PinnedSettings::Invalid);
            }
            // Walk both the `_settings` subtree DAG and the main parents that
            // carry it, so the closure can't be short-circuited.
            for p in e.subtree_parents(SETTINGS).unwrap_or_default() {
                stack.push(p);
            }
            for p in e.parents().unwrap_or_default() {
                stack.push(p);
            }
        }

        // Reconstruct the merged `_settings` Doc as of the pinned tips.
        // Entries come back root-first; `_settings` is a system subtree and
        // is never encrypted, so deserialize directly.
        let effective_snapshot = Snapshot::from(effective_tips.clone());
        let entries = backend
            .store_at(self.root_id(), SETTINGS, &effective_snapshot)
            .await?;
        Ok(PinnedSettings::Complete(fold_settings_entries(&entries)?))
    }

    /// Return the IDs of entries reachable from `post_tips` but not from
    /// `previous_tips`, in topological order (parents before children).
    ///
    /// Enumerate relative to a caller-owned checkpoint and a newer Snapshot,
    /// including one delivered by [`Self::on_write`]. Advance the checkpoint
    /// only after processing succeeds. This is an ancestry walk, not a removed-
    /// entry stream or an acknowledgment/replay protocol.
    ///
    /// The walk is bounded by the cursor diff — cost is proportional to the
    /// number of entries *added* between the two cursors, not to the full
    /// DAG.
    ///
    /// # Behavior
    ///
    /// - If `previous_tips == post_tips`, returns an empty vector.
    /// - If `previous_tips` is empty, returns every ID reachable from
    ///   `post_tips` (i.e. the full ancestor closure of those tips).
    /// - If `post_tips` references an entry that does not exist locally,
    ///   returns an `EntryNotFound` error.
    /// - Verification status is not filtered: a Snapshot names immutable
    ///   ancestry. Default watch Snapshots select the Verified prefix; opt-in
    ///   or explicitly supplied Snapshots can reach Failed/missing ancestors.
    ///   Rebuild the selected view if handling a non-Failed frontier that has
    ///   moved backward; this method does not enumerate removals.
    ///
    /// # Errors
    ///
    /// - `EntryNotFound` if any entry reachable from `post_tips` *above* the
    ///   `previous_tips` frontier is missing locally. Entries at or below the
    ///   frontier are never fetched, so a partial history there is tolerated —
    ///   the conservative direction (we may over-report rather than
    ///   under-report).
    pub async fn ids_added(
        &self,
        previous_tips: &Snapshot,
        post_tips: &Snapshot,
    ) -> Result<Vec<ID>> {
        use std::collections::{HashMap, HashSet, VecDeque};

        // Set-equality on the canonical tip-sets: order- and
        // duplication-insensitive, so a cursor that hasn't advanced
        // short-circuits regardless of how its tips were ordered.
        if previous_tips == post_tips {
            return Ok(Vec::new());
        }

        // `previous_tips` is the stop-frontier: everything reachable from it has
        // already been observed. Walk *backward from post_tips* and halt at the
        // first entry in that frontier, so cost is bounded by the cursor diff —
        // the entries added between the two cursors — not the full DAG. (Same
        // shape as `sync::utils::collect_ancestors_to_send`.)
        //
        // Callers own their checkpoints. Literal boundary membership can
        // over-report for an interior fork; exact forked diff/resume semantics
        // are separate from Snapshot watch delivery.
        let boundary: HashSet<ID> = previous_tips.tips().iter().cloned().collect();

        // Routes through `self.ops()` so handles built via
        // `Database::create` / `Database::open_remote` walk over the wire with
        // the per-DB identity. On a local instance this is a clone of the local
        // backend; on a connected instance each `get(id)` is a permission-checked
        // round-trip to the daemon, which is the security gate the cursor-only
        // push model relies on.
        let ops = self.ops();

        // Guard against a **backward** bracket — `previous_tips` ahead of
        // `post_tips`. The boundary is then made of *descendants* of the
        // walk's starting point, so it is never reached and the walk descends
        // to the root, reporting the whole history as "added". On a connected
        // instance every step is a permission-checked round-trip, so the cost
        // is O(history) fetches rather than a merely-wrong answer.
        //
        // Detected via entry height, which increases monotonically from parent
        // to child: every ancestor of a `post_tips` entry has height at most
        // `max(post heights)`, so if every boundary tip sits strictly above
        // that, none of them can ever be reached by the walk. Bounded by the
        // tip counts (both small), and works identically on a local and a
        // connected instance — unlike the backend-level reachability
        // primitive, which a remote handle cannot call.
        //
        // Nothing was *added* moving backward, so the answer is empty.
        //
        // Best-effort: if any tip cannot be resolved we skip the guard and
        // fall through to the normal walk rather than failing the caller. This
        // only detects the strictly-backward case; forked/incomparable cursors
        // still over-report, which is the documented conservative direction.
        if !boundary.is_empty() {
            let mut max_post: Option<u64> = None;
            let mut min_prev: Option<u64> = None;
            let mut resolved = true;
            for id in post_tips.tips() {
                match ops.get(id).await {
                    Ok(e) => max_post = Some(max_post.map_or(e.height(), |h| h.max(e.height()))),
                    Err(_) => {
                        resolved = false;
                        break;
                    }
                }
            }
            if resolved {
                for id in &boundary {
                    match ops.get(id).await {
                        Ok(e) => {
                            min_prev = Some(min_prev.map_or(e.height(), |h| h.min(e.height())))
                        }
                        Err(_) => {
                            resolved = false;
                            break;
                        }
                    }
                }
            }
            if resolved
                && let (Some(post_h), Some(prev_h)) = (max_post, min_prev)
                && prev_h > post_h
            {
                return Ok(Vec::new());
            }
        }

        // Walk parents from `post_tips`, collecting every ID until the boundary.
        // A non-boundary entry that's missing locally is a hard error — the
        // cursor references unknown state; boundary entries are never fetched.
        let mut added: HashMap<ID, Entry> = HashMap::new();
        let mut visited: HashSet<ID> = HashSet::new();
        let mut queue: VecDeque<ID> = post_tips.tips().iter().cloned().collect();
        while let Some(id) = queue.pop_front() {
            if boundary.contains(&id) || !visited.insert(id.clone()) {
                continue;
            }
            let entry = ops.get(&id).await?;
            for p in entry.parents().unwrap_or_default() {
                queue.push_back(p);
            }
            added.insert(id, entry);
        }

        // 3. Topo sort the added set (Kahn's, scoped). Parents outside
        //    the set are pre-observed boundary entries and don't count
        //    toward in-degree.
        let mut in_degree: HashMap<ID, usize> = HashMap::with_capacity(added.len());
        let mut children: HashMap<ID, Vec<ID>> = HashMap::new();
        for (id, entry) in &added {
            let mut d = 0usize;
            for p in entry.parents().unwrap_or_default() {
                if added.contains_key(&p) {
                    d += 1;
                    children.entry(p).or_default().push(id.clone());
                }
            }
            in_degree.insert(id.clone(), d);
        }
        let mut topo_queue: VecDeque<ID> = in_degree
            .iter()
            .filter(|&(_, &d)| d == 0)
            .map(|(id, _)| id.clone())
            .collect();
        let mut order: Vec<ID> = Vec::with_capacity(added.len());
        while let Some(id) = topo_queue.pop_front() {
            if let Some(kids) = children.get(&id) {
                for kid in kids {
                    let d = in_degree.get_mut(kid).expect("in_degree entry exists");
                    *d -= 1;
                    if *d == 0 {
                        topo_queue.push_back(kid.clone());
                    }
                }
            }
            order.push(id);
        }

        Ok(order)
    }

    /// Attempt to verify every `Unverified` entry in this database.
    ///
    /// For each `Unverified` entry, reconstruct the `_settings` it pins
    /// (see [`Self::get_historical_settings_for_entry`]) and validate its
    /// signature + permissions against that:
    ///
    /// - an ancestor is `Failed` → this entry is `Failed` too (quarantine
    ///   propagates down the branch);
    /// - an ancestor is still `Unverified`, or not held locally yet (partial
    ///   sync) → left `Unverified` (retried once the ancestor verifies / the
    ///   missing entry arrives);
    /// - main or effective Store height not strictly greater than its Verified parent's → `Failed`;
    /// - named Store parents outside main ancestry, the database or the Store → `Failed`;
    /// - `_settings` parents differ from the complete causal settings frontier → `Failed`;
    /// - pinned `_settings` not fully held locally → left `Unverified`
    ///   (a later pass retries once the set syncs in);
    /// - signature + permissions valid → promoted to `Verified`;
    /// - definitively invalid → marked `Failed` (dropped from reads).
    ///
    /// Verification is **prefix-closed**: an entry is `Verified` only if its
    /// entire ancestor history is `Verified`. It is therefore impossible for a
    /// tip to be `Verified` while one of its ancestors is not, which is what
    /// makes the Verified set ancestor-closed (see [`Self::allow_unverified`]).
    ///
    /// Already-`Verified` entries are never demoted by this pass. An explicit
    /// offline backend trust reset can clear all statuses before a rule upgrade.
    /// Local-only — verification is a per-node decision
    /// and is never delegated to a peer.
    pub async fn verify(&self) -> Result<VerifyReport> {
        self.verify_with_source(WriteSource::Remote).await
    }

    pub(crate) async fn verify_with_source(&self, source: WriteSource) -> Result<VerifyReport> {
        use std::collections::{HashMap, HashSet, VecDeque};

        let instance = self.instance()?;

        // Hold the per-tree write lock through frontier publication so the
        // pass is ordered with concurrent writes. Callers must not hold this
        // lock when calling `verify`. (The two main callers,
        // `put_remote_entries` and the service `SubmitSignedEntry`
        // handler, release their own lock before calling verify.)
        let guard = instance.tree_lock(self.root_id()).lock_owned().await;

        // Suppress the access-time auto-verify hook for the whole pass:
        // validation reads the database (delegation → settings → tips) and
        // must not recurse back into verification.
        let mut report = VerifyReport::default();
        let verification = IN_VERIFY
            .scope(true, async {
                let backend = instance.require_local_engine()?;

                // 1. Outer boundary of the Unverified region: raw DAG
                //    tips. (Failed/Verified tips both terminate the walk
                //    below; no pre-filter needed.)
                let raw_tips = backend.snapshot(self.root_id()).await?;

                // 2. Walk parents from those tips, collecting the
                //    Unverified region. `Verified` and `Failed` entries
                //    are the inner boundary — by prefix-closure their
                //    ancestors are already settled. Demotions cascade
                //    through `Instance::demote_to_unverified`, so a
                //    `Verified` entry hiding an `Unverified` descendant
                //    cannot occur and we never need to descend past
                //    a Verified entry.
                let mut unverified: HashMap<ID, Entry> = HashMap::new();
                let mut visited: HashSet<ID> = HashSet::new();
                let mut queue: VecDeque<ID> = raw_tips.tips().iter().cloned().collect();
                while let Some(id) = queue.pop_front() {
                    if !visited.insert(id.clone()) {
                        continue;
                    }
                    let status = match backend.get_verification_status(&id).await {
                        Ok(s) => s,
                        // Tree-internal reference we don't hold yet
                        // (partial sync): skip; descendants stay
                        // Unverified and a later pass picks them up
                        // once the parent arrives.
                        Err(e) if e.is_not_found() => continue,
                        Err(e) => return Err(e),
                    };
                    match status {
                        VerificationStatus::Verified | VerificationStatus::Failed => continue,
                        VerificationStatus::Unverified => {
                            let entry = backend.get(&id).await?;
                            for p in entry.parents().unwrap_or_default() {
                                queue.push_back(p);
                            }
                            unverified.insert(id, entry);
                        }
                    }
                }

                // 3. Topo-sort the Unverified subgraph (Kahn's,
                //    scoped). Parents outside the set are pre-settled
                //    boundary entries and don't contribute to
                //    in-degree.
                let mut in_degree: HashMap<ID, usize> = HashMap::with_capacity(unverified.len());
                let mut children: HashMap<ID, Vec<ID>> = HashMap::new();
                for (id, entry) in &unverified {
                    let mut d = 0usize;
                    for p in entry.parents().unwrap_or_default() {
                        if unverified.contains_key(&p) {
                            d += 1;
                            children.entry(p).or_default().push(id.clone());
                        }
                    }
                    in_degree.insert(id.clone(), d);
                }
                let mut topo_queue: VecDeque<ID> = in_degree
                    .iter()
                    .filter(|&(_, &d)| d == 0)
                    .map(|(id, _)| id.clone())
                    .collect();
                let mut order: Vec<ID> = Vec::with_capacity(unverified.len());
                while let Some(id) = topo_queue.pop_front() {
                    order.push(id.clone());
                    if let Some(kids) = children.get(&id) {
                        for kid in kids {
                            let d = in_degree.get_mut(kid).expect("in_degree entry exists");
                            *d -= 1;
                            if *d == 0 {
                                topo_queue.push_back(kid.clone());
                            }
                        }
                    }
                }

                // 4. Process parents-before-children. Same per-entry
                //    logic as the legacy `get_tree`-walk verify, just
                //    bounded to the Unverified region.
                let mut dependencies: HashMap<ID, HashSet<ID>> = HashMap::new();
                for id in &order {
                    let entry = unverified.get(id).expect("topo id is in set");
                    match self.get_historical_settings_for_entry(entry).await? {
                        PinnedSettings::Incomplete => report.still_unverified += 1,
                        PinnedSettings::Invalid => {
                            backend
                                .update_verification_status(id, VerificationStatus::Failed)
                                .await?;
                            report.failed += 1;
                        }
                        PinnedSettings::Complete(auth_settings) => {
                            let mut validator = AuthValidator::new();
                            let valid = match validator
                                .validate_entry(entry, &auth_settings, Some(&instance))
                                .await
                            {
                                Ok(valid) => valid,
                                Err(Error::Auth(e)) if e.is_delegated_tree_unsynced() => {
                                    if let AuthError::DelegatedTreeUnsynced { tree_id, missing } =
                                        e.as_ref()
                                    {
                                        dependencies
                                            .entry(tree_id.clone())
                                            .or_default()
                                            .extend(missing.iter().cloned());
                                    }
                                    report.still_unverified += 1;
                                    continue;
                                }
                                Err(e) => return Err(e),
                            };
                            if valid {
                                backend
                                    .update_verification_status(id, VerificationStatus::Verified)
                                    .await?;
                                report.verified += 1;
                            } else {
                                backend
                                    .update_verification_status(id, VerificationStatus::Failed)
                                    .await?;
                                report.failed += 1;
                            }
                        }
                    }
                }

                report.dependencies = dependencies
                    .into_iter()
                    .map(|(database_id, missing)| {
                        let mut missing: Vec<_> = missing.into_iter().collect();
                        missing.sort();
                        VerificationDependency {
                            database_id,
                            missing,
                        }
                    })
                    .collect();
                report
                    .dependencies
                    .sort_by(|a, b| a.database_id.cmp(&b.database_id));

                Ok(())
            })
            .await;

        // Status updates commit individually. Publish any earlier promotions
        // or rejections even if the pass hit a later error. Rejections can
        // move the opt-in frontier, but only promotions trigger sync hooks.
        let publication = if verification.is_ok() || report.verified > 0 || report.failed > 0 {
            instance
                .publish_write(guard, self.root_id(), source, report.verified > 0)
                .await
        } else {
            Ok(())
        };
        verification.and(publication)?;

        Ok(report)
    }

    // === DATABASE QUERIES ===

    /// Get all entries in this database.
    ///
    /// ⚠️ **Warning**: This method loads all entries into memory. Use with caution on large databases.
    /// Consider using `snapshot()` or `get_tip_entries()` for more efficient access patterns.
    ///
    /// # Returns
    /// A `Result` containing a vector of all `Entry` objects in the database
    pub async fn get_all_entries(&self) -> Result<Vec<Entry>> {
        let instance = self.instance()?;
        instance.require_local_engine()?.get_tree(&self.root).await
    }
}
