//! Transaction system for atomic database modifications
//!
//! This module provides the transaction API for making atomic changes to an Eidetica database.
//! Transactions ensure that all changes within a transaction are applied atomically and maintain
//! proper parent-child relationships in the Merkle-CRDT DAG structure.
//!
//! # Subtree Parent Management
//!
//! One of the critical responsibilities of the transaction system is establishing proper
//! subtree parent relationships. When a store (subtree) is accessed for the first time
//! in a transaction, the system must determine the correct parent entries for that subtree.
//! This involves:
//!
//! 1. Fixing the main-parent boundary at transaction creation
//! 2. Finding all unconsumed Store contributions in that main ancestry
//! 3. Selecting those Store tips as the authored parents (empty for no history)
//!
//! This selection default is not ordinary Store validation: a received write
//! may omit observed tips or start an independent Store branch. `_settings`
//! writes and signed pins retain exact causal-frontier validation.

mod attribution;
pub(crate) use attribution::WriterCache;
pub mod errors;

#[cfg(test)]
mod structured_tests;
#[cfg(test)]
mod tests;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

pub use errors::TransactionError;
use serde::{Deserialize, Serialize};

use crate::{
    Database, Error, Instance, Result, Snapshot, Store,
    auth::{
        AuthSettings,
        crypto::PrivateKey,
        types::{AuthInfo, SigKey},
        validation::AuthValidator,
    },
    backend::{RecordMutations, RecordRange, RecordView, VerificationStatus},
    constants::{ENTRY_TIMESTAMPS, INDEX, ROOT, SETTINGS},
    crdt::{CRDT, Codec, Doc, doc::Value},
    entry::{Entry, EntryBuilder, ID},
    height::HeightStrategy,
    instance::WriteSource,
    store::{ProjectionDescriptor, RecordProjection, Registry, SettingsStore, StoreError, state},
};

#[cfg(test)]
type SnapshotPause = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);

/// Trait for encrypting/decrypting subtree data transparently
///
/// Encryptors are registered with a Transaction for specific subtrees, allowing
/// transparent encryption/decryption at the transaction boundary. When an encryptor
/// is registered:
///
/// - `get_full_state()` decrypts each historical entry before CRDT merging
/// - `get_local_data()` returns plaintext (cached in EntryBuilder)
/// - `update_subtree()` stores plaintext in cache, encrypted on commit
///
/// This ensures proper CRDT merge semantics while keeping data encrypted at rest.
///
/// # Wire Format
///
/// The trait operates on raw bytes, allowing implementations to define their own
/// wire format. For example, AES-GCM implementations typically use `nonce || ciphertext`.
/// Entry subtree payloads are opaque bytes, so ciphertext is stored verbatim with no
/// additional encoding.
///
/// # Example
///
/// ```rust,ignore
/// struct PasswordEncryptor { /* ... */ }
///
/// impl Encryptor for PasswordEncryptor {
///     fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
///         let (nonce, ct) = ciphertext.split_at(12);
///         // decrypt with nonce and ciphertext...
///     }
///
///     fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
///         let nonce = generate_nonce();
///         let ct = encrypt(plaintext, &nonce);
///         // return nonce || ciphertext
///     }
/// }
/// ```
pub(crate) trait Encryptor: Send + Sync {
    /// Decrypt ciphertext bytes to plaintext bytes
    ///
    /// # Arguments
    /// * `ciphertext` - Encrypted data in implementation-defined format
    ///
    /// # Returns
    /// Plaintext bytes in whatever format the wrapped store produces (e.g.
    /// JSON for `DocStore`/`Table`, binary Yrs updates for `YDoc`).
    fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>>;

    /// Open the protected inner Type and config of one historical outer
    /// registration, without falling back to the current one.
    fn inner_registration(&self, _outer_type: &str, _outer_config: &Doc) -> Result<(String, Doc)> {
        Err(crate::store::schema::invalid(
            "historical wrapped registration unavailable",
        ))
    }

    /// Encrypt plaintext bytes to ciphertext bytes
    ///
    /// # Arguments
    /// * `plaintext` - Bytes to encrypt; format is whatever the wrapped store
    ///   produces (JSON, binary CRDT update, etc.). The Encryptor itself does
    ///   not interpret the bytes.
    ///
    /// # Returns
    /// Encrypted data in implementation-defined format
    fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>>;

    fn physical_record_key(&self, logical_key: &[u8]) -> Result<Vec<u8>> {
        Ok(logical_key.to_vec())
    }

    fn encrypt_record(&self, _logical_key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        self.encrypt(plaintext)
    }

    fn decrypt_record(&self, physical_key: &[u8], ciphertext: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        Ok((physical_key.to_vec(), self.decrypt(ciphertext)?))
    }

    fn projection_descriptor(&self, descriptor: ProjectionDescriptor) -> ProjectionDescriptor {
        descriptor
    }
}

/// Metadata structure for entries
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct EntryMetadata {
    /// Snapshot of the `_settings` subtree at the time this entry was created.
    /// This is the entry's **pin**: the exact `_settings` state its
    /// signature must be validated against. It must equal the independently
    /// derived causal pre-write settings frontier, not a signer-selected subset.
    /// Verification still requires whole Entries and complete main ancestry.
    ///
    /// Wire name remains `settings_tips` for on-disk stability — `Snapshot`
    /// serializes as a bare ID array, identical to the legacy `Vec<ID>` shape.
    #[serde(rename = "settings_tips")]
    pub(crate) settings_snapshot: Snapshot,
    /// Random entropy for ensuring unique IDs for root entries
    pub(crate) entropy: Option<u64>,
    // Read only via Entry::committed_at_ms. Verification must not interpret it.
    #[serde(skip_deserializing, skip_serializing_if = "Option::is_none")]
    ts: Option<u64>,
}

/// Represents a single, atomic transaction for modifying a `Database`.
///
/// An `Transaction` encapsulates a mutable `EntryBuilder` being constructed. Users interact with
/// specific `Store` instances obtained via `Transaction::get_store` to stage changes.
/// All staged changes across different subtrees within the transaction are recorded
/// in the internal `EntryBuilder`.
///
/// When `commit()` is called, the transaction:
/// 1. Finalizes the `EntryBuilder` by building an immutable `Entry`
/// 2. Calculates the entry's content-addressable ID
/// 3. Ensures the correct parent links are set based on the tree's state
/// 4. Removes any empty subtrees that didn't have data staged
/// 5. Signs the entry if authentication is configured
/// 6. Persists the resulting immutable `Entry` to the backend
///
/// `Transaction` instances are typically created via `Database::new_transaction()`.
#[derive(Clone)]
pub struct Transaction {
    /// The entry builder being modified, wrapped in Option to support consuming on commit
    entry_builder: Arc<Mutex<Option<EntryBuilder>>>,
    /// The database this transaction belongs to
    db: Database,
    /// Provided signing key paired with its auth identity
    provided_signing_key: Option<(PrivateKey, SigKey)>,
    /// Pin the Capture connection across Store and transaction clones.
    #[cfg(all(unix, feature = "service-read-v1"))]
    pub(crate) submit_v1: Option<Arc<crate::service::read_v1::ReadClient>>,
    /// Registered encryptors for transparent encryption/decryption of specific subtrees
    /// Maps subtree name -> encryptor implementation
    /// When an encryptor is registered, the transaction automatically encrypts writes
    /// and decrypts reads for that subtree
    encryptors: Arc<Mutex<HashMap<String, Arc<dyn Encryptor>>>>,
    /// When true, `get_store` rejects any `_`-prefixed subtree name. Used by
    /// `Database::create_with_init` to keep its init callback from opening the
    /// system subtrees (`_settings`, `_root`, `_index`) that `create_with_init`
    /// itself manages. Legitimate internal paths — `get_index()` (via
    /// `Registry::new` → `DocStore::load`) and `Store::register`'s own
    /// `_index` updates — bypass `get_store` and remain unaffected.
    system_subtrees_locked: Arc<AtomicBool>,
    record_mutations: Arc<Mutex<HashMap<String, RecordMutations>>>,
    logical_record_mutations: Arc<Mutex<HashMap<String, RecordMutations>>>,
    record_views: Arc<Mutex<HashMap<String, RecordView>>>,
    /// Captured Store boundaries which declined optional retention.
    record_bypass: Arc<Mutex<HashSet<String>>>,
    native_writers: Arc<Mutex<NativeWriters>>,
    structured_staging: Arc<Mutex<HashMap<String, attribution::StagedContribution>>>,
    structured_config_writers: Arc<Mutex<HashMap<String, BTreeSet<&'static str>>>>,
    literal_registrations: Arc<Mutex<HashSet<String>>>,
    #[cfg(test)]
    snapshot_pause: Arc<Mutex<Option<SnapshotPause>>>,
}

type NativeWriters = HashMap<String, Vec<fn(&str) -> bool>>;

/// RAII guard returned by [`Transaction::lock_system_subtrees`]. Releases the
/// lock on drop, covering early-return-via-`?` and panic-unwind alike.
pub(crate) struct SystemSubtreeLockGuard {
    flag: Arc<AtomicBool>,
}

impl Drop for SystemSubtreeLockGuard {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

impl Transaction {
    /// Creates a new atomic transaction for a specific `Database` anchored at a snapshot.
    ///
    /// Initializes an internal `EntryBuilder` with its main parent pointers set to the
    /// snapshot's tips instead of the database's current state. This allows creating
    /// transactions that branch from specific points in the database history (e.g.
    /// diamond patterns).
    ///
    /// # Arguments
    /// * `database` - The `Database` this transaction will modify.
    /// * `snapshot` - The snapshot to anchor the transaction at. Must contain at least one tip,
    ///   unless this transaction is creating the database's root entry.
    pub(crate) async fn new_at(database: &Database, snapshot: &Snapshot) -> Result<Self> {
        let tips = snapshot.tips();
        // Validate that tips are not empty, unless we're creating the root entry
        if tips.is_empty() {
            // Check if this is a root entry creation by seeing if the database root exists in backend
            let root_exists = database.ops().get(database.root_id()).await.is_ok();

            if root_exists {
                return Err(TransactionError::EmptyTipsNotAllowed.into());
            }
            // If root doesn't exist, this is valid (creating the root entry)
        }

        // Validate that all tips belong to the same tree
        let backend = database.ops();
        for tip_id in tips {
            let entry = backend.get(tip_id).await?;
            if !entry.in_tree(database.root_id()) {
                return Err(TransactionError::InvalidTip {
                    tip_id: tip_id.clone(),
                }
                .into());
            }
        }

        // Start with a basic entry linked to the database's root.
        // Data and parents will be filled based on the transaction type.
        let mut builder = Entry::builder(database.root_id().clone());

        // Use the provided tips as parents (only if not empty)
        if !tips.is_empty() {
            builder.set_parents_mut(tips.to_vec());
        }

        Ok(Self {
            entry_builder: Arc::new(Mutex::new(Some(builder))),
            db: database.clone(),
            provided_signing_key: None,
            #[cfg(all(unix, feature = "service-read-v1"))]
            submit_v1: None,
            encryptors: Arc::new(Mutex::new(HashMap::new())),
            system_subtrees_locked: Arc::new(AtomicBool::new(false)),
            record_mutations: Arc::new(Mutex::new(HashMap::new())),
            logical_record_mutations: Arc::new(Mutex::new(HashMap::new())),
            record_views: Arc::new(Mutex::new(HashMap::new())),
            record_bypass: Arc::new(Mutex::new(HashSet::new())),
            native_writers: Arc::default(),
            structured_staging: Arc::new(Mutex::new(HashMap::new())),
            structured_config_writers: Arc::new(Mutex::new(HashMap::new())),
            literal_registrations: Arc::new(Mutex::new(HashSet::new())),
            #[cfg(test)]
            snapshot_pause: Arc::new(Mutex::new(None)),
        })
    }

    /// Lock the system subtrees (`_settings`, `_root`, `_index`) for the
    /// returned guard's lifetime.
    ///
    /// While the guard is live, [`Self::get_store`] rejects any subtree name
    /// beginning with `_` (the system-subtree prefix). Used by
    /// [`Database::create_with_init`] to guard its init callback against
    /// clobbering `_settings`/`_root`/`_index`, all of which `create_with_init`
    /// manages itself or via a dedicated accessor. The lock releases on the
    /// guard's `Drop`, so it covers both early-return-via-`?` and panic-unwind
    /// paths.
    ///
    /// The lock is process-local state on the (cloned-by-Arc) transaction;
    /// clones share the same flag. Legitimate internal paths — `get_index()`
    /// (via `Registry::new` → `DocStore::load`) and `Store::register`'s own
    /// `_index` writes — bypass `get_store` and are unaffected.
    pub(crate) fn lock_system_subtrees(&self) -> SystemSubtreeLockGuard {
        self.system_subtrees_locked.store(true, Ordering::Release);
        SystemSubtreeLockGuard {
            flag: self.system_subtrees_locked.clone(),
        }
    }

    /// Set signing key directly for user context (internal API).
    ///
    /// This method is used when a Database has a key attached
    /// (via `Database::open().with_key()`). The provided SigningKey is already
    /// decrypted and ready to use, eliminating the need for backend key lookup.
    ///
    /// # Arguments
    /// * `signing_key` - The decrypted signing key from AccountKeyManager
    /// * `identity` - The SigKey identity used in database auth settings
    pub(crate) fn set_provided_key(&mut self, signing_key: PrivateKey, identity: SigKey) {
        self.provided_signing_key = Some((signing_key, identity));
    }

    /// Get current time as RFC3339 string.
    ///
    /// Delegates to the underlying instance's clock.
    pub(crate) fn now_rfc3339(&self) -> Result<String> {
        Ok(self.db.instance()?.clock().now_rfc3339())
    }

    /// Register an encryptor for transparent encryption/decryption of a specific subtree.
    ///
    /// Once registered, the transaction will automatically:
    /// - Decrypt each historical entry before CRDT merging in `get_full_state()`
    /// - Return plaintext data from `get_local_data()` (cached in EntryBuilder)
    /// - Encrypt plaintext data before persisting in `commit()`
    ///
    /// This ensures proper CRDT merge semantics while keeping data encrypted at rest.
    ///
    /// # Arguments
    /// * `subtree` - The name of the subtree to encrypt/decrypt
    /// * `encryptor` - The encryptor implementation to use
    ///
    /// # Example
    ///
    /// For password-based encryption, use [`PasswordStore`] which handles
    /// encryptor registration automatically:
    ///
    /// ```rust,ignore
    /// let mut encrypted = tx.get_store::<PasswordStore<DocStore>>("secrets")?;
    /// encrypted.initialize("my_password", Doc::new())?;
    ///
    /// // PasswordStore registers the encryptor internally
    /// let docstore = encrypted.inner()?;
    /// ```
    ///
    /// For custom encryption, implement the [`Encryptor`] trait:
    ///
    /// ```rust,ignore
    /// struct MyEncryptor { /* ... */ }
    /// impl Encryptor for MyEncryptor {
    ///     fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> { /* ... */ }
    ///     fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> { /* ... */ }
    /// }
    ///
    /// transaction.register_encryptor("secrets", Box::new(MyEncryptor::new()))?;
    /// ```
    ///
    /// [`PasswordStore`]: crate::store::PasswordStore
    /// [`Encryptor`]: crate::Encryptor
    pub(crate) fn register_encryptor(
        &self,
        subtree: impl Into<String>,
        encryptor: Box<dyn Encryptor>,
    ) -> Result<()> {
        let builder = self.entry_builder.lock().unwrap();
        if builder.is_none() {
            return Err(TransactionError::TransactionAlreadyCommitted.into());
        }
        self.encryptors
            .lock()
            .unwrap()
            .insert(subtree.into(), Arc::from(encryptor));
        Ok(())
    }

    fn physical_record_key(&self, store: &str, logical_key: &[u8]) -> Result<Vec<u8>> {
        self.encryptors.lock().unwrap().get(store).map_or_else(
            || Ok(logical_key.to_vec()),
            |encryptor| encryptor.physical_record_key(logical_key),
        )
    }

    fn encrypt_record(&self, store: &str, logical_key: &[u8], value: &[u8]) -> Result<Vec<u8>> {
        self.encryptors.lock().unwrap().get(store).map_or_else(
            || Ok(value.to_vec()),
            |encryptor| encryptor.encrypt_record(logical_key, value),
        )
    }

    fn decrypt_record(&self, store: &str, key: &[u8], value: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        self.encryptors.lock().unwrap().get(store).map_or_else(
            || Ok((key.to_vec(), value.to_vec())),
            |encryptor| encryptor.decrypt_record(key, value),
        )
    }

    pub(crate) fn database_id(&self) -> &ID {
        self.db.root_id()
    }

    /// Decrypt bytes if an encryptor is registered, otherwise return them unchanged.
    ///
    /// This is used throughout Transaction to transparently decrypt encrypted payloads
    /// before deserializing into CRDT types.
    fn decrypt_if_needed(&self, subtree: &str, data: &[u8]) -> Result<Vec<u8>> {
        if let Some(encryptor) = self.encryptors.lock().unwrap().get(subtree) {
            encryptor.decrypt(data)
        } else {
            Ok(data.to_vec())
        }
    }

    /// Encrypt bytes if an encryptor is registered for the subtree, otherwise return them unchanged.
    fn encrypt_if_needed(&self, subtree: &str, plaintext: &[u8]) -> Result<Vec<u8>> {
        if let Some(encryptor) = self.encryptors.lock().unwrap().get(subtree) {
            encryptor.encrypt(plaintext)
        } else {
            Ok(plaintext.to_vec())
        }
    }

    /// Get a SettingsStore handle for the settings subtree within this transaction.
    ///
    /// This method returns a `SettingsStore` that provides specialized access to the `_settings` subtree,
    /// allowing you to read and modify settings data within this atomic transaction.
    /// The DocStore automatically merges historical settings from the database with any
    /// staged changes in this transaction.
    ///
    /// # Returns
    ///
    /// Returns a `Result<SettingsStore>` that can be used to:
    /// - Read current settings values (including both historical and staged data)
    /// - Stage new settings changes within this transaction
    /// - Access nested settings structures
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// # use eidetica::Database;
    /// # async fn example(database: Database) -> eidetica::Result<()> {
    /// let txn = database.new_transaction().await?;
    /// let settings = txn.get_settings()?;
    ///
    /// // Read a setting
    /// if let Ok(name) = settings.get_name().await {
    ///     println!("Database name: {}", name);
    /// }
    ///
    /// // Modify a setting
    /// settings.set_name("Updated Database Name").await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Unable to create the SettingsStore for the settings subtree
    /// - Operation has already been committed
    pub fn get_settings(&self) -> Result<SettingsStore> {
        // Create a SettingsStore for the settings subtree
        SettingsStore::new(self)
    }

    /// Gets a handle to the Index for managing subtree registry and metadata.
    ///
    /// The Index provides access to the `_index` subtree, which stores metadata
    /// about all subtrees in the database including their type identifiers and configurations.
    ///
    /// # Returns
    ///
    /// A `Result<Registry>` containing the handle for managing the index.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Unable to create the Registry for the _index subtree
    /// - Operation has already been committed
    pub async fn get_index(&self) -> Result<Registry> {
        Registry::new(self, INDEX).await
    }

    /// Set the tree root field for the entry being built.
    ///
    /// Called by `Database::create()` to override the placeholder root with
    /// `ID::default()`, making the entry a proper top-level root.
    ///
    /// # Arguments
    /// * `root` - The tree root ID to set (use `ID::default()` for top-level roots)
    pub(crate) fn set_entry_root(&self, root: ID) -> Result<()> {
        let mut builder_ref = self.entry_builder.lock().unwrap();
        let builder = builder_ref
            .as_mut()
            .ok_or(TransactionError::TransactionAlreadyCommitted)?;
        builder.set_root_mut(root);
        Ok(())
    }

    /// Set entropy in the entry metadata.
    ///
    /// This is used during database creation to ensure unique IDs for databases
    /// even when they have identical settings.
    ///
    /// # Arguments
    /// * `entropy` - Random entropy value
    pub(crate) fn set_metadata_entropy(&self, entropy: u64) -> Result<()> {
        let mut builder_ref = self.entry_builder.lock().unwrap();
        let builder = builder_ref
            .as_mut()
            .ok_or(TransactionError::TransactionAlreadyCommitted)?;

        // Parse existing metadata if present, or create new
        let mut metadata = builder
            .metadata()
            .and_then(|m| serde_json::from_slice::<EntryMetadata>(m).ok())
            .unwrap_or(EntryMetadata {
                settings_snapshot: Snapshot::EMPTY,
                entropy: None,
                ts: None,
            });

        // Set entropy
        metadata.entropy = Some(entropy);

        // Serialize and set metadata
        let metadata_json = serde_json::to_vec(&metadata)?;
        builder.set_metadata_mut(metadata_json);

        Ok(())
    }

    /// Stages an update for a specific subtree within this atomic transaction.
    ///
    /// This method is primarily intended for internal use by `Store` implementations
    /// (like `DocStore::set`). It records the serialized `data` for the given `subtree`
    /// name within the transaction's internal `EntryBuilder`.
    ///
    /// If this is the first modification to the named subtree within this transaction,
    /// it also fetches and records the tips reachable from this transaction's parent
    /// snapshot to set the correct `subtree_parents` for the new entry.
    ///
    /// # Arguments
    /// * `subtree` - The name of the subtree to update.
    /// * `data` - The serialized CRDT data to stage for the subtree.
    ///
    /// # Returns
    /// A `Result<()>` indicating success or an error.
    pub(crate) async fn update_subtree(
        &self,
        subtree: impl AsRef<str>,
        data: impl Into<Vec<u8>>,
    ) -> Result<()> {
        self.stage_subtree(subtree.as_ref(), data.into(), None)
            .await
    }

    pub(crate) async fn stage_subtree(
        &self,
        subtree: &str,
        data: Vec<u8>,
        writer: Option<fn(&str) -> bool>,
    ) -> Result<()> {
        // Use the transaction's immutable parent boundary, never the current tips.
        self.init_subtree_parents(subtree).await?;

        // Now update the builder
        let mut builder_ref = self.entry_builder.lock().unwrap();
        let builder = builder_ref
            .as_mut()
            .ok_or(TransactionError::TransactionAlreadyCommitted)?;

        builder.set_subtree_data_mut(subtree.to_string(), data);
        if let Some(writer) = writer {
            self.track_native_writer(subtree, writer);
        }
        Ok(())
    }

    // Called under the builder lock, alongside the mutation. A later handle
    // must not vouch for edits from another writer in the same Entry.
    fn track_native_writer(&self, store: &str, writer: fn(&str) -> bool) {
        if matches!(store, INDEX | SETTINGS | ROOT) {
            return;
        }
        let mut writers = self.native_writers.lock().unwrap();
        let checks = writers.entry(store.to_owned()).or_default();
        if !checks
            .iter()
            .any(|check| std::ptr::fn_addr_eq(*check, writer))
        {
            checks.push(writer);
        }
    }

    pub(crate) fn stage_record(
        &self,
        store: &str,
        writer: fn(&str) -> bool,
        projection: &dyn RecordProjection<Doc>,
        key: Vec<u8>,
        value: Option<Vec<u8>>,
    ) -> Result<()> {
        let builder = self.entry_builder.lock().unwrap();
        if builder.is_none() {
            return Err(TransactionError::TransactionAlreadyCommitted.into());
        }
        let Some(key) = projection.normalize_record_key(&key)? else {
            return Ok(());
        };
        // The delta is encoded after freeze, but its writer must freeze now.
        self.track_native_writer(store, writer);
        let conflicting_keys = {
            let mut staged = self.logical_record_mutations.lock().unwrap();
            let mutations = staged.entry(store.to_string()).or_default();
            let conflicting_keys = mutations
                .keys()
                .filter(|staged_key| projection.staged_keys_conflict(staged_key, &key))
                .cloned()
                .collect::<Vec<_>>();
            mutations.retain(|staged_key, _| !conflicting_keys.contains(staged_key));
            mutations.insert(key.clone(), value.clone());
            conflicting_keys
        };
        let physical_key = self.physical_record_key(store, &key)?;
        let conflicting_physical_keys = conflicting_keys
            .iter()
            .map(|key| self.physical_record_key(store, key))
            .collect::<Result<Vec<_>>>()?;
        let value = value
            .map(|value| self.encrypt_record(store, &key, &value))
            .transpose()?;
        let mut record_mutations = self.record_mutations.lock().unwrap();
        let mutations = record_mutations.entry(store.to_string()).or_default();
        mutations.retain(|staged_key, _| !conflicting_physical_keys.contains(staged_key));
        mutations.insert(physical_key, value);
        Ok(())
    }

    pub(crate) async fn record_get(
        &self,
        store: &str,
        projection: &dyn RecordProjection<Doc>,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        let Some(key) = projection.normalize_record_key(key)? else {
            return Ok(None);
        };
        if let Some(mutations) = self.logical_record_mutations.lock().unwrap().get(store) {
            if let Some(value) = mutations.get(&key) {
                return Ok(value.clone());
            }
            if mutations
                .keys()
                .any(|staged_key| projection.staged_key_shadows_cached(staged_key, &key))
            {
                return Ok(None);
            }
        }
        let physical_key = self.physical_record_key(store, &key)?;
        for _ in 0..2 {
            let result = async {
                let view = self.record_view(store, projection).await?;
                self.db
                    .ops()
                    .store_state_record_get(&view, &physical_key)
                    .await
            }
            .await;
            match result {
                Err(error) if error.is_invalid_store_state_view() => {
                    self.record_views.lock().unwrap().remove(store);
                }
                Err(error) if error.is_optional_store_state_unavailable() => break,
                result => {
                    return result?.map_or(Ok(None), |value| {
                        self.decrypt_record(store, &physical_key, &value)
                            .map(|(_, value)| Some(value))
                    });
                }
            }
        }
        self.record_bypass.lock().unwrap().insert(store.to_string());
        self.record_get_from_history(store, &key).await
    }

    pub(crate) fn record_has_staged_descendant(
        &self,
        store: &str,
        projection: &dyn RecordProjection<Doc>,
        key: &[u8],
    ) -> Result<bool> {
        let Some(key) = projection.normalize_record_key(key)? else {
            return Ok(false);
        };
        Ok(self
            .logical_record_mutations
            .lock()
            .unwrap()
            .get(store)
            .is_some_and(|mutations| {
                mutations.iter().any(|(staged_key, value)| {
                    value.is_some() && projection.staged_key_descends_from(staged_key, &key)
                })
            }))
    }

    pub(crate) async fn record_scan(
        &self,
        store: &str,
        projection: &dyn RecordProjection<Doc>,
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<crate::backend::RecordPage> {
        if limit == 0 {
            return Ok(crate::backend::RecordPage::default());
        }
        for _ in 0..2 {
            let result = async {
                let view = self.record_view(store, projection).await?;
                self.record_scan_with_view(store, projection, &view, after, limit)
                    .await
            }
            .await;
            match result {
                Err(error) if error.is_invalid_store_state_view() => {
                    // Discard the entire partially collected page; retry from
                    // the caller's original cursor, never splice generations.
                    self.record_views.lock().unwrap().remove(store);
                }
                Err(error) if error.is_optional_store_state_unavailable() => break,
                result => return result,
            }
        }
        self.record_bypass.lock().unwrap().insert(store.to_string());
        self.record_scan_from_history(store, projection, after, limit)
            .await
    }

    async fn record_scan_with_view(
        &self,
        store: &str,
        projection: &dyn RecordProjection<Doc>,
        view: &RecordView,
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<crate::backend::RecordPage> {
        let logical_mutations = self
            .logical_record_mutations
            .lock()
            .unwrap()
            .get(store)
            .cloned()
            .unwrap_or_default();
        let mutations = self
            .record_mutations
            .lock()
            .unwrap()
            .get(store)
            .cloned()
            .unwrap_or_default();
        let mut merged = mutations
            .iter()
            .filter(|(key, value)| {
                value.is_some() && after.is_none_or(|after| key.as_slice() > after)
            })
            .map(|(key, value)| (key.clone(), value.clone().unwrap()))
            .collect::<BTreeMap<_, _>>();
        let mut backend_after = after.map(ToOwned::to_owned);
        let mut backend_has_more = true;
        let mut batch = limit;
        while backend_has_more {
            let page = self
                .db
                .ops()
                .store_state_record_scan(
                    view,
                    &RecordRange::default(),
                    backend_after.as_deref(),
                    batch,
                )
                .await?;
            // The service can trim a fetched batch to its byte budget. Avoid
            // repeatedly fetching the discarded tail, but ramp back up if
            // subsequent rows are smaller. Only `next` signals continuation.
            batch = if page.records.len() < batch {
                page.records.len().max(1)
            } else {
                batch.saturating_mul(2).min(limit)
            };
            for (physical_key, value) in page.records {
                let (logical_key, _) = self.decrypt_record(store, &physical_key, &value)?;
                if !logical_mutations.keys().any(|staged_key| {
                    projection.staged_key_shadows_cached(staged_key, &logical_key)
                }) {
                    merged.insert(physical_key, value);
                }
            }
            backend_after = page.next;
            backend_has_more = backend_after.is_some();
            let backend_reached_page_end = merged.keys().nth(limit).is_some_and(|page_end| {
                backend_after
                    .as_ref()
                    .is_some_and(|backend_after| backend_after >= page_end)
            });
            if backend_reached_page_end {
                break;
            }
        }
        let mut records = merged
            .into_iter()
            .take(limit.saturating_add(1))
            .collect::<Vec<_>>();
        let has_more = records.len() > limit || backend_has_more;
        records.truncate(limit);
        let next = has_more.then(|| records.last().unwrap().0.clone());
        for (key, value) in &mut records {
            (*key, *value) = self.decrypt_record(store, key, value)?;
        }
        Ok(crate::backend::RecordPage { records, next })
    }

    /// The corrective fallback deliberately folds captured history directly.
    /// It must not re-enter opaque caching after a row-cache refusal. This is
    /// not the bounded-history/streaming implementation.
    async fn record_history_doc(&self, store: &str) -> Result<Doc> {
        self.init_subtree_parents(store).await?;
        let parents = self
            .entry_builder
            .lock()
            .unwrap()
            .as_ref()
            .ok_or(TransactionError::TransactionAlreadyCommitted)?
            .subtree_parents(store)
            .unwrap_or_default();
        let entries = self
            .db
            .ops()
            .store_at(self.db.root_id(), store, &Snapshot::from(parents))
            .await?;
        self.fold_store_entries(store, &entries)
    }

    async fn record_get_from_history(&self, store: &str, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let state = self.record_history_doc(store).await?;
        Ok(state
            .get(std::str::from_utf8(key).map_err(|error| {
                TransactionError::StoreDeserializationFailed {
                    store: store.to_string(),
                    reason: error.to_string(),
                }
            })?)
            .and_then(Value::as_text)
            .map(|value| value.as_bytes().to_vec()))
    }

    async fn record_scan_from_history(
        &self,
        store: &str,
        projection: &dyn RecordProjection<Doc>,
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<crate::backend::RecordPage> {
        let state = self.record_history_doc(store).await?;
        let mut projected = RecordMutations::new();
        projection.project_delta(&state, &mut projected)?;
        let mutations = self
            .logical_record_mutations
            .lock()
            .unwrap()
            .get(store)
            .cloned()
            .unwrap_or_default();
        let mut records = projected
            .into_iter()
            .filter_map(|(key, value)| value.map(|value| (key, value)))
            .filter(|(cached_key, _)| {
                !mutations
                    .keys()
                    .any(|staged_key| projection.staged_key_shadows_cached(staged_key, cached_key))
            })
            .collect::<BTreeMap<_, _>>();
        for (key, value) in mutations {
            match value {
                Some(value) => {
                    records.insert(key, value);
                }
                None => {
                    records.remove(&key);
                }
            }
        }
        let mut records = records
            .into_iter()
            .map(|(logical_key, value)| {
                Ok((
                    self.physical_record_key(store, &logical_key)?,
                    (logical_key, value),
                ))
            })
            .collect::<Result<BTreeMap<_, _>>>()?
            .into_iter()
            .filter(|(physical_key, _)| after.is_none_or(|after| physical_key.as_slice() > after))
            .take(limit.saturating_add(1))
            .collect::<Vec<_>>();
        let has_more = records.len() > limit;
        records.truncate(limit);
        let next = has_more.then(|| records.last().unwrap().0.clone());
        let records = records
            .into_iter()
            .map(|(_, (logical_key, value))| (logical_key, value))
            .collect();
        Ok(crate::backend::RecordPage { records, next })
    }

    fn encrypted_projection_descriptor(
        &self,
        store: &str,
        descriptor: ProjectionDescriptor,
    ) -> ProjectionDescriptor {
        self.encryptors
            .lock()
            .unwrap()
            .get(store)
            .map_or(descriptor.clone(), |encryptor| {
                encryptor.projection_descriptor(descriptor)
            })
    }

    async fn publish_record_view(
        &self,
        store: &str,
        projection: &dyn RecordProjection<Doc>,
        request: crate::backend::StoreStateRequest,
        entries: &[Entry],
    ) -> Result<RecordView> {
        if !self.encryptors.lock().unwrap().contains_key(store) {
            return state::publish_records(
                self.db.ops(),
                request,
                entries
                    .iter()
                    .filter_map(|entry| entry.data(store).ok().map(|bytes| bytes.as_slice())),
                projection,
            )
            .await;
        }

        let token = self.db.ops().begin_store_state_staging(request).await?;
        let result = async {
            let mut logical = RecordMutations::new();
            for entry in entries {
                if let Ok(bytes) = entry.data(store) {
                    let plaintext = self.decrypt_if_needed(store, bytes)?;
                    let delta = Doc::decode(&plaintext)?;
                    projection.project_delta(&delta, &mut logical)?;
                }
            }
            logical.retain(|_, value| value.is_some());
            let mut physical = RecordMutations::new();
            for (key, value) in logical {
                if let Some(value) = value {
                    physical.insert(
                        self.physical_record_key(store, &key)?,
                        Some(self.encrypt_record(store, &key, &value)?),
                    );
                }
            }
            if !physical.is_empty() {
                self.db
                    .ops()
                    .stage_store_state_records(&token, physical)
                    .await?;
            }
            self.db.ops().publish_store_state(token.clone()).await
        }
        .await;
        if result.is_err() {
            let _ = self.db.ops().abort_store_state(token).await;
        }
        result
    }

    async fn record_view(
        &self,
        store: &str,
        projection: &dyn RecordProjection<Doc>,
    ) -> Result<RecordView> {
        if self.record_bypass.lock().unwrap().contains(store) {
            return Err(crate::backend::BackendError::StoreStateNotRetained {
                reason: "transaction history bypass".into(),
            }
            .into());
        }
        if let Some(view) = self.record_views.lock().unwrap().get(store).cloned() {
            return Ok(view);
        }
        self.init_subtree_parents(store).await?;
        let parents = self
            .entry_builder
            .lock()
            .unwrap()
            .as_ref()
            .ok_or(TransactionError::TransactionAlreadyCommitted)?
            .subtree_parents(store)
            .unwrap_or_default();
        let boundary = Snapshot::from(&parents);
        let source_key = boundary.store_cache_key_bytes();
        let descriptor = self.encrypted_projection_descriptor(store, projection.descriptor());
        let request = state::records_request(
            self.db.root_id(),
            store,
            descriptor,
            source_key,
            crate::backend::CacheScope::Shared,
        );
        let view = if let Some(view) = self.db.ops().resolve_store_state(&request).await? {
            view
        } else {
            let entries = self
                .db
                .ops()
                .store_at(self.db.root_id(), store, &boundary)
                .await?;
            self.publish_record_view(store, projection, request, &entries)
                .await?
        };
        self.record_views
            .lock()
            .unwrap()
            .insert(store.to_string(), view.clone());
        Ok(view)
    }

    /// Gets a handle to a specific `Store` for modification within this transaction.
    ///
    /// This method creates and returns an instance of the specified `Store` type `T`,
    /// associated with this `Transaction`. The returned `Store` handle can be used to
    /// stage changes (e.g., using `DocStore::set`).
    /// These changes are recorded within this `Transaction`.
    ///
    /// If this is the first time this subtree is accessed within the transaction,
    /// its parent tips will be fetched and stored.
    ///
    /// # Type Parameters
    /// * `T` - The concrete `Store` implementation type to create.
    ///
    /// # Arguments
    /// * `subtree_name` - The name of the subtree to get a modification handle for.
    ///
    /// # Returns
    /// A `Result<T>` containing the `Store` handle.
    ///
    /// For non-system Stores, only a missing named `_index` entry triggers
    /// registration. Malformed metadata and registry read errors are returned
    /// without loading or registering the Store. Existing registrations must
    /// pass [`Registered::supports_type_id`](crate::Registered::supports_type_id)
    /// before loading.
    pub async fn get_store<T>(&self, subtree_name: impl Into<String> + Send) -> Result<T>
    where
        T: Store + Send,
    {
        let subtree_name = subtree_name.into();

        // Skip special system subtrees to avoid circular dependencies
        let is_system_subtree =
            subtree_name == INDEX || subtree_name == SETTINGS || subtree_name == ROOT;

        if is_system_subtree && self.system_subtrees_locked.load(Ordering::Acquire) {
            return Err(TransactionError::SystemSubtreeLocked { name: subtree_name }.into());
        }

        // Initialize subtree parents before checking _index
        self.init_subtree_parents(&subtree_name).await?;

        if is_system_subtree {
            // System subtrees don't use _index registration
            return T::load(self, subtree_name).await;
        }

        // Check _index to determine if this is a new or existing subtree
        let index_store = self.get_index().await?;
        let row = index_store
            .entry(&subtree_name, T::uses_literal_registration())
            .await;
        if T::uses_structured_history() {
            let declared = Box::pin(self.structured_registration(&subtree_name)).await?;
            if declared.as_ref() != row.as_ref().ok().map(|info| &info.type_id) {
                return Err(StoreError::UnresolvedType {
                    store: subtree_name,
                    reason: "displayed registration disagrees with verified history".into(),
                }
                .into());
            }
        }
        match row {
            Ok(subtree_info) => {
                if !T::supports_type_id(&subtree_info.type_id) {
                    return Err(StoreError::TypeMismatch {
                        store: subtree_name,
                        expected: T::type_id().to_string(),
                        actual: subtree_info.type_id,
                    }
                    .into());
                }

                T::load(self, subtree_name).await
            }
            // Only a missing named registration permits creation, not malformed
            // metadata or a missing resource encountered while reading history.
            Err(Error::Store(error))
                if matches!(error.as_ref(), StoreError::KeyNotFound { store, key }
                    if store == INDEX && key == &subtree_name) =>
            {
                index_store
                    .check_registration_alias(&subtree_name, T::uses_literal_registration())
                    .await?;
                // Native reads keep their ordinary lookup path, but a displayed
                // tombstone must never turn an implicit open into a declaration.
                if !T::uses_structured_history() {
                    Box::pin(self.check_creation(&subtree_name, T::uses_literal_registration()))
                        .await?;
                }
                T::register(self, subtree_name).await
            }
            Err(error) => Err(error),
        }
    }

    /// Get the subtree tips reachable from the given main tree entries.
    async fn get_subtree_tips(&self, subtree_name: &str, main_parents: &[ID]) -> Result<Vec<ID>> {
        let boundary = Snapshot::from(main_parents.to_vec());
        self.db
            .ops()
            .store_snapshot_at(self.db.root_id(), subtree_name, &boundary)
            .await
            .map(Snapshot::into_tips)
    }

    /// Initialize subtree parents if this is the first time accessing this subtree
    /// in this transaction.
    pub(crate) async fn init_subtree_parents(&self, subtree_name: &str) -> Result<()> {
        let main_parents = {
            let builder_ref = self.entry_builder.lock().unwrap();
            let builder = builder_ref
                .as_ref()
                .ok_or(TransactionError::TransactionAlreadyCommitted)?;

            let subtrees = builder.subtrees();
            if subtrees.contains(&subtree_name.to_string()) {
                return Ok(()); // Already initialized
            }
            builder.parents().unwrap_or_default()
        };

        #[cfg(test)]
        {
            let pause = self.snapshot_pause.lock().unwrap().take();
            if let Some((entered, resume)) = pause {
                let _ = entered.send(());
                let _ = resume.await;
            }
        }
        let tips = self.get_subtree_tips(subtree_name, &main_parents).await?;

        let mut builder_ref = self.entry_builder.lock().unwrap();
        let builder = builder_ref
            .as_mut()
            .ok_or(TransactionError::TransactionAlreadyCommitted)?;

        // Initialize the subtree with proper parent relationships
        // set_subtree_parents_mut creates the subtree with data=None if it doesn't exist
        builder.set_subtree_parents_mut(subtree_name, tips);

        Ok(())
    }

    /// Gets the currently staged data for a specific subtree within this transaction.
    ///
    /// This is intended for use by `Store` implementations to retrieve the data
    /// they have staged locally within the `Transaction` before potentially merging
    /// it with historical data.
    ///
    /// # Type Parameters
    /// * `T` - The `Codec` type to decode the staged data into; merging is not required.
    ///
    /// # Arguments
    /// * `subtree_name` - The name of the subtree whose staged data is needed.
    ///
    /// # Returns
    /// A `Result<Option<T>>`:
    ///
    /// # Behavior
    /// - If the subtree doesn't exist or has no data, returns `Ok(None)`
    /// - If the subtree exists but has zero bytes, returns `Ok(None)`
    /// - Otherwise decodes the bytes using `T::decode` and returns `Ok(Some(T))`
    ///
    /// # Errors
    /// Returns an error if the transaction has already been committed or if the
    /// subtree data exists but cannot be deserialized to type `T`.
    pub fn get_local_data<T>(&self, subtree_name: impl AsRef<str>) -> Result<Option<T>>
    where
        T: Codec,
    {
        let subtree_name = subtree_name.as_ref();
        let builder_ref = self.entry_builder.lock().unwrap();
        let builder = builder_ref
            .as_ref()
            .ok_or(TransactionError::TransactionAlreadyCommitted)?;

        if let Ok(data) = builder.data(subtree_name) {
            if data.is_empty() {
                Ok(None)
            } else {
                T::decode(data).map(Some).map_err(|e| {
                    TransactionError::StoreDeserializationFailed {
                        store: subtree_name.to_string(),
                        // Keep the existing JSON decoder's message unchanged.
                        reason: match e {
                            crate::Error::Serialize(error) => error.to_string(),
                            error => error.to_string(),
                        },
                    }
                    .into()
                })
            }
        } else {
            Ok(None)
        }
    }

    /// Gets the fully merged historical state of a subtree up to the point this transaction began.
    ///
    /// This retrieves all relevant historical entries for the `subtree_name` from the backend,
    /// considering the parent tips recorded when this `Transaction` was created (or when the
    /// subtree was first accessed within the transaction). It deserializes the data from each
    /// relevant entry into the CRDT type `T` and merges them according to `T`'s `CRDT::merge`
    /// implementation.
    ///
    /// This is intended for use by `Store` implementations (e.g., in their `get` or `get_all` methods)
    /// to provide the historical context against which staged changes might be applied or compared.
    ///
    /// # Type Parameters
    /// * `T` - The CRDT type to deserialize and merge the historical subtree data into.
    ///
    /// # Arguments
    /// * `subtree_name` - The name of the subtree.
    ///
    /// # Returns
    /// A `Result<T>` containing the merged historical data of type `T`. Returns `Ok(T::default())`
    /// if the subtree has no history prior to this transaction.
    pub(crate) async fn get_full_state<T>(&self, subtree_name: impl AsRef<str> + Send) -> Result<T>
    where
        T: CRDT + Codec + Default + Send,
    {
        self.get_full_state_with_descriptor::<T>(
            subtree_name,
            ProjectionDescriptor {
                name: "eidetica/opaque".to_string(),
                version: 0,
            },
        )
        .await
    }

    async fn get_full_state_with_descriptor<T>(
        &self,
        subtree_name: impl AsRef<str> + Send,
        descriptor: ProjectionDescriptor,
    ) -> Result<T>
    where
        T: CRDT + Codec + Default + Send,
    {
        let subtree_name = subtree_name.as_ref();

        self.init_subtree_parents(subtree_name).await?;

        // Get the parent pointers for this subtree
        let parents = {
            let builder_ref = self.entry_builder.lock().unwrap();
            let builder = builder_ref
                .as_ref()
                .ok_or(TransactionError::TransactionAlreadyCommitted)?;
            builder.subtree_parents(subtree_name).unwrap_or_default()
        };

        // If there are no parents, return a default
        if parents.is_empty() {
            return Ok(T::default());
        }

        // Compute the CRDT state using merge-base ROOT-to-target computation
        self.compute_subtree_state_merge_based(subtree_name, &parents, &descriptor)
            .await
    }

    /// Computes the CRDT state for a subtree using correct recursive merge-base algorithm.
    ///
    /// Algorithm:
    /// 1. If no entries, return default state
    /// 2. If single entry, compute its state recursively
    /// 3. If multiple entries, find their merge base and compute state from there
    ///
    /// # Type Parameters
    /// * `T` - The CRDT type to compute the state for
    ///
    /// # Arguments
    /// * `subtree_name` - The name of the subtree
    /// * `entry_ids` - The entry IDs to compute the merged state for (tips)
    ///
    /// # Returns
    /// A `Result<T>` containing the computed CRDT state
    async fn compute_subtree_state_merge_based<T>(
        &self,
        subtree_name: impl AsRef<str> + Send,
        entry_ids: &[ID],
        descriptor: &ProjectionDescriptor,
    ) -> Result<T>
    where
        T: CRDT + Codec + Default + Send,
    {
        // Base case: no entries
        if entry_ids.is_empty() {
            return Ok(T::default());
        }

        let subtree_name = subtree_name.as_ref();

        // If we have a single entry, compute its state recursively
        if entry_ids.len() == 1 {
            return self
                .compute_single_entry_state_recursive(subtree_name, &entry_ids[0], descriptor)
                .await;
        }

        // Multiple entries: check the Snapshot-native cache first. The key is
        // the canonical tip set itself — no synthetic merge ID.
        let boundary = Snapshot::from(entry_ids);
        let cache_request = state::opaque_request(
            self.db.root_id(),
            subtree_name,
            descriptor.clone(),
            boundary.store_cache_key_bytes(),
            crate::backend::CacheScope::Shared,
        );
        if let Some(bytes) = state::load_cached(self.db.ops(), &cache_request).await? {
            let decrypted = self.decrypt_if_needed(subtree_name, &bytes)?;
            let result = T::decode(&decrypted)?;
            return Ok(result);
        }

        // Cache miss: resolve the merge base and the path to fold in a
        // single call, so both come from one view of the store.
        let merge = self
            .db
            .ops()
            .compute_merge_state(self.db.root_id(), subtree_name, entry_ids)
            .await?;

        let result = match &merge.merge_base {
            Some(base) => {
                // Compute the base state recursively, then fold the path
                // entries (deduplicated, height/ID sorted) on top of it.
                let state: T = self
                    .compute_single_entry_state_recursive(subtree_name, base, descriptor)
                    .await?;
                self.merge_path_entries(subtree_name, state, &merge.path)
                    .await?
            }
            // With no merge base the histories are disjoint — a store
            // created independently on both sides of a fork — so fold the
            // full ancestry from a default state. Convergence must not
            // depend on which peer created the store first. `store_at`
            // batch-fetches the whole entries in fold order: one query
            // instead of a per-ID fetch of the entire history.
            None => {
                let boundary = Snapshot::from(entry_ids.to_vec());
                let entries = self
                    .db
                    .ops()
                    .store_at(self.db.root_id(), subtree_name, &boundary)
                    .await?;
                self.fold_store_entries(subtree_name, &entries)?
            }
        };

        // Cache the computed merge result
        state::store_cached(self.db.ops(), cache_request, result, |result| {
            self.encrypt_if_needed(subtree_name, &result.encode()?)
        })
        .await
    }

    /// Computes the CRDT state for a single entry using batch fetching.
    ///
    /// Algorithm:
    /// 1. Check if entry state is cached → return it
    /// 2. Fetch all ancestors in one batch query (sorted by height)
    /// 3. Merge all entries in order from root to target
    /// 4. Cache only the final result
    ///
    /// # Type Parameters
    /// * `T` - The CRDT type to compute the state for
    ///
    /// # Arguments
    /// * `subtree_name` - The name of the subtree
    /// * `entry_id` - The entry ID to compute the state for
    ///
    /// # Returns
    /// A `Result<T>` containing the computed CRDT state for the entry
    fn compute_single_entry_state_recursive<'a, T>(
        &'a self,
        subtree_name: &'a str,
        entry_id: &'a ID,
        descriptor: &'a ProjectionDescriptor,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<T>> + Send + 'a>>
    where
        T: CRDT + Codec + Default + Send + 'a,
    {
        Box::pin(async move {
            // One logical cache namespace for single-tip and multi-tip
            // states: a single entry is a one-element Snapshot.
            let boundary = Snapshot::from([entry_id.clone()]);
            let request = state::opaque_request(
                self.db.root_id(),
                subtree_name,
                descriptor.clone(),
                boundary.store_cache_key_bytes(),
                crate::backend::CacheScope::Shared,
            );
            if let Some(bytes) = state::load_cached(self.db.ops(), &request).await? {
                let decrypted = self.decrypt_if_needed(subtree_name, &bytes)?;
                let result = T::decode(&decrypted)?;
                return Ok(result);
            }

            // Step 2: Batch fetch all ancestors sorted by height (root first)
            // This single query replaces N recursive queries
            let entries = self
                .db
                .ops()
                .store_at(self.db.root_id(), subtree_name, &boundary)
                .await?;

            // Step 3: Merge all entries in order (already sorted by height, root first)
            let result: T = self.fold_store_entries(subtree_name, &entries)?;

            // Step 4: Cache only the final result (encrypted if encryptor is registered)
            state::store_cached(self.db.ops(), request, result, |result| {
                self.encrypt_if_needed(subtree_name, &result.encode()?)
            })
            .await
        })
    }

    /// Folds already-fetched entries into a CRDT state from the default.
    ///
    /// The entries must be in fold order (height then ID, root first), as
    /// `store_at` returns them.
    fn fold_store_entries<T>(&self, subtree_name: &str, entries: &[Entry]) -> Result<T>
    where
        T: CRDT + Codec + Default,
    {
        let mut result = T::default();
        for entry in entries {
            let local_data = if let Ok(data) = entry.data(subtree_name) {
                // Decrypt before deserializing
                let plaintext = self.decrypt_if_needed(subtree_name, data)?;
                T::decode(&plaintext)?
            } else {
                T::default()
            };
            result = result.merge(&local_data)?;
        }
        Ok(result)
    }

    /// Merges a sequence of entries into a CRDT state.
    ///
    /// # Arguments
    /// * `subtree_name` - The name of the subtree
    /// * `initial_state` - The initial CRDT state to merge into
    /// * `entry_ids` - The entry IDs to merge in order
    ///
    /// # Returns
    /// A `Result<T>` containing the merged CRDT state
    async fn merge_path_entries<T>(
        &self,
        subtree_name: &str,
        mut state: T,
        entry_ids: &[ID],
    ) -> Result<T>
    where
        T: CRDT + Codec + Default,
    {
        for entry_id in entry_ids {
            let entry = self.db.ops().get(entry_id).await?;

            // Get local data for this entry in the subtree
            let local_data = if let Ok(data) = entry.data(subtree_name) {
                // Decrypt before deserializing
                let plaintext = self.decrypt_if_needed(subtree_name, data)?;
                T::decode(&plaintext)?
            } else {
                T::default()
            };

            state = state.merge(&local_data)?;
        }

        Ok(state)
    }

    /// Commits the transaction, finalizing and persisting the entry to the backend.
    ///
    /// This method:
    /// 1. Takes ownership of the `EntryBuilder` from the internal `Option`
    /// 2. Removes any empty subtrees
    /// 3. Adds metadata if appropriate
    /// 4. Sets authentication if configured
    /// 5. Builds the immutable `Entry` using `EntryBuilder::build()`
    /// 6. Signs the entry if authentication is configured
    /// 7. Validates authentication if present
    /// 8. Calculates the entry's content-addressable ID
    /// 9. Persists the entry to the backend
    /// 10. Returns the ID of the newly created entry
    ///
    /// After commit, the transaction cannot be used again, as the internal
    /// `EntryBuilder` has been consumed.
    ///
    /// # Returns
    /// A `Result<ID>` containing the ID of the committed entry.
    pub async fn commit(self) -> Result<ID> {
        // Committing is already near the limit of a 2 MiB stack in deep callers.
        Box::pin(self.commit_inner(None)).await
    }

    /// Commit while the caller holds this database's per-tree write lock.
    ///
    /// This is used by operations whose decision depends on a read made before
    /// the write. Ordinary transactions acquire the same lock when persisting.
    pub(crate) async fn commit_under_tree_lock(
        self,
        guard: tokio::sync::OwnedMutexGuard<()>,
    ) -> Result<ID> {
        Box::pin(self.commit_inner(Some(guard))).await
    }

    async fn commit_inner(mut self, guard: Option<tokio::sync::OwnedMutexGuard<()>>) -> Result<ID> {
        // Keep the nested signing and validation future off the stack of
        // callers that already hold a full account or membership operation.
        let (entry, instance) = Box::pin(self.build_entry()).await?;
        #[cfg(all(unix, feature = "service-read-v1"))]
        if let Some(client) = &self.submit_v1 {
            let (key, _) = self
                .provided_signing_key
                .as_ref()
                .ok_or(TransactionError::AuthenticationRequired)?;
            let entry = Self::ensure_connected_readback(entry)?;
            return Box::pin(client.submit_signed_entry(key, self.db.root_id(), &entry))
                .await
                .map_err(|err| TransactionError::V1Submit(err).into());
        }
        let id = entry.id();
        let status = VerificationStatus::Verified;
        if let Some(guard) = guard {
            instance
                .put_entry_under_tree_lock(
                    guard,
                    self.db.root_id(),
                    status,
                    entry,
                    WriteSource::Local,
                )
                .await?;
        } else {
            instance
                .put_entry(self.db.root_id(), status, entry, WriteSource::Local)
                .await?;
        }
        Ok(id)
    }

    #[cfg(all(unix, feature = "service-read-v1"))]
    fn ensure_connected_readback(entry: Entry) -> Result<Entry> {
        use std::io;

        use crate::service::protocol::{MAX_FRAME_SIZE, ServerFrame, ServiceResponse};

        struct FrameBudget(Option<usize>);

        impl io::Write for FrameBudget {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0 = self
                    .0
                    .and_then(|remaining| remaining.checked_sub(bytes.len()));
                self.0.ok_or(io::ErrorKind::FileTooLarge)?;
                Ok(bytes.len())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        // GetEntry still uses legacy JSON. Count the actual response payload,
        // including its envelope, without allocating the expanded byte array.
        let frame = ServerFrame::Response(Box::new(ServiceResponse::Entry(entry)));
        let mut budget = FrameBudget(Some(MAX_FRAME_SIZE as usize));
        let encoded = serde_json::to_writer(&mut budget, &frame);
        if budget.0.is_none() {
            return Err(TransactionError::ConnectedEntryTooLarge {
                limit: MAX_FRAME_SIZE,
            }
            .into());
        }
        encoded?;
        if let ServerFrame::Response(response) = frame
            && let ServiceResponse::Entry(entry) = *response
        {
            Ok(entry)
        } else {
            unreachable!("constructed a single Entry response")
        }
    }

    /// Build and sign the Entry from this transaction's fixed parents and
    /// staged changes without persisting it. When submitting it to another
    /// replica, that replica decides admission independently.
    pub async fn prepare_entry(mut self) -> Result<Entry> {
        self.build_entry().await.map(|(entry, _)| entry)
    }

    // Return the strong handle so commit doesn't have to upgrade again after
    // construction, when the last external owner may already have gone away.
    async fn build_entry(&mut self) -> Result<(Entry, Instance)> {
        let structured = self.freeze_staging()?;
        {
            let staged = self.logical_record_mutations.lock().unwrap().clone();
            for (store, mutations) in staged {
                let delta = crate::store::table::encode_entry_delta(&mutations)?;
                self.update_subtree(store, delta.encode()?).await?;
            }
        }

        // Check if this is a settings subtree update and get the effective settings before any borrowing
        let (has_settings_update, is_genesis) = {
            let builder_cell = self.entry_builder.lock().unwrap();
            let builder = builder_cell
                .as_ref()
                .ok_or(TransactionError::TransactionAlreadyCommitted)?;
            (
                builder.subtrees().contains(&SETTINGS.to_string()),
                builder.is_root(),
            )
        };

        // Get settings using full CRDT state computation
        let historical_settings = self.get_full_state::<Doc>(SETTINGS).await?;

        // Only genesis may authorize itself with staged auth. All later entries
        // validate against pre-write settings, even the first auth write.
        let effective_settings_for_validation = if has_settings_update && is_genesis {
            let historical_has_auth = matches!(historical_settings.get("auth"), Some(Value::Doc(auth_map)) if !auth_map.is_empty());
            if !historical_has_auth {
                let staged_settings = self.get_local_data::<Doc>(SETTINGS)?.unwrap_or_default();
                let staged_has_auth = matches!(staged_settings.get("auth"), Some(Value::Doc(auth_map)) if !auth_map.is_empty());
                if staged_has_auth {
                    staged_settings
                } else {
                    historical_settings
                }
            } else {
                historical_settings
            }
        } else {
            historical_settings
        };

        // VALIDATION: Ensure that the new settings state (after this transaction) doesn't corrupt auth
        // This prevents committing entries that would corrupt the database's auth configuration
        let post_write_settings = if has_settings_update {
            // Compute what the new settings state will be after merging local changes
            let local_settings = self.get_local_data::<Doc>(SETTINGS)?.unwrap_or_default();
            let new_settings = effective_settings_for_validation.merge(&local_settings)?;

            // Check if the new settings would have corrupted auth
            if new_settings.is_tombstone("auth") {
                // Auth was explicitly deleted - this would corrupt the database
                return Err(TransactionError::CorruptedAuthConfiguration.into());
            } else if let Some(auth_value) = new_settings.get("auth") {
                // Auth exists in new settings - check if it's the right type
                if !matches!(auth_value, Value::Doc(_)) {
                    // Auth exists but has wrong type (not a Doc) - this would corrupt the database
                    return Err(TransactionError::CorruptedAuthConfiguration.into());
                }
            }
            // If auth is None (not configured), that's fine - we allow empty auth
            Some(new_settings)
        } else {
            None
        };

        // Ensure _index constraint: subtrees referenced in _index must appear in Entry.
        // This adds subtrees with None data if they're referenced in _index but not yet in builder.
        // First, get the data we need before any async operations
        let (_index_data_opt, main_parents, missing_subtrees) = {
            let builder_ref = self.entry_builder.lock().unwrap();
            let builder = builder_ref
                .as_ref()
                .ok_or(TransactionError::TransactionAlreadyCommitted)?;

            let index_data_opt = builder.data(INDEX).ok().cloned();
            let main_parents = builder.parents().unwrap_or_default();
            let existing_subtrees = builder.subtrees();

            // Find missing subtrees
            let missing = if let Some(ref index_data) = index_data_opt
                && let Ok(index_doc) = Doc::decode(index_data)
            {
                index_doc
                    .keys()
                    .filter(|name| !existing_subtrees.contains(&name.to_string()))
                    .cloned()
                    .collect::<Vec<_>>()
            } else {
                Vec::new()
            };

            (index_data_opt, main_parents, missing)
        };

        // Get tips for missing subtrees (async)
        let mut subtree_tips: Vec<(String, Vec<ID>)> = Vec::new();
        for subtree_name in missing_subtrees {
            let tips = self.get_subtree_tips(&subtree_name, &main_parents).await?;
            subtree_tips.push((subtree_name, tips));
        }

        // Now update the builder with the tips
        {
            let mut builder_ref = self.entry_builder.lock().unwrap();
            let builder = builder_ref
                .as_mut()
                .ok_or(TransactionError::TransactionAlreadyCommitted)?;

            for (subtree_name, tips) in subtree_tips {
                builder.set_subtree_parents_mut(&subtree_name, tips);
            }

            if !structured {
                builder.remove_empty_subtrees_mut()?;
            }
        }

        // Pin the builder's pre-write main-parent settings, not the live database head.
        // Resolve before borrowing the builder across the async backend call.
        let parents_snapshot = Snapshot::from(main_parents);
        let settings_snapshot = self
            .db
            .ops()
            .store_snapshot_at(self.db.root_id(), SETTINGS, &parents_snapshot)
            .await?;

        // Clone the builder from RefCell (limit borrow scope to avoid holding across await)
        let mut builder = {
            let builder_cell = self.entry_builder.lock().unwrap();
            let builder_from_cell = builder_cell
                .as_ref()
                .ok_or(TransactionError::TransactionAlreadyCommitted)?;
            builder_from_cell.clone()
        };

        if structured {
            builder.remove_empty_subtrees_mut()?;
        }

        // Handle authentication configuration before building
        // All entries must now be authenticated - fail if no auth key is configured

        // Use provided signing key
        let signing_key = if let Some((ref provided_key, ref identity)) = self.provided_signing_key
        {
            // Use provided signing key directly (already decrypted from AccountKeyManager or device key)
            let key_clone = provided_key.clone();

            // Build AuthInfo from the already-typed SigKey identity
            let sig_builder = AuthInfo::builder().key(identity.clone());

            // Set auth ID on the entry builder (without signature initially)
            builder.set_auth_mut(sig_builder.build());

            Some(key_clone)
        } else {
            // No authentication key configured
            return Err(TransactionError::AuthenticationRequired.into());
        };
        // Encrypt subtree data if encryptors are registered
        // This must happen before building the entry to ensure encrypted data is persisted
        {
            let encryptors = self.encryptors.lock().unwrap();
            for subtree_name in builder.subtrees() {
                if let Some(encryptor) = encryptors.get(&subtree_name)
                    && let Ok(plaintext_data) = builder.data(&subtree_name)
                    && !plaintext_data.is_empty()
                {
                    let ciphertext = encryptor.encrypt(plaintext_data)?;
                    builder.set_subtree_data_mut(subtree_name.clone(), ciphertext);
                }
            }
        }

        // Unlike auth, authoring policy includes this transaction's staged settings.
        let authoring_settings = post_write_settings
            .as_ref()
            .unwrap_or(&effective_settings_for_validation);
        let height_strategy: HeightStrategy = authoring_settings
            .get_json("height_strategy")
            .unwrap_or_default();
        let instance = self.db.instance()?;

        // Compute heights from parent entries using the configured strategy
        {
            let backend = self.db.ops();
            let calculator = height_strategy.into_calculator(instance.clock_arc());

            // Compute main tree height using the height strategy
            let main_parents = builder.parents().unwrap_or_default();
            let mut max_parent_height = if main_parents.is_empty() {
                None
            } else {
                let mut max_height = 0u64;
                for parent_id in &main_parents {
                    if let Ok(parent) = backend.get(parent_id).await {
                        max_height = max_height.max(parent.height());
                    }
                }
                Some(max_height)
            };

            // Compute subtree heights based on per-subtree settings from _index
            // System subtrees (prefixed with _) always inherit from tree.
            // Regular subtrees check _index for a height_strategy override.
            //
            // If a subtree has no override, its height is left as None, which means
            // Entry.subtree_height() will return the tree height (inheritance).
            let index = self.get_index().await.ok();

            for subtree_name in builder.subtrees() {
                // Determine the effective strategy for this subtree:
                // - System subtrees (_settings, _index, etc.): inherit (None)
                // - User subtrees: look up in _index, default to inherit (None)
                let subtree_strategy: Option<HeightStrategy> = if subtree_name.starts_with('_') {
                    // System subtrees always inherit from tree
                    None
                } else if let Some(ref idx) = index {
                    let literal = self
                        .literal_registrations
                        .lock()
                        .unwrap()
                        .contains(&subtree_name);
                    if literal {
                        idx.entry(&subtree_name, true)
                            .await
                            .ok()
                            .and_then(|entry| entry.settings.height_strategy)
                    } else {
                        idx.get_subtree_settings(&subtree_name)
                            .await
                            .ok()
                            .and_then(|settings| settings.height_strategy)
                    }
                } else {
                    None
                };

                let subtree_parents = builder.subtree_parents(&subtree_name)?;
                let mut max_subtree_parent_height: Option<u64> = None;
                for parent_id in &subtree_parents {
                    let height = backend
                        .get(parent_id)
                        .await?
                        .subtree_height(&subtree_name)?;
                    max_subtree_parent_height =
                        Some(max_subtree_parent_height.map_or(height, |h| h.max(height)));
                }
                match subtree_strategy {
                    None => {
                        // Returning to inheritance must still exceed the previous
                        // effective Store height, even after an independent override.
                        if let Some(height) = max_subtree_parent_height {
                            max_parent_height =
                                Some(max_parent_height.map_or(height, |h| h.max(height)));
                        }
                        builder.set_subtree_height_mut(&subtree_name, None);
                    }
                    Some(strategy) => {
                        let subtree_calculator = strategy.into_calculator(instance.clock_arc());
                        let subtree_height =
                            subtree_calculator.calculate_height(max_subtree_parent_height);
                        builder.set_subtree_height_mut(&subtree_name, Some(subtree_height));
                    }
                }
            }
            builder.set_height_mut(calculator.calculate_height(max_parent_height));
        }

        let entropy = builder
            .metadata()
            .and_then(|m| serde_json::from_slice::<EntryMetadata>(m).ok())
            .and_then(|md| md.entropy);
        // Read the clock after height calculation so this additional read cannot
        // affect the height of the entry being authored.
        let ts = matches!(
            authoring_settings.get(ENTRY_TIMESTAMPS),
            Some(Value::Bool(true))
        )
        .then(|| instance.clock().now_millis());
        builder.set_metadata_mut(serde_json::to_vec(&EntryMetadata {
            settings_snapshot,
            entropy,
            ts,
        })?);

        // Build the final immutable Entry
        let mut entry = builder.build()?;

        // CRITICAL VALIDATION: Ensure entry structural integrity before commit
        //
        // This validation is crucial because the transaction layer has already:
        // 1. Discovered proper parent relationships through DAG traversal
        // 2. Set up correct subtree parents via find_subtree_parents_from_main_parents()
        // 3. Ensured all references point to valid entries in the backend
        //
        // The validate() call here ensures that:
        // - Non-root entries have main tree parents (preventing orphaned nodes)
        // - Parent IDs are not empty strings (preventing reference errors)
        // - The entry structure is valid before signing and storage
        //
        // This catches any issues early in the transaction, providing clear error
        // messages before the entry is signed or reaches the backend storage layer.
        entry.validate()?;
        if !self.db.validate_entry_parents(&entry).await? {
            return Err(TransactionError::EntryValidationFailed.into());
        }

        if structured {
            // Let the parent gate report incomplete local ancestry first.
            // Attribution still checks the same frozen plaintext and declaration
            // used to build this Entry, including staged empty data pruned above.
            let staged = self
                .entry_builder
                .lock()
                .unwrap()
                .take()
                .ok_or(TransactionError::TransactionAlreadyCommitted)?;
            Box::pin(self.finalize_structured(&staged)).await?;
        }

        // Sign the entry if we have a signing key
        if let Some(signing_key) = signing_key {
            entry = entry.sign(&signing_key)?;
        }

        // Validate authentication (all entries must be authenticated)
        let mut validator = AuthValidator::new();

        // Get the final settings state for validation
        // IMPORTANT: For permission checking, we must use the historical auth configuration
        // (before this transaction), not the auth configuration from the current entry.
        // This prevents operations from modifying their own permission requirements.

        // Extract AuthSettings from effective settings for validation
        // IMPORTANT: Distinguish between empty auth vs corrupted/deleted auth:
        // - None: No auth ever configured → Allow unsigned operations (empty AuthSettings)
        // - Some(Doc): Normal auth configuration → Use it for validation
        // - Tombstone (deleted): Auth was configured then deleted → CORRUPTED (fail-safe)
        // - Some(other types): Wrong type in auth field → CORRUPTED (fail-safe)
        //
        // NOTE: Doc::get() hides tombstones (returns None for deleted values), so we need
        // to check for tombstones explicitly using is_tombstone() before using get().
        let auth_settings_for_validation = if effective_settings_for_validation.is_tombstone("auth")
        {
            // Auth was configured then explicitly deleted - this is corrupted
            return Err(TransactionError::CorruptedAuthConfiguration.into());
        } else {
            match effective_settings_for_validation.get("auth") {
                Some(Value::Doc(auth_doc)) => auth_doc.clone().into(),
                None => AuthSettings::new(), // Empty auth - never configured
                Some(_) => {
                    // Auth exists but has wrong type (not a Doc) - this is corrupted
                    return Err(TransactionError::CorruptedAuthConfiguration.into());
                }
            }
        };

        // Connected clients have no local engine for delegated proof resolution.
        // SubmitSignedEntry verifies on the daemon and acknowledges only Verified
        // entries. Keep direct-key client validation as an additional early check.
        #[cfg(all(unix, feature = "service"))]
        let validate_locally = instance.remote_connection().is_none()
            || !matches!(
                self.provided_signing_key
                    .as_ref()
                    .map(|(_, identity)| identity),
                Some(SigKey::Delegation { .. })
            );
        #[cfg(not(all(unix, feature = "service")))]
        let validate_locally = true;
        if validate_locally {
            let is_valid = validator
                .validate_entry(&entry, &auth_settings_for_validation, Some(&instance))
                .await?;
            if !is_valid {
                return Err(TransactionError::EntryValidationFailed.into());
            }
        }

        Ok((entry, instance))
    }
}
