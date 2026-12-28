//! Backend implementations for Eidetica storage
//!
//! This module provides the core `BackendImpl` trait and various backend implementations
//! organized by category (database, file, network, cloud).
//!
//! The `BackendImpl` trait defines the interface for storing and retrieving `Entry` objects.
//! This allows the core database logic (`Instance`, `Database`) to be independent of the specific storage mechanism.
//!
//! Instance wraps BackendImpl in a `Backend` struct that provides a layer for future development.

use std::{
    any::Any,
    collections::{BTreeMap, BTreeSet, HashSet},
    ops::Range,
};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::{
    Clock, Result,
    auth::crypto::{PrivateKey, PublicKey},
    entry::{Entry, ID},
    snapshot::Snapshot,
};

// Observation limits, not general snapshot limits. A narrow Store can be
// observed on a wider main frontier.
pub(crate) const MAX_OBSERVED_MAIN_TIPS: usize = 256;
pub(crate) const MAX_OBSERVED_STORE_TIPS: usize = 64;

/// Trust/visibility scope for a cached CRDT state entry.
///
/// Cached state holds the same kind of data — opaque serialized
/// Store state — regardless of where they came from. They differ only in
/// *provenance*, which determines who is allowed to see them:
///
/// - **Shared**: state the daemon materialized itself via a local
///   Transaction. The daemon is the trusted computer, so these bytes are
///   good for any user with read permission on the database. Encrypted
///   stores never land here (the daemon has no encryptor key — see
///   [`crate::store::PasswordStore`]), so shared state is always plaintext.
///
/// - **Login(uuid)**: state a specific user computed and published over the
///   service wire. The daemon cannot verify the merge result, so it is
///   scoped to that user only — alice's publication is invisible to bob.
///   This is where encrypted-store materializations live (the client
///   decrypts, merges, re-encrypts, and publishes the ciphertext).
///
/// On read, the wire handler resolves `Login(session_user)` first and falls
/// back to `Shared` on miss — so a remote read of an unencrypted store
/// benefits from cross-user dedup via the shared scope, while encrypted
/// store reads only ever hit user-scoped cached state.
#[derive(Debug, Clone, Hash, PartialEq, Eq, Serialize, Deserialize)]
pub enum CacheScope {
    /// Daemon-computed; visible to every user with database read permission.
    Shared,
    /// Client-uploaded; scoped to an instance-local login UUID, not an Account root ID.
    #[serde(rename = "User")]
    Login(String),
}

/// Lifecycle of stored Store state.
///
/// Derived state is a disposable cached materialization of historical
/// Entries. Authoritative state is durable current state. Staging is a
/// private unpublished build and is never visible to record reads.
#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq, Serialize, Deserialize)]
pub enum StoreStateLifecycle {
    Derived,
    Authoritative,
    Staging,
}

impl StoreStateLifecycle {
    pub(crate) fn as_db_int(self) -> i64 {
        match self {
            Self::Derived => 0,
            Self::Authoritative => 1,
            Self::Staging => 2,
        }
    }
}

/// Identifies a Store's cached record format.
///
/// Store implementations change the version when the encoding becomes
/// incompatible. Backends compare this value opaquely when resolving cached
/// state.
#[derive(Debug, Clone, Hash, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectionDescriptor {
    pub name: String,
    pub version: u32,
}

/// An immutable view onto a published record set.
#[derive(Debug, Clone, Hash, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordView {
    pub(crate) namespace_id: String,
}

/// Metadata used to resolve or build cached state.
#[derive(Debug, Clone, Hash, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreStateRequest {
    pub database: ID,
    pub store: String,
    pub lifecycle: StoreStateLifecycle,
    pub scope: CacheScope,
    pub projection: ProjectionDescriptor,
    /// Canonical historical source key. Empty only for authoritative state.
    pub source_key: Vec<u8>,
}

/// Opaque token for one private unpublished build.
///
/// Minted by [`BackendImpl::begin_store_state_staging`] and used to stage,
/// publish, or abort that build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagingToken {
    pub(crate) namespace_id: String,
    pub(crate) target: StoreStateRequest,
}

#[cfg(feature = "testing")]
impl StagingToken {
    /// Test-only accessor for the pause-gate registry key.
    ///
    /// Exists so integration tests can register a stage pause for a token
    /// they hold; compiled out of every production build.
    pub fn testing_namespace_id(&self) -> &str {
        &self.namespace_id
    }
}

/// Ordered record changes.
///
/// `None` is a staged delete marker. Deletes can be staged but never published:
/// [`BackendImpl::publish_store_state`] rejects a build holding one.
pub type RecordMutations = BTreeMap<Vec<u8>, Option<Vec<u8>>>;

/// Half-open byte-key range `[start, end)`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordRange {
    pub start: Option<Vec<u8>>,
    pub end: Option<Vec<u8>>,
}

/// One bounded ordered scan page. `next` is the last returned key and must be
/// supplied as the exclusive continuation on the next request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordPage {
    pub records: Vec<(Vec<u8>, Vec<u8>)>,
    pub next: Option<Vec<u8>>,
}

impl CacheScope {
    /// Storage key for the scope — `None` encodes [`Self::Shared`], `Some`
    /// encodes [`Self::Login`]. Useful for backends that need a single
    /// nullable column or a uniform key prefix (e.g. SQL primary keys,
    /// Redis key formatting).
    pub fn storage_key(&self) -> Option<&str> {
        match self {
            CacheScope::Shared => None,
            CacheScope::Login(uuid) => Some(uuid.as_str()),
        }
    }
}

/// Bounds for the disposable derived Store-state materialization cache.
///
/// This is the one backend cache policy surface: it applies across all
/// historical Snapshots held as derived (`Derived`) namespaces. Eviction is
/// performance-only and never changes semantics — an evicted entry is
/// recomputed from history on the next miss.
///
/// Both bounds apply together: eviction trims the least-recently-used live
/// derived namespaces until the live count is at most `max_namespaces` and
/// their total bytes are at most `max_bytes`. Oversized publications are refused
/// without evicting useful state. A zero bound disables derived retention.
/// Authoritative and staging namespaces are never counted or evicted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DerivedCachePolicy {
    /// Maximum live derived namespaces retained.
    pub max_namespaces: usize,
    /// Maximum total record bytes across live derived namespaces.
    pub max_bytes: u64,
}

impl DerivedCachePolicy {
    /// Default for persistent SQL: 4 GiB of live record payload.
    pub fn persistent() -> Self {
        Self {
            max_bytes: 4 * 1024 * 1024 * 1024,
            ..Self::default()
        }
    }

    pub(crate) fn admits(&self, size: u64) -> bool {
        self.max_namespaces != 0 && self.max_bytes != 0 && size <= self.max_bytes
    }
}

impl Default for DerivedCachePolicy {
    fn default() -> Self {
        Self {
            max_namespaces: 1024,
            max_bytes: 256 * 1024 * 1024,
        }
    }
}

/// Persistent public metadata for an Eidetica instance.
///
/// This struct consolidates all instance-level state that needs to persist across restarts:
/// - The device public key (cryptographic identity)
/// - System database root IDs
/// - Optional sync database root ID
///
/// The presence of `InstanceMetadata` in a backend indicates an initialized instance.
/// A backend without metadata is treated as uninitialized and may trigger instance creation.
///
/// This struct contains only public information and is safe to transmit over the wire
/// (e.g., to remote clients via RPC). Private key material is stored separately in
/// [`InstanceSecrets`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstanceMetadata {
    /// Device public key - the instance's cryptographic identity.
    ///
    /// This is the public half of the device signing key, generated once during instance
    /// creation and persisted for the lifetime of the instance. Used for identity
    /// verification and sync peer identification.
    pub id: PublicKey,

    /// Root ID of the _users system database.
    ///
    /// This database tracks user accounts and their associated data.
    pub users_db: ID,

    /// Root ID of the _databases system database.
    ///
    /// This database tracks metadata about all databases in the instance.
    pub databases_db: ID,

    /// Root ID of the _sync database (None until `enable_sync()` is called).
    ///
    /// This database stores all sync-related state.
    pub sync_db: Option<ID>,
}

/// Private secrets for an Eidetica instance.
///
/// This struct holds the device signing key, which must never be transmitted
/// over the wire or exposed to remote clients. It is stored separately from
/// [`InstanceMetadata`] to enforce this boundary.
// FIXME: Better secrets management everywhere for InstanceSecrets
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstanceSecrets {
    /// Device signing key - the instance's private cryptographic identity.
    ///
    /// This key is generated once during instance creation and persists for the lifetime
    /// of the instance. It is used to sign system database entries and for sync identity.
    pub(crate) signing_key: PrivateKey,
}

// Category modules
pub mod database;
pub mod errors;
pub(crate) mod private_cache;
mod split;

// Re-export main types for easier access
pub use errors::BackendError;
pub(crate) use split::derived_cache_storage_via;
pub use split::{DerivedCacheStorage, SplitBackend};

/// Verdict of a bounded, tree-scoped reachability query
/// ([`check_targets_reachable_from`](BackendImpl::check_targets_reachable_from)).
///
/// The three states exist so a caller can tell a *proven* negative apart from
/// "not enough local history to decide" — a distinction that matters for a sync
/// system, where the latter is transient and self-heals once more of the tree
/// arrives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reachability {
    /// Every target is an ancestor-or-equal of some `from` entry, proven
    /// against fully-present history within the height bound.
    Reachable,
    /// Proven negative: the region at or above the target floor was fully
    /// present locally and at least one target is not an ancestor of `from`
    /// (e.g. a snapshot regression, or a foreign/fabricated tip).
    Unreachable,
    /// Undecidable from local history: a target, a `from` tip, or an ancestor
    /// needed to reach a target is missing locally. `missing` is the set of
    /// entries whose absence blocked the decision — the caller should sync
    /// these and re-check. It is the current blocking *frontier*, not
    /// necessarily the whole gap: fetching it may reveal a further layer. The
    /// height bound keeps this set small.
    Indeterminate {
        /// Entries that must be synced before the query can be decided.
        missing: Vec<ID>,
    },
}

/// Verification status for entries in the backend.
///
/// This enum tracks whether an entry has been cryptographically verified
/// by the higher-level authentication system. The backend stores this status
/// but does not perform verification itself - that's handled by the Database/Transaction layers.
///
/// Only the local validation pass (`Transaction`) may assign `Verified`: it
/// is the sole code path that has actually checked the entry's signature and
/// permissions. Anything arriving from outside this node — over the sync
/// protocol or the service wire — enters as `Unverified` and can only be
/// promoted later by a local re-verification pass. A peer cannot assert
/// `Verified` for us; the wire carries no verification status.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize, Default,
)]
pub enum VerificationStatus {
    /// Entry has been cryptographically verified as authentic by *this*
    /// node's local validation pass. The default for locally created and
    /// signed entries; never assignable from off-node input.
    #[default]
    Verified,
    /// Entry has not yet been verified by this node — received before
    /// verification could complete (e.g. a delegated/`_settings` tree it
    /// depends on has not arrived yet). Transient and promotable: a future
    /// re-verification pass moves it to `Verified` once its pinned
    /// settings-ancestor set is present. Admitted into state, flagged.
    Unverified,
    /// Entry was checked and *definitively* failed verification — invalid
    /// signature, revoked key, etc. Terminal; never promoted.
    Failed,
}

/// Result of a conservative local verification repair (not re-verification).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationRepair {
    /// Number of inconsistent Verified entries changed to Unverified.
    pub demoted: usize,
    /// Reconstructed ancestor-closed verified frontier.
    pub snapshot: Snapshot,
}

impl VerificationStatus {
    /// Canonical persistence encoding. The single source of truth for the
    /// integer stored in the `verification_status` column; all backends use
    /// this rather than open-coding the mapping.
    pub fn as_db_int(self) -> i64 {
        match self {
            VerificationStatus::Verified => 0,
            VerificationStatus::Failed => 1,
            VerificationStatus::Unverified => 2,
        }
    }

    /// Inverse of [`as_db_int`](Self::as_db_int). Errors on an unknown code
    /// instead of silently collapsing it to `Failed` — a stray value means
    /// storage corruption, not a failed verification.
    ///
    /// This codec is intentionally *additively extensible*: a future state
    /// (e.g. a peer-attested `Trusted`) takes a fresh, never-reused integer.
    /// Old data keeps decoding; an old reader rejects the new code rather
    /// than misinterpreting it; and the wire carries no status at all, so
    /// adding a state is not a protocol change. Source-level it is
    /// deliberately *not* non-breaking — the `match` arms here and on
    /// `VerificationStatus` elsewhere are exhaustive so the compiler
    /// enumerates every site that must consciously handle the new state.
    pub fn from_db_int(code: i64) -> Result<Self> {
        match code {
            0 => Ok(VerificationStatus::Verified),
            1 => Ok(VerificationStatus::Failed),
            2 => Ok(VerificationStatus::Unverified),
            other => Err(BackendError::TreeIntegrityViolation {
                reason: format!("unknown verification_status code {other} in storage"),
            }
            .into()),
        }
    }
}

/// Default maximum size, in bytes, for a single blob.
///
/// Whole-blob puts and gets buffer the blob in memory, and the service socket
/// carries a whole blob in one frame, so an unbounded payload is a memory-DoS
/// vector (a content address does not bound the size of its bytes). Puts above
/// this size are rejected, a [`BlobRef`](crate::blob::BlobRef) declaring more is
/// refused before any read.
/// Treated as an internal default rather than a stable limit.
pub const DEFAULT_MAX_BLOB_BYTES: usize = 64 * 1024 * 1024;

pub(crate) fn validate_blob_size(size: usize) -> Result<()> {
    if size > DEFAULT_MAX_BLOB_BYTES {
        return Err(BackendError::BlobTooLarge {
            size,
            max: DEFAULT_MAX_BLOB_BYTES,
        }
        .into());
    }
    Ok(())
}

pub(crate) fn verify_blob_size(cid: &ID, declared: u64, actual: u64) -> Result<()> {
    if declared != actual {
        return Err(BackendError::BlobSizeMismatch {
            cid: cid.clone(),
            declared,
            actual,
        }
        .into());
    }
    Ok(())
}

/// Metadata for one locally-held blob — the per-blob input to GC's LRU sweep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobMeta {
    /// The blob's content address (raw-codec `0x55` CID).
    pub cid: ID,
    /// Byte length of the blob.
    pub size: u64,
    /// Last access time (epoch ms): stamped on put and on every local read hit.
    pub last_accessed: i64,
    /// Opaque generation witness for a blob stored outside the engine, if any.
    pub generation: Option<String>,
}

/// Validate the complete raw BLAKE3-256 CIDv1 envelope, including absent blobs.
pub(crate) fn validate_blob_cid(cid: &ID) -> Result<()> {
    if !cid.as_cid().is_some_and(|c| {
        c.version() == cid::Version::V1
            && cid.is_raw()
            && c.hash().code() == u64::from(multihash_codetable::Code::Blake3_256)
            && c.hash().digest().len() == 32
    }) {
        return Err(BackendError::BlobInvalidCodec { cid: cid.clone() }.into());
    }
    Ok(())
}

/// Enforce the self-verifying blob invariant: `data` must hash to `cid`.
///
/// Backends call this on writes and whole reads, so corruption after a put
/// cannot escape as bytes claimed to match the requested CID. Because
/// [`ID::from_bytes`] always yields a raw-codec (`0x55`) CID, a non-raw `cid`
/// (e.g. a DAG-CBOR `0x71` entry/manifest address) can never match and is
/// reported as a mismatch.
pub(crate) fn verify_blob_cid(cid: &ID, data: &[u8]) -> Result<()> {
    let computed = ID::from_bytes(data);
    if &computed != cid {
        return Err(crate::backend::errors::BackendError::BlobHashMismatch {
            claimed: cid.clone(),
            computed,
        }
        .into());
    }
    Ok(())
}

/// BackendImpl trait abstracting the underlying storage mechanism for Eidetica entries.
///
/// This trait defines the essential operations required for storing, retrieving,
/// and querying entries and their relationships within databases and stores.
/// Implementations of this trait handle the specifics of how data is persisted
/// (e.g., in memory, on disk, in a remote database).
///
/// Much of the performance-critical logic, particularly concerning tree traversal
/// and tip calculation, resides within `BackendImpl` implementations, as the optimal
/// approach often depends heavily on the underlying storage characteristics.
///
/// All backend implementations must be `Send` and `Sync` to allow sharing across threads,
/// and implement `Any` to allow for downcasting if needed.
///
/// Instance wraps BackendImpl in a `Backend` struct that provides additional coordination
/// and will enable future development.
///
/// ## Verification Status
///
/// The backend stores a verification status for each entry, indicating whether
/// the entry has been authenticated by the higher-level authentication system.
/// The backend does not perform cryptographic authorization. Its status mutation
/// boundary enforces same-tree Verified parents and atomically maintains the
/// Verified frontier; the local Database/Transaction validator owns the remaining
/// signature, causal-settings and delegation checks.
///
/// ## Blob storage
///
/// Beyond entries, the backend is a content-addressed store for opaque blobs
/// (raw-codec `0x55` CIDs) that live out-of-band from the entry DAG; see the
/// `put_blob`/`get_blob`/`has_blob` methods and [`DEFAULT_MAX_BLOB_BYTES`].
#[async_trait]
pub trait BackendImpl: Send + Sync + Any {
    /// Whether login-scoped Derived builds have storage-owned per-login and
    /// aggregate admission across Begin, Stage and Publish. The service refuses
    /// optional uploads on engines that do not provide this boundary.
    fn supports_private_cache_admission(&self) -> bool {
        false
    }

    /// Read installation-local account data. These bytes are not Entries, Store
    /// state, or part of any sync/export tree. Callers encrypt credentials before
    /// persistence; backend-file access remains a trusted boundary.
    async fn local_account_record(&self, _name: &str) -> Result<Option<Vec<u8>>> {
        Err(BackendError::LocalAccountStorageUnsupported.into())
    }

    /// Atomically insert (expected `None`) or replace an exact observed record.
    /// A stale observation returns `false` without writing. No history is kept.
    async fn compare_exchange_local_account_record(
        &self,
        _name: &str,
        _expected: Option<&[u8]>,
        _replacement: &[u8],
    ) -> Result<bool> {
        Err(BackendError::LocalAccountStorageUnsupported.into())
    }

    /// List local login names, without returning credential contents.
    async fn local_account_names(&self) -> Result<Vec<String>> {
        Err(BackendError::LocalAccountStorageUnsupported.into())
    }

    /// Look up the published cached state for an exact request. Private
    /// builds are never returned.
    async fn resolve_store_state(
        &self,
        _request: &StoreStateRequest,
    ) -> Result<Option<RecordView>> {
        Err(BackendError::StoreStateStorageUnsupported.into())
    }

    /// Start a private build for a later atomic publish. The build is invisible
    /// to readers until published.
    async fn begin_store_state_staging(&self, _request: StoreStateRequest) -> Result<StagingToken> {
        Err(BackendError::StoreStateStorageUnsupported.into())
    }

    /// Add a chunk of records to a private build.
    async fn stage_store_state_records(
        &self,
        _token: &StagingToken,
        _records: RecordMutations,
    ) -> Result<()> {
        Err(BackendError::StoreStateStorageUnsupported.into())
    }

    /// Atomically publish a finished build as the cached state for its target.
    ///
    /// Returns the published record set. When a concurrent materializer published
    /// that same target first, its record set is adopted and this build is
    /// discarded — publishing the same state twice is a race, not an error.
    /// Repeating a publish with the same token is idempotent and must never
    /// remove the published state. Rejects a build holding a `None`-valued
    /// record, since staged deletes cannot be published yet.
    async fn publish_store_state(&self, _token: StagingToken) -> Result<RecordView> {
        Err(BackendError::StoreStateStorageUnsupported.into())
    }

    /// Discard a private build. Aborting an already-published token is harmless.
    async fn abort_store_state(&self, _token: StagingToken) -> Result<()> {
        Err(BackendError::StoreStateStorageUnsupported.into())
    }

    /// Read one exact record from published records. A missing key reads as
    /// `None`, never an error.
    async fn store_state_record_get(
        &self,
        _view: &RecordView,
        _key: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        Err(BackendError::StoreStateStorageUnsupported.into())
    }

    /// Read one ordered page of records. A `limit` of zero yields an empty page
    /// with no continuation. A view that no longer identifies published
    /// records errors with `InvalidStoreStateView`, never an empty page.
    async fn store_state_record_scan(
        &self,
        _view: &RecordView,
        _range: &RecordRange,
        _after: Option<&[u8]>,
        _limit: usize,
    ) -> Result<RecordPage> {
        Err(BackendError::StoreStateStorageUnsupported.into())
    }

    /// Clear cached derived state. Authoritative state and private
    /// builds are untouched.
    async fn clear_derived_store_state(&self) -> Result<()> {
        Err(BackendError::StoreStateStorageUnsupported.into())
    }
    /// Explicit offline reset of local trust decisions and disposable Store state.
    /// Preserves immutable Entries and authoritative Store state. Unsupported
    /// backends fail without a partial reset.
    async fn reset_local_verification(&self) -> Result<()> {
        Err(BackendError::StoreStateStorageUnsupported.into())
    }

    /// Retrieves an entry by its unique content-addressable ID.
    ///
    /// # Arguments
    /// * `id` - The ID of the entry to retrieve.
    ///
    /// # Returns
    /// A `Result` containing the `Entry` if found, or an `Error::NotFound` otherwise.
    /// Returns an owned copy to support concurrent access with internal synchronization.
    async fn get(&self, id: &ID) -> Result<Entry>;

    /// Read one Entry and its canonical DAG-CBOR length, up to and including `max_bytes`.
    ///
    /// A missing ID returns [`BackendError::EntryNotFound`]; an oversized Entry returns
    /// [`BackendError::EntryTooLarge`] before cloning the Entry or returning its payload
    /// through the storage driver. Backends without a bounded implementation return
    /// [`BackendError::BoundedEntryReadUnsupported`] rather than falling back to `get`.
    async fn get_bounded(&self, _id: &ID, _max_bytes: usize) -> Result<(Entry, usize)> {
        Err(BackendError::BoundedEntryReadUnsupported.into())
    }

    /// Gets the verification status of an entry.
    ///
    /// # Arguments
    /// * `id` - The ID of the entry to check.
    ///
    /// # Returns
    /// A `Result` containing the `VerificationStatus` if the entry exists, or an `Error::NotFound` otherwise.
    async fn get_verification_status(&self, id: &ID) -> Result<VerificationStatus>;

    /// Stores an entry.
    ///
    /// A **new** entry is stored as [`VerificationStatus::Unverified`]. The
    /// storage API deliberately does **not** accept a verification status: no
    /// caller may assert that an entry is verified. `Verified` is reached
    /// only by this node's local validation pass, which stores via `put` and
    /// then promotes the entry with
    /// [`update_verification_status`](Self::update_verification_status).
    ///
    /// If an entry with the same ID already exists, `put` is a **no-op**:
    /// entries are content-addressed and immutable, so the content is
    /// identical, and the existing verification status is left **untouched**.
    /// A re-`put` therefore never demotes a prior local promotion — routine
    /// on overlapping/bootstrap sync, where an already-`Verified` entry is
    /// commonly re-received. Status transitions go only through
    /// [`update_verification_status`](Self::update_verification_status).
    ///
    /// # Arguments
    /// * `entry` - The `Entry` to store.
    ///
    /// # Returns
    /// A `Result` indicating success or an error during storage.
    async fn put(&self, entry: Entry) -> Result<()>;

    /// Updates the verification status of an existing entry.
    ///
    /// This is the **only** way an entry becomes `Verified`, and it is
    /// reserved for this node's local validation pass (and a future
    /// re-verification pass). It is local-only — never reachable over the
    /// service wire — so a peer can never assert verification for us.
    ///
    /// Promotion requires every direct parent to exist in the same tree and be
    /// Verified, checked atomically with status/tip publication. Invalid promotion
    /// returns an error without changes. Failed is terminal until an offline reset.
    /// Demotion cascades to dependent Verified descendants and rebuilds tips once,
    /// atomically for the affected tree. Existing historical snapshots are unchanged.
    /// This parent guard does not replace the validator's cryptographic checks.
    ///
    /// # Arguments
    /// * `id` - The ID of the entry to update
    /// * `verification_status` - The new verification status
    ///
    /// # Returns
    /// A `Result` indicating success or `Error::NotFound` if the entry doesn't exist.
    async fn update_verification_status(
        &self,
        id: &ID,
        verification_status: VerificationStatus,
    ) -> Result<()>;

    /// Gets all entries with a specific verification status.
    ///
    /// This is useful for finding unverified entries that need authentication
    /// or for security audits.
    ///
    /// # Arguments
    /// * `status` - The verification status to filter by
    ///
    /// # Returns
    /// A `Result` containing a vector of entry IDs with the specified status.
    async fn get_entries_by_verification_status(
        &self,
        status: VerificationStatus,
    ) -> Result<Vec<ID>>;

    /// Returns the current [`Snapshot`] of `tree` — its sorted, deduplicated
    /// set of DAG tips.
    ///
    /// Tips are entries within `tree` that have no children *within that same
    /// tree*: an entry is a child of another iff it lists the other entry in
    /// its `parents` list.
    ///
    /// # Arguments
    /// * `tree` - The root ID of the tree to snapshot.
    async fn snapshot(&self, tree: &ID) -> Result<Snapshot>;

    /// Returns the retained non-Failed frontier of `tree`: present Unverified
    /// or Verified entries with no same-tree non-Failed direct child.
    ///
    /// Unlike the ancestor-closed Verified view, this is a selected-vertex
    /// frontier, not a proof about ancestry or a filter on historical Snapshot
    /// materialization. Missing parents and Failed ancestors may still be
    /// referenced by selected entries. Storage/status mutations publish this
    /// frontier atomically; reads must not scan history.
    async fn non_failed_snapshot(&self, tree: &ID) -> Result<Snapshot>;

    /// Read the retained verified frontier, up to and including `max_tips`.
    ///
    /// An oversized frontier returns [`BackendError::VerifiedFrontierTooLarge`]
    /// without collecting more than `max_tips` plus one sentinel tip. Backends
    /// must not reconstruct history or fall back to [`Self::verified_snapshot`];
    /// the default returns [`BackendError::BoundedVerifiedFrontierUnsupported`].
    async fn verified_snapshot_bounded(&self, _tree: &ID, _max_tips: usize) -> Result<Snapshot> {
        Err(BackendError::BoundedVerifiedFrontierUnsupported.into())
    }

    /// In one coherent read, check that the retained verified frontier of
    /// `tree` is exactly `[tip]` and that both `tip` and `member` exist in
    /// `tree` with Verified status. The raw frontier is irrelevant.
    /// Backends without this proof return `false`.
    async fn verified_single_tip_contains(
        &self,
        _tree: &ID,
        _tip: &ID,
        _member: &ID,
    ) -> Result<bool> {
        Ok(false)
    }

    /// Nearest strict main ancestors with `_index` payloads, stopping each
    /// path at its first payload. Store-parent links do not establish causality.
    /// `Some` certifies that `id` belongs to this exact tree and has complete,
    /// currently Verified ancestry ending at its root. An empty vector means
    /// no prior payloads; `None` means no such proof is available.
    async fn verified_index_parents(&self, _tree: &ID, _id: &ID) -> Result<Option<Vec<ID>>> {
        Ok(None)
    }

    /// Returns the retained verified [`Snapshot`] of `tree` — the tips of the
    /// maximal ancestor-closed, all-`Verified` prefix of the DAG — without
    /// scanning history.
    ///
    /// Backends maintain this frontier incrementally at the
    /// [`update_verification_status`](Self::update_verification_status)
    /// boundary, atomically with the status mutation that moves it. A
    /// still-`Unverified` tip is replaced by its nearest `Verified`
    /// ancestors; anything reachable only through an `Unverified` entry is
    /// excluded. Empty when the root itself is not `Verified`.
    ///
    /// The default implementation reconstructs the frontier from history (a
    /// full-tree load plus one status read per entry). It is a
    /// read-only reconstruction oracle, not a repair path: concrete backends
    /// override it with their retained state. Custom backends inherit correct
    /// behavior automatically.
    ///
    /// # Arguments
    /// * `tree` - The root ID of the tree to snapshot.
    async fn verified_snapshot(&self, tree: &ID) -> Result<Snapshot> {
        use std::collections::{BTreeSet, HashMap, HashSet};

        // `get_tree` order is height-then-ID, but stored heights are not
        // trusted here: entries built or received without heights order
        // arbitrarily, so membership runs in Kahn's topological order
        // (ready set deterministic in height-then-ID) instead of trusting
        // the load order. In-degree counts only edges inside the held set;
        // parents outside it are never prefix members, so entries with
        // missing parents are visited but never admitted.
        let entries = self.get_tree(tree).await?;
        let held: HashSet<ID> = entries.iter().map(|e| e.id()).collect();
        let mut parents_of: HashMap<ID, Vec<ID>> = HashMap::with_capacity(entries.len());
        let mut children_of: HashMap<ID, Vec<ID>> = HashMap::with_capacity(entries.len());
        let mut in_degree: HashMap<ID, usize> = HashMap::with_capacity(entries.len());
        let mut height_of: HashMap<ID, u64> = HashMap::with_capacity(entries.len());
        for e in &entries {
            e.validate()?;
            let id = e.id();
            height_of.insert(id.clone(), e.height());
            let parents = e.parents()?;
            let mut degree = 0usize;
            for p in &parents {
                children_of.entry(p.clone()).or_default().push(id.clone());
                if held.contains(p) {
                    degree += 1;
                }
            }
            parents_of.insert(id.clone(), parents);
            in_degree.insert(id, degree);
        }
        let mut ready: BTreeSet<(u64, ID)> = in_degree
            .iter()
            .filter(|&(_, &d)| d == 0)
            .map(|(id, _)| (height_of[id], id.clone()))
            .collect();

        let mut in_prefix: HashSet<ID> = HashSet::new();
        let mut covered: HashSet<ID> = HashSet::new();
        while let Some((_, id)) = ready.pop_first() {
            if let Some(kids) = children_of.get(&id) {
                for kid in kids.clone() {
                    let d = in_degree.get_mut(&kid).expect("in_degree entry exists");
                    *d -= 1;
                    if *d == 0 {
                        ready.insert((height_of[&kid], kid));
                    }
                }
            }
            if self.get_verification_status(&id).await? != VerificationStatus::Verified {
                continue;
            }
            let empty = Vec::new();
            let parents = parents_of.get(&id).unwrap_or(&empty);
            if parents.iter().all(|p| in_prefix.contains(p)) {
                in_prefix.insert(id.clone());
                // Every parent now has a verified child, so it is interior to
                // the prefix and cannot itself be a frontier tip.
                for p in parents {
                    covered.insert(p.clone());
                }
            }
        }

        Ok(Snapshot::new(
            in_prefix
                .into_iter()
                .filter(|id| !covered.contains(id))
                .collect(),
        ))
    }

    /// Conservatively repair one tree under a single backend serialization boundary.
    /// Demotes inconsistent Verified entries to Unverified, never promotes or clears
    /// Failed decisions, and replaces retained tips atomically. Immutable Entries and
    /// Store state are unchanged. Structural/storage errors roll back the operation.
    /// Custom backends must implement this explicitly; no non-atomic default is safe.
    async fn repair_verification(&self, _tree: &ID) -> Result<VerificationRepair> {
        Err(BackendError::VerificationRepairUnsupported.into())
    }

    /// Returns the snapshot of a specific store within a given tree.
    ///
    /// Store tips are entries within the store that have no children *within
    /// that same store*. An entry is a child of another within a store if it
    /// lists the other entry in its `store_parents` list for that store name.
    ///
    /// # Arguments
    /// * `tree` - The root ID of the parent tree.
    /// * `store` - The name of the store for which to find tips.
    async fn store_snapshot(&self, tree: &ID, store: &str) -> Result<Snapshot>;

    /// Read the indexed tips of a named Store only when the raw main frontier
    /// and the retained verified main frontier agree in the same backend view.
    /// Return `None` if unavailable; never reconstruct either frontier here.
    async fn try_verified_store_snapshot(
        &self,
        tree: &ID,
        store: &str,
    ) -> Result<Option<Snapshot>> {
        Ok(self
            .try_verified_store_boundary(tree, store)
            .await?
            .map(|(_, tips)| tips))
    }

    /// Like [`Self::try_verified_store_snapshot`], but retain the paired main
    /// frontier so a caller can bind multiple Store reads to the same cut.
    /// Requires complete tree-scoped raw main and Store tips, ancestor-closed
    /// verification evidence, and a single view of those indices. If the
    /// backend cannot establish completeness, return `None`. No history fallback.
    async fn try_verified_store_boundary(
        &self,
        _tree: &ID,
        _store: &str,
    ) -> Result<Option<(Snapshot, Snapshot)>> {
        Ok(None)
    }

    /// Like [`Self::try_verified_store_boundary`], but only for best-effort
    /// Store-tip observations, including their Settings reads. Independently
    /// limit raw main and verified main to 256 tips each and Store to 64 tips,
    /// before copying the frontiers. A backend may read one extra ID per index
    /// to detect overflow, but must return `None` rather than compare or return
    /// truncated sets. Backends without a bounded implementation return `None`.
    async fn try_verified_store_boundary_bounded(
        &self,
        _tree: &ID,
        _store: &str,
    ) -> Result<Option<(Snapshot, Snapshot)>> {
        Ok(None)
    }

    /// Returns the store snapshot as of a specific main-tree snapshot.
    ///
    /// Finds Store contributions in the boundary's main ancestry, then removes
    /// those consumed by explicit Store-parent edges in that cut. A main
    /// descendant alone must not hide an unconsumed Store tip.
    /// This raw traversal does not certify verification status; default
    /// transactions supply an accepted main boundary.
    ///
    /// # Arguments
    /// * `tree` - The root ID of the parent tree.
    /// * `store` - The name of the store for which to find tips.
    /// * `main_snapshot` - Snapshot of the parent tree defining the boundary.
    async fn store_snapshot_at(
        &self,
        tree: &ID,
        store: &str,
        main_snapshot: &Snapshot,
    ) -> Result<Snapshot>;

    /// Retrieves the IDs of all top-level root entries stored in the backend.
    ///
    /// Top-level roots are entries that are themselves roots of a tree
    /// (i.e., `entry.is_root()` is true) and are not part of a larger tree structure
    /// tracked by the backend (conceptually, their `tree.root` field is empty or refers to themselves,
    /// though the implementation detail might vary). These represent the starting points
    /// of distinct trees managed by the database.
    ///
    /// # Returns
    /// A `Result` containing a vector of top-level root entry IDs or an error.
    async fn all_roots(&self) -> Result<Vec<ID>>;

    /// Finds the merge base (common dominator) of the given entry IDs within a store.
    ///
    /// The merge base is the lowest ancestor that ALL paths from ALL entries must pass through.
    /// This is different from the traditional LCA - if there are parallel paths that bypass
    /// a common ancestor, that ancestor is not the merge base. This is used to determine
    /// optimal computation boundaries for CRDT state calculation.
    ///
    /// # Arguments
    /// * `tree` - The root ID of the tree
    /// * `store` - The name of the store context
    /// * `entry_ids` - The entry IDs to find the merge base for
    ///
    /// # Returns
    /// A `Result` containing `Some(id)` for the merge base, or `None` when the
    /// entries share no common ancestor.
    ///
    /// `None` is a valid result, not an error. A store created independently on
    /// two peers — it did not exist at the point they forked, so neither side's
    /// first write has a store parent in common — has two roots and no shared
    /// ancestor. Those histories merge from the empty base, the same way the
    /// main tree already merges two disjoint roots into a diamond. Callers
    /// materialize from a default state and fold the full ancestry.
    ///
    /// Seeds and reached parents must exist and belong to this tree and Store.
    /// Missing entries return `BackendError::EntryNotFound`, entries in another
    /// tree return `BackendError::EntryNotInTree`, and same-tree nonmembers return
    /// `BackendError::EntryNotInSubtree`. A returned base is a fold boundary,
    /// not a completeness check for its older ancestry.
    async fn find_merge_base(&self, tree: &ID, store: &str, entry_ids: &[ID])
    -> Result<Option<ID>>;

    /// Returns a reference to the backend instance as a dynamic `Any` type.
    ///
    /// This allows for downcasting to a concrete backend implementation if necessary,
    /// enabling access to implementation-specific methods. Use with caution.
    fn as_any(&self) -> &dyn Any;

    /// Retrieves all entries belonging to a specific tree, sorted topologically.
    ///
    /// The entries are sorted primarily by their height (distance from the root)
    /// and secondarily by their ID to ensure a consistent, deterministic order suitable
    /// for reconstructing the tree's history.
    ///
    /// **Note:** This potentially loads the entire history of the tree. Use cautiously,
    /// especially with large trees, as it can be memory-intensive.
    ///
    /// # Arguments
    /// * `tree` - The root ID of the tree to retrieve.
    ///
    /// # Returns
    /// A `Result` containing a vector of all `Entry` objects in the tree,
    /// sorted topologically, or an error.
    async fn get_tree(&self, tree: &ID) -> Result<Vec<Entry>>;

    /// Retrieves all entries belonging to a specific store within a tree, sorted topologically.
    ///
    /// Similar to `get_tree`, but limited to entries that are part of the specified store.
    /// The entries are sorted primarily by their height within the store (distance
    /// from the store's initial entry/entries) and secondarily by their ID.
    ///
    /// **Note:** This potentially loads the entire history of the store. Use with caution.
    ///
    /// # Arguments
    /// * `tree` - The root ID of the parent tree.
    /// * `store` - The name of the store to retrieve.
    ///
    /// # Returns
    /// A `Result` containing a vector of all `Entry` objects in the store,
    /// sorted topologically according to their position within the store, or an error.
    async fn get_store(&self, tree: &ID, store: &str) -> Result<Vec<Entry>>;

    /// Retrieves all entries belonging to a specific tree up to the given tips, sorted topologically.
    ///
    /// Similar to `get_tree`, but only includes entries that are ancestors of the provided tips.
    /// This allows reading from a specific state of the tree defined by those tips.
    ///
    /// # Arguments
    /// * `tree` - The root ID of the tree to retrieve.
    /// * `tips` - The tip IDs defining the state to read from.
    ///
    /// # Returns
    /// A `Result` containing a vector of `Entry` objects in the tree up to the given tips,
    /// sorted topologically, or an error.
    ///
    /// # Errors
    /// - `EntryNotFound` if any tip doesn't exist locally
    /// - `EntryNotInTree` if any tip belongs to a different tree
    async fn get_tree_from_tips(&self, tree: &ID, tips: &[ID]) -> Result<Vec<Entry>>;

    /// Within `tree`, decide whether every entry in `targets` is an
    /// ancestor-or-equal of some entry in `from` — i.e. whether the `from`
    /// snapshot is at-or-ahead-of the `targets` snapshot.
    ///
    /// Returns a three-state [`Reachability`] rather than a bare bool so a
    /// *proven* negative is distinguishable from "not enough local history to
    /// decide" (see [`Reachability::Indeterminate`]). This is the cheap
    /// counterpart to [`get_tree_from_tips`](Self::get_tree_from_tips) when only
    /// an at-or-ahead-of answer is needed, not the materialised ancestor set.
    ///
    /// **Bounded by the target floor.** The walk never descends below the
    /// minimum target height: an entry below every remaining target cannot be
    /// one, nor reach one through still-lower parents (parent heights strictly
    /// decrease). Cost therefore tracks the height gap between `from` and
    /// `targets` on *both* the reachable and unreachable paths, not the size of
    /// the tree — which matters because this runs on every delegated-entry
    /// validation (and re-validation).
    ///
    /// **Validation is symmetric.** Both `from` and `targets` are checked to be
    /// real entries of `tree`. An entry that exists but belongs to another tree
    /// is a `from`/target integrity violation and errors. An entry that is
    /// *missing locally* is not a negative: it makes the verdict
    /// [`Indeterminate`](Reachability::Indeterminate) and is reported in
    /// `missing`, so a partially-synced history is never mistaken for a
    /// regression. Membership is *presence in the tree*, not
    /// `VerificationStatus::Verified`.
    ///
    /// A target equal to a `from` entry is reached; an empty `targets` is
    /// vacuously [`Reachable`](Reachability::Reachable).
    ///
    /// # Errors
    /// - `EntryNotInTree` if any `from` or `targets` entry exists but belongs to
    ///   a different tree
    ///
    /// The default implementation performs the walk via [`get`](Self::get); a
    /// backend may override it with a single-query traversal.
    async fn check_targets_reachable_from(
        &self,
        tree: &ID,
        from: &[ID],
        targets: &[ID],
    ) -> Result<Reachability> {
        use std::collections::HashSet;

        // An empty `from` snapshot dominates nothing: any required target is
        // definitively unreachable. This is a *proven* negative, not
        // Indeterminate — no amount of syncing lets an empty claim catch up to a
        // non-empty floor, so we never load the targets to decide it.
        if from.is_empty() && !targets.is_empty() {
            return Ok(Reachability::Unreachable);
        }

        // Validate targets and take the height floor. A target that EXISTS but
        // is foreign is an integrity violation; a MISSING target means we can't
        // establish the floor, so it becomes a want-list item (Indeterminate),
        // never a silent negative.
        let mut unmet: HashSet<ID> = HashSet::with_capacity(targets.len());
        let mut missing: Vec<ID> = Vec::new();
        let mut floor_height = u64::MAX;
        for target in targets {
            match self.get(target).await {
                Ok(entry) => {
                    if !entry.in_tree(tree) {
                        return Err(BackendError::EntryNotInTree {
                            entry_id: target.clone(),
                            tree_id: tree.clone(),
                        }
                        .into());
                    }
                    floor_height = floor_height.min(entry.height());
                    unmet.insert(target.clone());
                }
                Err(e) if e.is_not_found() => {
                    unmet.insert(target.clone());
                    missing.push(target.clone());
                }
                Err(e) => return Err(e),
            }
        }

        let mut visited: HashSet<ID> = HashSet::with_capacity(from.len());
        let mut stack: Vec<ID> = Vec::new();

        // Seed with `from`: a foreign tip is a forgery (error); a missing tip is
        // a want-list item. Only expand parents of entries above the floor.
        for tip in from {
            match self.get(tip).await {
                Ok(entry) => {
                    if !entry.in_tree(tree) {
                        return Err(BackendError::EntryNotInTree {
                            entry_id: tip.clone(),
                            tree_id: tree.clone(),
                        }
                        .into());
                    }
                    if visited.insert(tip.clone()) {
                        unmet.remove(tip);
                        if entry.height() > floor_height {
                            stack.extend(entry.parents()?);
                        }
                    }
                }
                Err(e) if e.is_not_found() => missing.push(tip.clone()),
                Err(e) => return Err(e),
            }
        }

        // Bounded ancestor walk. A foreign ancestor is simply not part of this
        // tree's history (skip); a missing one blocks the decision (want-list).
        while !unmet.is_empty() {
            let Some(current) = stack.pop() else { break };
            if !visited.insert(current.clone()) {
                continue;
            }
            match self.get(&current).await {
                Ok(entry) => {
                    if !entry.in_tree(tree) {
                        continue;
                    }
                    unmet.remove(&current);
                    if entry.height() > floor_height {
                        stack.extend(entry.parents()?);
                    }
                }
                Err(e) if e.is_not_found() => missing.push(current.clone()),
                Err(e) => return Err(e),
            }
        }

        Ok(if unmet.is_empty() {
            Reachability::Reachable
        } else if !missing.is_empty() {
            missing.sort();
            missing.dedup();
            Reachability::Indeterminate { missing }
        } else {
            Reachability::Unreachable
        })
    }

    /// Retrieves all entries belonging to a specific store at the given snapshot, sorted topologically.
    ///
    /// Follow explicit Store parents, including the tips themselves. Ignore
    /// known seed tips outside this tree or Store, but do not ignore an invalid
    /// parent reached from a valid tip. A missing tip or parent returns
    /// `BackendError::EntryNotFound`; a reached parent in another tree returns
    /// `BackendError::EntryNotInTree`; a reached same-tree parent outside the
    /// Store returns `BackendError::EntryNotInSubtree`. Never return a partial
    /// fold input: callers may publish the result under the immutable Snapshot key.
    ///
    /// # Arguments
    /// * `tree` - The root ID of the parent tree.
    /// * `store` - The name of the store to retrieve.
    /// * `snapshot` - The store snapshot defining the state to read from.
    async fn store_at(&self, tree: &ID, store: &str, snapshot: &Snapshot) -> Result<Vec<Entry>>;

    // === Blob Storage Methods ===
    //
    // Content-addressed storage for opaque binary blobs that live *out-of-band*
    // from the entry DAG. A blob is addressed by the raw-codec (`0x55`) BLAKE3
    // CID of its bytes ([`ID::from_bytes`]); an entry references a blob simply
    // by embedding that CID string in ordinary store data — no new store type.
    //
    // Blobs are whole, immutable and deduped (the content-addressed key gives
    // dedup for free). They cannot be regenerated from the DAG, so they are
    // removed only by an explicit GC pass, and never while pinned (below).
    //
    // These methods are deliberately codec-blind at the trait level — callers
    // pass a `0x55` CID — but the *semantics* are raw bytes only; structured
    // (`0x71`) objects are entries and use `get`/`put`. See `ID::codec`.

    /// Store an opaque blob under its content address (the raw-codec CID of
    /// `data`).
    ///
    /// Idempotent: storing the same bytes twice is a no-op (content-addressed
    /// dedup keyed on `cid`). Implementations MUST reject bytes whose hash does
    /// not match `cid` ([`BackendError::BlobHashMismatch`]) so the
    /// self-verifying guarantee of [`get_blob`](Self::get_blob) holds.
    /// Inputs larger than [`DEFAULT_MAX_BLOB_BYTES`] MUST be rejected with
    /// [`BackendError::BlobTooLarge`] before hashing or changing storage.
    ///
    /// # Arguments
    /// * `cid` - The content address; must equal `ID::from_bytes(&data)`.
    /// * `data` - The opaque blob bytes.
    async fn put_blob(&self, cid: &ID, data: Vec<u8>) -> Result<()>;

    /// Publish a blob and record its access time for an Instance put.
    /// Built-in engines sample the clock at publication and stamp atomically.
    /// The default preserves the two-step behavior for custom backends that
    /// haven't implemented this seam.
    #[doc(hidden)]
    async fn put_blob_accessed(&self, cid: &ID, data: Vec<u8>, clock: &dyn Clock) -> Result<()> {
        self.put_blob(cid, data).await?;
        self.touch_blob_accessed(cid, clock.now_millis() as i64)
            .await
    }

    /// Fetch a blob by content address from local storage.
    ///
    /// Returns `Ok(None)` if the blob is not held locally. Bytes returned are
    /// guaranteed to hash to `cid`; reads reject corruption after a verified put.
    async fn get_blob(&self, cid: &ID) -> Result<Option<Vec<u8>>>;

    /// Read a byte range of a blob's data without materializing the whole blob.
    ///
    /// `range` is clamped to the blob's length (an over-long `end` yields the
    /// available tail; an empty or past-the-end range yields empty bytes).
    /// Returns `Ok(None)` only when the blob is not held. The bytes are raw blob
    /// content, not bao-encoded — the trusted local read path and the verified
    /// serve path both slice through here so a range read of a large blob never
    /// whole-loads it.
    async fn get_blob_range(&self, cid: &ID, range: Range<u64>) -> Result<Option<Vec<u8>>>;

    /// Fetch a blob's `(size, pre-order bao outboard)` for verified range
    /// serving, without materializing its data. Returns `Ok(None)` if absent.
    /// The outboard lets a range serve encode a verified window after reading
    /// only that window via [`get_blob_range`](Self::get_blob_range) — no
    /// whole-blob re-hash.
    async fn get_blob_header(&self, cid: &ID) -> Result<Option<(u64, Vec<u8>)>>;

    /// Cheap existence check for a blob, without materializing its bytes.
    async fn has_blob(&self, cid: &ID) -> Result<bool>;

    // === Blob pinning / GC ===
    //
    // All local-engine concerns: pins are instance-LOCAL retention assertions
    // (they do not replicate), and GC runs against this engine's own store.
    // Retention records and sweep inputs stay below the `Backend` seam. A
    // remote client may request GC, but its daemon performs the sweep. No
    // Instance or wire API enumerates blobs or exposes application pinning.

    /// Stamp a blob's last-access time to `now_ms` (epoch ms). No-op if absent.
    async fn touch_blob_accessed(&self, cid: &ID, now_ms: i64) -> Result<()> {
        self.stamp_blob_accessed(cid, now_ms).await.map(|_| ())
    }

    /// Attempt to stamp recency, returning whether exactly one blob was updated.
    /// Verified read hits must not return success unless the stamp is recorded.
    #[doc(hidden)]
    async fn stamp_blob_accessed(&self, cid: &ID, now_ms: i64) -> Result<bool>;

    /// Delete a blob outright (complete-only deletion). Returns whether it
    /// existed. Does not touch pins; GC uses [`Self::evict_blob`] instead.
    async fn delete_blob(&self, cid: &ID) -> Result<bool>;

    /// Delete a GC candidate only if it is still unpinned and its metadata
    /// matches the observed snapshot. Both conditions and the delete are atomic
    /// with respect to pin, access and publication changes. Returns `false` if
    /// absent, pinned, or changed since selection.
    async fn evict_blob(&self, observed: &BlobMeta) -> Result<bool>;

    /// Enumerate the metadata for every locally-held blob — the
    /// GC sweep input. Engine-internal; not exposed over the wire.
    async fn all_blob_meta(&self) -> Result<Vec<BlobMeta>>;

    /// Pin a blob for `(user_id, database_id)`. Idempotent. `database_id` is the
    /// empty string for a pin not tied to a specific database. A pinned blob is
    /// never GC'd. The `eidetica:wanted:v1/` user prefix is reserved for
    /// Instance-managed registration roots, not general engine pins.
    async fn pin_blob(&self, user_id: &str, database_id: &str, blob_cid: &ID) -> Result<()>;

    /// Remove a `(user_id, database_id, blob)` pin. Returns whether it existed.
    async fn unpin_blob(&self, user_id: &str, database_id: &str, blob_cid: &ID) -> Result<bool>;

    /// Atomically replace the complete pin set for one `(user_id, database_id)`.
    /// Other owners and databases are untouched. An empty set clears this pair.
    async fn replace_blob_pins(
        &self,
        user_id: &str,
        database_id: &str,
        wanted: &BTreeSet<ID>,
    ) -> Result<()>;

    /// Read the pins for one `(user_id, database_id)` without enumerating other pairs.
    async fn blob_pins_for(&self, user_id: &str, database_id: &str) -> Result<BTreeSet<ID>>;

    /// Whether this exact `(user_id, database_id, blob_cid)` pin exists.
    async fn has_blob_pin(&self, user_id: &str, database_id: &str, blob_cid: &ID) -> Result<bool> {
        Ok(self
            .blob_pins_for(user_id, database_id)
            .await?
            .contains(blob_cid))
    }

    /// The GC root set: every distinct blob CID with at least one live pin.
    async fn pinned_cids(&self) -> Result<HashSet<ID>>;

    /// Every `(user_id, database_id, blob_cid)` trusted engine retention record; never exposed
    /// over the wire as an inventory.
    async fn all_blob_pins(&self) -> Result<Vec<(String, String, ID)>>;

    /// Total bytes of the distinct blobs pinned by `user_id` (provenance/quota).
    async fn pinned_size_by_user(&self, user_id: &str) -> Result<u64>;

    /// Get the store parent IDs for a specific entry and store, sorted by height then ID.
    ///
    /// This method retrieves the parent entry IDs for a given entry in a specific store
    /// context, sorted using the same deterministic ordering used throughout the system
    /// (height ascending, then ID ascending for ties).
    ///
    /// # Arguments
    /// * `tree_id` - The ID of the tree containing the entry
    /// * `entry_id` - The ID of the entry to get parents for
    /// * `store` - The name of the store context
    ///
    /// # Returns
    /// A `Result` containing a `Vec<ID>` of parent entry IDs sorted by (height, ID).
    /// Returns empty vec if the entry has no parents in the store.
    async fn get_sorted_store_parents(
        &self,
        tree_id: &ID,
        entry_id: &ID,
        store: &str,
    ) -> Result<Vec<ID>>;

    /// Gets all entries between one entry and multiple target entries (exclusive of start, inclusive of targets).
    ///
    /// This function correctly handles diamond patterns by finding ALL entries that are
    /// reachable from any of the to_ids by following parents back to from_id, not just single paths.
    /// The results are deduplicated and sorted by height then ID for deterministic CRDT merge ordering.
    ///
    /// # Arguments
    /// * `tree_id` - The ID of the tree containing the entries
    /// * `store` - The name of the store context
    /// * `from_id` - The starting entry ID (not included in result), or `None`
    ///   to walk the full ancestry of `to_ids` — the empty-base case, where the
    ///   targets share no common ancestor
    /// * `to_ids` - The target entry IDs (all included in result)
    ///
    /// # Returns
    /// A `Result<Vec<ID>>` containing all entry IDs between from and any of the targets, deduplicated and sorted by height then ID
    async fn get_path_from_to(
        &self,
        tree_id: &ID,
        store: &str,
        from_id: Option<&ID>,
        to_ids: &[ID],
    ) -> Result<Vec<ID>>;

    // === Instance Metadata Methods ===
    //
    // These methods manage persistent instance-level state including the device key
    // and system database IDs. The presence of metadata indicates an initialized instance.

    /// Get the instance metadata.
    ///
    /// Returns `None` for a fresh/uninitialized backend, `Some(metadata)` for an
    /// initialized instance. This is used during `Instance::open_backend()` to determine
    /// whether to create a new instance or load an existing one.
    ///
    /// # Returns
    /// A `Result` containing `Option<InstanceMetadata>`:
    /// - `Some(metadata)` if the instance has been initialized
    /// - `None` if the backend is fresh/uninitialized
    async fn get_instance_metadata(&self) -> Result<Option<InstanceMetadata>>;

    /// Set the instance metadata.
    ///
    /// This is called during instance creation to persist the device public key and
    /// system database IDs. It may also be called when enabling sync to update
    /// the `sync_db` field.
    ///
    /// # Arguments
    /// * `metadata` - The instance metadata to persist
    ///
    /// # Returns
    /// A `Result` indicating success or an error during storage.
    async fn set_instance_metadata(&self, metadata: &InstanceMetadata) -> Result<()>;

    /// Get the instance secrets (private key material).
    ///
    /// Returns `None` if no secrets have been saved.
    async fn get_instance_secrets(&self) -> Result<Option<InstanceSecrets>>;

    /// Set the instance secrets (private key material).
    ///
    /// This is called during instance creation to persist the device signing key
    /// separately from the public metadata.
    ///
    /// # Arguments
    /// * `secrets` - The instance secrets to persist
    ///
    /// # Returns
    /// A `Result` indicating success or an error during storage.
    async fn set_instance_secrets(&self, secrets: &InstanceSecrets) -> Result<()>;
}

#[cfg(test)]
mod verification_status_codec_tests {
    use super::{CacheScope, VerificationStatus};

    #[test]
    fn cache_scope_login_preserves_encoding() {
        let scope = CacheScope::Login("login-uuid".into());
        let wire = r#"{"User":"login-uuid"}"#;
        assert_eq!(serde_json::to_string(&scope).unwrap(), wire);
        assert_eq!(serde_json::from_str::<CacheScope>(wire).unwrap(), scope);
        assert_eq!(scope.storage_key(), Some("login-uuid"));
        assert_eq!(
            serde_json::to_string(&CacheScope::Shared).unwrap(),
            r#""Shared""#
        );
        assert_eq!(CacheScope::Shared.storage_key(), None);
    }

    /// Every variant round-trips through the persistence codec, the codes
    /// are the expected stable values, and they are mutually distinct. This
    /// pins the on-disk contract so a future state must take a *new* code
    /// rather than renumber an existing one (which would silently
    /// reinterpret already-stored data).
    #[test]
    fn db_int_roundtrip_and_stable_codes() {
        for v in [
            VerificationStatus::Verified,
            VerificationStatus::Unverified,
            VerificationStatus::Failed,
        ] {
            assert_eq!(VerificationStatus::from_db_int(v.as_db_int()).unwrap(), v);
        }
        // Stable wire/disk values — changing any of these is a data-format
        // break, not a refactor.
        assert_eq!(VerificationStatus::Verified.as_db_int(), 0);
        assert_eq!(VerificationStatus::Failed.as_db_int(), 1);
        assert_eq!(VerificationStatus::Unverified.as_db_int(), 2);
    }

    /// An unknown code (e.g. one a *future* `Trusted` would use, or storage
    /// corruption) must be rejected, never silently mapped onto an existing
    /// state. This is what makes adding a state additively safe: an old
    /// binary fails closed on data it does not understand.
    #[test]
    fn unknown_db_int_is_rejected_not_coerced() {
        for code in [3_i64, 4, 99, -1] {
            assert!(
                VerificationStatus::from_db_int(code).is_err(),
                "code {code} must error, not coerce to an existing state"
            );
        }
    }
}
