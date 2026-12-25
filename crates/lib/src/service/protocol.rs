//! Wire protocol types for the Eidetica service.
//!
//! The protocol uses length-prefixed JSON frames over a Unix domain socket.
//! Each frame is a 4-byte big-endian length followed by the JSON payload.
//!
//! ## Request shape
//!
//! `ServiceRequest` is a flat enum holding pre-authentication lifecycle messages
//! (`TrustedLoginAccount`, `SignerChallenge`, `TrustedLoginProve`), the pre-auth `GetInstanceMetadata`
//! query, and an `AuthenticatedDb` wrapper that carries every storage operation
//! (including any user-management writes against `_users`). The wrapper
//! bundles the `(root_id, identity)` scope so the server can validate each
//! op against the connection's session keyset and the target database's
//! auth settings. Pre-auth verification of the session pubkey happens once at
//! authentication via a challenge-response handshake.
//!
//! The login lifecycle is **trusted** in the sense that the daemon ships the
//! user's encrypted credentials (salt + AES-GCM ciphertext) to anyone who can
//! connect to the socket and asks for them. This is safe in the local-socket
//! model — filesystem permissions on the socket already bound the caller set
//! to processes that could read the underlying DB files directly. A network
//! transport would need a different shape (PAKE: OPAQUE/SRP) so the server
//! doesn't release the blob until the client proves password knowledge in a
//! way that doesn't leak it. The `TrustedLogin*` naming is a load-bearing
//! reminder of that assumption — see § Trusted login threat model in the
//! Service Architecture doc.
//!
//! `AuthenticatedDb` requests carry the caller's `root_id`/`identity` and are
//! gated per-tree by the daemon's permission check; clients populate these
//! from the session established by trusted login or proof of a caller-held signer.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize, de};
use serde_json::value::RawValue;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::account::AccountInfo;
use crate::auth::crypto::PublicKey;
use crate::auth::types::{Permission, SigKey};
use crate::backend::{InstanceMetadata, RecordPage, RecordRange, StoreStateRequest};
use crate::database::VerifiedStoreTip;
use crate::entry::{Entry, ID};
use crate::instance::{GcOptions, GcReport};
use crate::service::error::ServiceError;
use crate::snapshot::Snapshot;
pub use crate::state::ReadScope;
use crate::sync::{Address, DatabaseTicket, protocol::SyncRequestAuth};

/// Protocol version. Version 0 indicates an unstable protocol that may change
/// without notice between releases. The required revision below makes this
/// breaking watch shape v0.1; clients and daemons upgrade together.
///
/// Updated peers reject unknown operations with [`ServiceResponse::Unsupported`],
/// fail one call for unknown responses, and ignore unknown optional notification
/// variants. Known payloads and required nested types remain strict. There is no
/// capability negotiation or downgrade. Pre-change v0 peers still disconnect on
/// unknown variants; keeping v0 does not retroactively make them extensible.
/// `#[non_exhaustive]` protects Rust source compatibility, not the wire.
pub const PROTOCOL_VERSION: u32 = 0;

/// Breaking revision within unstable v0. Both peers must speak v0.1;
/// no legacy watch payload or visibility fallback is supported.
pub const PROTOCOL_REVISION: u32 = 1;

/// Maximum frame size: 64 MiB.
pub const MAX_FRAME_SIZE: u32 = 64 * 1024 * 1024;

/// Record payload budget leaving room for the JSON envelope and length prefix.
pub const MAX_RECORD_CHUNK_BYTES: u32 = MAX_FRAME_SIZE - 1024 * 1024;

/// Budget for the JSON byte array alone, in either a blob put or reply.
/// The frame encoder still checks the complete payload (including the envelope).
pub(super) const MAX_BLOB_ARRAY_BYTES: usize = MAX_FRAME_SIZE as usize - 1024 * 1024;

/// Exact compact JSON length for a byte array, without allocating it.
pub(super) fn blob_array_size(bytes: &[u8]) -> usize {
    let digits: usize = bytes
        .iter()
        .map(|&b| match b {
            0..=9 => 1,
            10..=99 => 2,
            _ => 3,
        })
        .sum();
    2 + digits + bytes.len().saturating_sub(1)
}

/// Check put admission on both sides of the socket, before serializing on the
/// client and independently before changing storage on the daemon.
pub(super) fn validate_blob_put_frame(bytes: &[u8]) -> crate::Result<()> {
    crate::backend::validate_blob_size(bytes.len())?;
    let encoded = blob_array_size(bytes);
    if encoded > MAX_BLOB_ARRAY_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("blob put exceeds the service JSON array budget: {encoded} bytes (max {MAX_BLOB_ARRAY_BYTES})"),
        ).into());
    }
    Ok(())
}

/// Default upper bound for an encoded record page.
pub const MAX_RECORD_PAGE_BYTES: u32 = 4 * 1024 * 1024;

/// Handshake message sent by the client on connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Handshake {
    pub protocol_version: u32,
    pub protocol_revision: u32,
}

/// Handshake acknowledgment sent by the server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandshakeAck {
    pub protocol_version: u32,
    pub protocol_revision: u32,
}

// ===========================================================================
// Database-level wire API.
//
// Every tree-scoped storage operation rides this single op enum: the server runs the
// `Database` layer on its local instance, so verify-on-read and the Verified
// frontier are server-side by construction, and every op is intrinsically
// (tree, store, identity)-scoped. Carried in `ServiceRequest::AuthenticatedDb`.
// ===========================================================================

/// A CRDT store's materialized state on the wire. Concrete `Store<T>` typing
/// stays client-side sugar over this; the cache path already ships
/// `serde_json` bytes today, so this introduces no new representation.
pub type WireCrdtValue = serde_json::Value;

/// Everything a client needs to build **and sign** an entry locally without
/// further round-trips. The client owns its keys, so signing stays
/// client-side; only the inputs `Transaction::commit` reads from storage
/// before signing travel here. Heights accompany each parent so the client
/// computes entry height without a follow-up `GetEntry` per parent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionContext {
    /// Main-tree parent tips with their heights, in the caller's `scope`.
    pub main_parents: Vec<(ID, u64)>,
    /// Per-store parent tips (with heights) reachable from `main_parents`.
    pub subtree_parents: BTreeMap<String, Vec<(ID, u64)>>,
    /// `_settings` tips this transaction pins in signed metadata.
    pub settings_tips: Vec<ID>,
    /// Merged `_settings` state the entry is authored against (used to build
    /// the auth settings the signature is validated under).
    pub settings_value: WireCrdtValue,
}

/// Response for ComputeMergeState: lowest common ancestor + path to tips.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MergeState {
    /// `None` when the entries share no common ancestor: the state is folded
    /// from a default over the tips' full ancestry, which the client fetches
    /// as whole entries (`GetStoreEntries`) rather than as a path of IDs.
    pub merge_base: Option<ID>,
    /// Entries between the base and the tips; empty when `merge_base` is
    /// `None`.
    pub path: Vec<ID>,
}

/// JSON-safe wire representation of opaque byte-keyed record mutations.
pub type WireRecordMutations = Vec<(Vec<u8>, Option<Vec<u8>>)>;

/// Database-level operations the server runs on its local `Database`.
///
/// The target database (`root_id`) and identity claim travel in
/// [`AuthenticatedDbRequest`]; the per-tree gate runs against `root_id`
/// before dispatch, except when the server verifies the signed Entry itself
/// (submit) or checks Admin on `_databases` (set-metadata).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum DatabaseOp {
    /// Resolve cached state through an opaque view onto one published record set.
    ResolveStoreState { request: StoreStateRequest },
    /// Begin a private build.
    BeginStoreStateStaging { request: StoreStateRequest },
    /// Upload one idempotent chunk into the private build.
    StageStoreStateRecords {
        token: String,
        chunk_id: u64,
        records: WireRecordMutations,
    },
    /// Publish the private build and return a view onto the published record set.
    PublishStoreState { token: String },
    /// Discard an unfinished private build.
    AbortStoreState { token: String },
    /// Fetch one record from a published record set.
    StoreStateRecordGet { view: String, key: Vec<u8> },
    /// Fetch one bounded page from a published record set.
    StoreStateRecordScan {
        view: String,
        range: RecordRange,
        after: Option<Vec<u8>>,
        max_records: u32,
        max_encoded_bytes: u32,
    },
    /// Acquire everything needed to build+sign a transaction locally for the
    /// given stores, with parents drawn from `scope`'s snapshot. Gate Read.
    BeginTransaction {
        stores: Vec<String>,
        scope: ReadScope,
    },
    /// Submit a finished, client-signed entry. The server stores it
    /// `Unverified` and runs its **own** verification pass — it never trusts
    /// a submitted entry's claimed validity. Submit is *verification-gated,
    /// not session-gated*: it requires only an authenticated connection, and
    /// the per-tree permission gate is **not** applied (the server's
    /// verification pass against the tree's pinned auth is the boundary). The
    /// `required_permission()` value below is advisory only for this variant.
    SubmitSignedEntry { entry: Box<Entry> },
    /// The selected frontier (server runs `Database::snapshot` in `scope`).
    /// Gate Read; no client-supplied verification labels.
    GetSnapshot { scope: ReadScope },
    /// Server-materialized Doc projection of a supported plaintext Store,
    /// against the server's own Verified frontier. Gate Read; subject to refusal.
    GetStoreState { store: String },
    /// Replay opaque Entries from explicit Store tips in Store height order.
    /// Unlike `GetSnapshot`, this legacy operation does not use `scope` to
    /// select a frontier or check verification status. Gate Read.
    GetStoreEntries {
        store: String,
        tips: Vec<ID>,
        scope: ReadScope,
    },
    /// Subtree tips reachable from given main-tree entry IDs.
    /// Used by Transaction internals to discover store entries.
    GetStoreTipsUpToEntries { store: String, up_to: Vec<ID> },
    /// Indexed, fully verified Store tips. Returns `Ok` with no data if unavailable.
    /// Gate Read; never falls back to history to compute the Store tips.
    TryVerifiedStoreSnapshot { store: String },
    /// Current-Read-gated observation with no historical fallback or Entry bodies.
    TryVerifiedStoreTips { store: String },

    /// Lowest common ancestor + path to tip entries in a store DAG.
    /// Fused to one RPC so base and path resolve against a single server
    /// view; answered from separate requests they can straddle a sync
    /// ingest and disagree.
    ComputeMergeState { store: String, entry_ids: Vec<ID> },

    /// Fetch a single entry by id (gated post-fetch by its owning tree). Gate
    /// Read.
    GetEntry { id: ID },

    /// Nearest main-tree ancestors touching `INDEX`, excluding `id` itself.
    /// Available only for Verified entries in the requested tree. Gate Read.
    VerifiedIndexParents { id: ID },

    /// Re-run native historical authentication for an entry in this database.
    /// Read-gated; never accepts client-supplied verification status.
    VerifyEntrySignature { id: ID },

    /// Rewrite the daemon's instance metadata (system-DB pointers). Gated by
    /// `Admin` on `_databases` (a daemon-global system tree, resolved
    /// server-side — *not* the request's `root_id`), so the per-tree gate is
    /// special-cased for this variant in the dispatcher. Boxed to keep the
    /// enum's stack footprint small — `InstanceMetadata` dominates its size.
    SetInstanceMetadata { metadata: Box<InstanceMetadata> },

    /// Register a distinct handle-scoped watch. The initial selected Snapshot
    /// is ordered before updates, including on a quiet tree. IDs are unique
    /// within a connection, not shared by tree or visibility. Gate Read.
    SubscribeWrites {
        subscription_id: u64,
        scope: ReadScope,
    },

    /// Release exactly this connection's registration. The request must use
    /// the original tree and proven identity; an absent ID is a no-op.
    /// Current Read permission is not required.
    UnsubscribeWrites { subscription_id: u64 },

    /// Return a point-in-time locator for the request's `root_id`.
    /// Gate Read.
    CreateTicket,

    /// Receive a verified blob range from this Database's peers, local storage
    /// first, without storing it. Gate Read on the envelope root_id.
    FetchBlobRange { cid: ID, start: u64, end: u64 },
}

impl DatabaseOp {
    /// Minimum role for the standard tree permission gate.
    ///
    /// Private Derived staging needs Read, not authority to mutate the
    /// database. Operations with special dispatcher gates return advisory roles.
    pub fn required_permission(&self) -> Permission {
        match self {
            DatabaseOp::SubmitSignedEntry { .. } => Permission::Write(0),
            // Gated against `_databases`, not the request's `root_id`; the
            // dispatcher special-cases this so the value here is advisory.
            DatabaseOp::SetInstanceMetadata { .. } => Permission::Admin(0),
            // Cancellation is authorized by ownership, not current tree Read.
            DatabaseOp::UnsubscribeWrites { .. } => Permission::Read,
            DatabaseOp::BeginTransaction { .. }
            | DatabaseOp::GetSnapshot { .. }
            | DatabaseOp::GetStoreState { .. }
            | DatabaseOp::GetStoreEntries { .. }
            | DatabaseOp::GetStoreTipsUpToEntries { .. }
            | DatabaseOp::TryVerifiedStoreSnapshot { .. }
            | DatabaseOp::TryVerifiedStoreTips { .. }
            | DatabaseOp::ComputeMergeState { .. }
            | DatabaseOp::GetEntry { .. }
            | DatabaseOp::VerifiedIndexParents { .. }
            | DatabaseOp::VerifyEntrySignature { .. }
            | DatabaseOp::ResolveStoreState { .. }
            | DatabaseOp::BeginStoreStateStaging { .. }
            | DatabaseOp::StageStoreStateRecords { .. }
            | DatabaseOp::PublishStoreState { .. }
            | DatabaseOp::AbortStoreState { .. }
            | DatabaseOp::StoreStateRecordGet { .. }
            | DatabaseOp::StoreStateRecordScan { .. }
            | DatabaseOp::SubscribeWrites { .. }
            | DatabaseOp::CreateTicket
            | DatabaseOp::FetchBlobRange { .. } => Permission::Read,
        }
    }
}

/// Payload of an `AuthenticatedDb` service request.
///
/// Bundles the database scope (`root_id`) and identity claim (`identity`) with
/// the [`DatabaseOp`] to run. Boxed inside `ServiceRequest::AuthenticatedDb` to
/// keep the top-level enum's stack footprint flat — `SigKey` and
/// `DatabaseOp::SubmitSignedEntry` are large.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticatedDbRequest {
    /// Root entry of the database this op targets (auth-settings lookup +
    /// the implicit tree scope every `DatabaseOp` carries by construction).
    pub root_id: ID,
    /// Identity claim; verified against the connection's session keyset
    /// before dispatch.
    pub identity: SigKey,
    /// Database operation to execute.
    pub op: DatabaseOp,
}

pub use crate::sync::passive::PassiveReadRequest;

/// Payload of a [`ServiceRequest::TicketBootstrap`] request.
///
/// `address`, `peer`, and `tips` are the values the daemon returned from
/// [`ServiceRequest::TicketBootstrapPrepare`]; `auth` must be signed over
/// exactly `peer`, `database_id`, and `tips` by the key it names.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TicketBootstrapRequest {
    /// Database the ticket names.
    pub database_id: ID,
    /// Route the daemon selected.
    pub address: Address,
    /// Peer identity that answered on `address`.
    pub peer: PublicKey,
    /// Empty bootstrap tips the proof covers.
    pub tips: Snapshot,
    /// Requester-chosen name for the key, shown to approvers.
    pub requesting_key_name: String,
    /// Permission requested for the key.
    pub requested_permission: Permission,
    /// Optional context for the approver.
    pub metadata: Option<crate::crdt::Doc>,
    /// Client-signed proof of possession of the requesting key.
    pub auth: SyncRequestAuth,
}

/// Outcome of a [`ServiceRequest::TicketBootstrap`] request.
///
/// Pending and rejected are ordinary protocol outcomes, not transport
/// failures, so they travel as data: the client rebuilds the exact
/// [`SyncError`](crate::sync::SyncError) variant callers match on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TicketBootstrapOutcome {
    /// The database is available on the daemon.
    Complete,
    /// The peer stored the request for manual approval.
    Pending { request_id: String, message: String },
    /// An administrator rejected the request.
    Rejected { request_id: String, message: String },
}

/// Top-level request from client to server.
///
/// The shape is intentionally flat: pre-auth lifecycle and queries sit beside
/// the `AuthenticatedDb` wrapper rather than under a nested enum. This makes the
/// pre-auth surface visible at a glance and keeps the server's dispatch
/// branches symmetric.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ServiceRequest {
    // === Pre-auth: trusted login handshake ===
    /// Step 1 of the trusted login flow. Client names a user; server responds
    /// with a `TrustedLoginChallenge` carrying random bytes the client must
    /// sign. The "Trusted" qualifier is a load-bearing reminder that this flow
    /// assumes the caller is already trusted by the socket's filesystem
    /// permissions — over a network transport this would need PAKE instead.
    #[serde(rename = "TrustedLoginUser")]
    TrustedLoginAccount { username: String },
    /// Step 2 of the trusted login flow. Client returns a signature over the
    /// challenge from `TrustedLoginAccount` or `SignerChallenge`, computed with
    /// the selected private key. Server verifies the bound pubkey and marks the
    /// connection authenticated.
    TrustedLoginProve { signature: Vec<u8> },

    /// Authenticate a caller-held signer without daemon login storage. The
    /// challenge proves possession only; all existing per-tree Auth gates apply.
    /// Complete with `TrustedLoginProve` on the same trusted local connection.
    SignerChallenge { pubkey: PublicKey },

    // === Pre-auth: queries safe before login ===
    /// Fetch the server's instance metadata (including device id). Used by
    /// `Instance::connect` during the handshake to establish server identity.
    GetInstanceMetadata,

    // === Post-auth: extend the connection's session keyset ===
    /// Step 1 of registering an additional pubkey on an already-authenticated
    /// connection. The client names a `pubkey`; the server issues a random
    /// challenge bound to that pubkey. The pubkey is added to the keyset only
    /// after the client returns a valid signature in `SessionKeyRegister`.
    ///
    /// Session-key registration extends the connection's identity from the
    /// single `login_pubkey` (from `TrustedLogin*`) to a *set* of pubkeys the
    /// client has proven possession of. Per-tree reads gate against this set,
    /// so a user can drive operations on databases authored by any of their
    /// per-DB keys without re-authenticating the whole connection.
    SessionKeyChallenge { pubkey: PublicKey },
    /// Step 2 of registering an additional pubkey. Carries a signature over
    /// the challenge issued by the matching `SessionKeyChallenge`. Server
    /// verifies the signature with the named `pubkey`; on success the pubkey
    /// joins the connection's session keyset and the challenge is consumed.
    SessionKeyRegister {
        pubkey: PublicKey,
        signature: Vec<u8>,
    },

    /// Register a new instance-local login. Requires instance-admin; contains
    /// only already-wrapped credentials for password-protected logins.
    RegisterLocalAccount {
        login_id: String,
        account_info: Box<AccountInfo>,
    },
    /// List login names, instance-admin only. Never returns personal bundles.
    ListLocalAccounts,
    /// Read only the authenticated login's installation-local state. An
    /// explicit signer connection without a login record has no such scope.
    LocalAccountState { login_id: String },
    /// Probe a tracked root in one round trip if it still uses this direct key.
    ProbeLoginDatabase {
        login_id: String,
        database: ID,
        signer: PublicKey,
    },
    /// Atomic observed-byte replacement within that same login scope.
    ExchangeLocalAccountState {
        login_id: String,
        expected: Option<Vec<u8>>,
        value: Vec<u8>,
    },
    /// Replace the wanted blob set of that same login's registration of
    /// `database`. Recorded on the daemon, which owns the registration.
    SetWantedBlobs {
        login_id: String,
        database: ID,
        cids: Vec<ID>,
    },
    /// Handle-bound replacement. A distinct operation prevents older daemons
    /// silently ignoring the expected signer on a warm connection.
    SetWantedBlobsAs {
        login_id: String,
        database: ID,
        signer: PublicKey,
        cids: Vec<ID>,
    },
    /// Handle-bound explicit fetch, with the same signer constraint.
    FetchWantedBlobsAs {
        login_id: String,
        database: ID,
        signer: PublicKey,
    },
    /// Read that login's wanted blob set for `database`.
    WantedBlobs { login_id: String, database: ID },
    /// Run one fetch round for that login's registration of `database`, if it
    /// is syncing.
    FetchWantedBlobs { login_id: String, database: ID },
    /// Compatibility request sent by older wanted-aware clients after an
    /// untrack. Releases the set only if the registration still does not exist.
    ReleaseUntrackedBlobs { login_id: String, database: ID },
    /// Local availability of explicitly named blobs on the daemon, with its
    /// latest fetch outcome for each missing one.
    BlobStatus { cids: Vec<ID> },

    /// Select a route and disclose only a readable Verified frontier.
    PassiveReadPrepare {
        ticket: Box<DatabaseTicket>,
        peer: PublicKey,
        agent: ID,
        key: PublicKey,
    },
    /// Forward a client-signed, pull-only request.
    PassiveRead(Box<PassiveReadRequest>),
    // === Post-auth: ticket bootstrap through the daemon's sync engine ===
    /// Step 1 of joining a database from a ticket. The daemon races the
    /// ticket's address hints with its own transports and returns the route,
    /// the identity that answered on it, and empty tips (no local disclosure).
    /// The client needs the last two to sign a peer-bound request proof with
    /// a key that never leaves the client process.
    TicketBootstrapPrepare { ticket: DatabaseTicket },
    /// Step 2 of joining a database from a ticket. The daemon checks the
    /// client-signed proof, then sends the named-key bootstrap request
    /// through its own sync engine. The proof's key must already be in the
    /// connection's session keyset (see `SessionKeyRegister`).
    TicketBootstrap(Box<TicketBootstrapRequest>),
    /// Pending shared access requests, visible only to a current target Admin.
    AccessRequests { root_id: ID, identity: SigKey },
    /// Finalize approval when existing target authority satisfies the request, or reject.
    /// The daemon records the decision, never receives the Admin private key.
    FinishAccessRequest {
        root_id: ID,
        request_id: String,
        identity: SigKey,
        reject: bool,
    },

    // === Authenticated wrapper for tree-scoped storage operations ===
    /// Tree-scoped storage ops travel inside this wrapper. The inner
    /// `AuthenticatedDbRequest` carries `(root_id, identity, op)` and is boxed
    /// to keep the enum's discriminated size compact.
    AuthenticatedDb(Box<AuthenticatedDbRequest>),

    // === Post-auth: global content-addressed blobs ===
    //
    // Blobs are **global and unscoped**: reads are deliberately unauthorized,
    // and a CID is not a secret. Unlike every `DatabaseOp`, these carry **no
    // `root_id`** and **no acting identity** — only an authenticated connection
    // is required, and there is *no* per-tree permission gate. There is
    // deliberately no list/enumerate or application retention operation.
    /// Fetch raw blob bytes by content address. `None` on miss; the daemon never
    /// reveals anything beyond "these exact bytes for this exact CID".
    GetBlob { cid: ID },
    /// Fetch only when the verified byte length matches the reference, without
    /// refreshing recency on mismatch. Peers without this op must not fall back
    /// to a raw read, which would refresh recency before the check.
    GetBlobRef { cid: ID, expected_size: u64 },
    /// Store raw blob bytes under their content address. The daemon re-verifies
    /// `cid == hash(data)` and enforces the size cap; a mismatch is rejected.
    PutBlob { cid: ID, data: Vec<u8> },
    /// Read a half-open byte range `[start, end)` of a blob by content address.
    /// The daemon reads only the requested window from its store, so a
    /// thin client gets a true windowed read instead of fetch-whole-and-slice.
    /// `None` on miss; the range is clamped to the blob's length.
    GetBlobRange { cid: ID, start: u64, end: u64 },
    /// Run a GC pass on the daemon's blob store. The daemon evaluates the grace
    /// window against *its own* clock (the blobs and their access stamps live
    /// there), so no client timestamp crosses the wire.
    GcBlobs { opts: GcOptions },
}

/// Server-initiated push to the client, interleaved with normal responses
/// at any point after a connection has authenticated.
///
/// Notifications are not solicited by a specific request; the client signs up
/// for them with a [`DatabaseOp::SubscribeWrites`] and unsubscribes by
/// dropping the connection or sending [`DatabaseOp::UnsubscribeWrites`].
///
/// Each registration inherits its handle's selected visibility. Only the
/// latest Snapshot is sent: no delivery brackets, entries or source labels.
/// Intermediate updates may coalesce; callers own processing checkpoints.
/// The initial Snapshot is always ordered first. Selected-frontier equality
/// suppresses empty changes (including promotions invisible to an opt-in view).
///
/// Per-tree Read is checked at subscribe time. As before, revocation can leave
/// a cursor-only notice visible, never entry contents: each explicit read is
/// gated against current authorization. This does not grant sync any opt-in view.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Notification {
    DatabaseWrite {
        root_id: ID,
        subscription_id: u64,
        snapshot: Snapshot,
    },
}

/// Envelope for every frame the server writes to a client.
///
/// Strict request/response responses ride `Response`; server-initiated
/// pushes (subscribed write events) ride `Notification`. The reader task on
/// the client demuxes by variant: `Response` frames go to the next pending
/// oneshot in FIFO order, `Notification` frames go to the local callback
/// dispatcher.
///
/// `Response` boxes its payload because `ServiceResponse` is large (the
/// `TrustedLoginChallenge` variant carries a full `AccountInfo`), and an
/// unboxed enum would force every `Notification` frame to carry that
/// stack footprint too.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ServerFrame {
    /// A response to a previously-sent [`ServiceRequest`].
    Response(Box<ServiceResponse>),
    /// A server-initiated push (subscription-driven).
    Notification(Notification),
}

/// Response from server to client.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ServiceResponse {
    /// Single entry
    Entry(Entry),
    /// Multiple entries
    Entries(Vec<Entry>),
    /// Multiple IDs
    Ids(Snapshot),
    /// Complete (bounded) metadata from one current verified Store frontier, if available.
    VerifiedStoreTips(Option<Vec<VerifiedStoreTip>>),
    /// Parent IDs only; `None` when the entry is not Verified in the requested tree.
    VerifiedIndexParents(Option<Vec<ID>>),
    /// Success with no data
    Ok,
    /// The requested operation is not supported; no operation was performed.
    Unsupported,
    /// Native historical signature/permission verdict, not a stored status.
    EntrySignatureValid(bool),
    /// One optional opaque record.
    Record(Option<Vec<u8>>),
    /// One bounded, ordered record page.
    RecordPage(RecordPage),
    /// View onto one published record set.
    RecordView(Option<String>),
    /// Capability for one private build.
    Token(String),
    /// Transaction-build context (response to `DatabaseOp::BeginTransaction`).
    TransactionContext(TransactionContext),
    /// Materialized CRDT store state (response to `DatabaseOp::GetStoreState`).
    CrdtValue(WireCrdtValue),
    /// Merge state: lowest common ancestor + path to tips (response to
    /// `DatabaseOp::ComputeMergeState`).
    MergeState(MergeState),
    /// Optional instance metadata
    InstanceMetadata(Option<InstanceMetadata>),
    /// Raw blob bytes by content address (`GetBlob`, `GetBlobRef` or
    /// `GetBlobRange`). `None` on miss. Whole-blob bytes are guaranteed to
    /// hash to the requested CID; a range is the verified window of that blob.
    Blob(Option<Vec<u8>>),
    /// Verified length of a held blob that did not match `GetBlobRef`.
    BlobRefSizeMismatch {
        actual: u64,
    },
    /// No Database peer delivered verified bytes; preserves non-absence outcomes
    /// without trying to reconstruct counters from a Display error message.
    BlobUnavailable {
        cid: ID,
        attempt: crate::blob::BlobFetchAttempt,
    },
    /// Aggregate outcome of a blob GC pass (response to
    /// `ServiceRequest::GcBlobs`). Counts only — never the swept CID list.
    GcReport(GcReport),
    /// A registration's wanted blob set (response to `WantedBlobs`).
    Cids(Vec<ID>),
    /// Local status of named blobs (response to `BlobStatus`).
    BlobStatus(Vec<crate::blob::WantedBlobStatus>),
    /// Error response
    Error(ServiceError),
    /// Point-in-time locator for one authorized database.
    DatabaseTicket(crate::sync::DatabaseTicket),
    /// Challenge bytes returned in response to `TrustedLoginAccount`, plus the
    /// user's full record so the client can derive the password→key, decrypt
    /// the root signing key locally, sign the challenge in a single
    /// round-trip, and then build the `AccountSession` session from data the daemon
    /// already returned — no second wire read of `_users` is required.
    ///
    /// `account_info.credentials` carries the public login key ID and a
    /// `KeyStorage` bundle. All logins authenticate the Account locator and
    /// explicit keys in the versioned `CredentialBundle` envelope, including
    /// empty passwords. The non-credential fields (account_id,
    /// status, timestamps) are what `AccountSession::new` consumes after the proof
    /// step succeeds. See § Trusted login threat model in the Service
    /// Architecture doc for why this is safe to ship to anyone who can
    /// reach the socket.
    TrustedLoginChallenge {
        challenge: Vec<u8>,
        #[serde(rename = "user_uuid")]
        login_id: String,
        #[serde(rename = "user_info")]
        account_info: AccountInfo,
    },
    /// Trusted login succeeded; the connection is now authenticated.
    TrustedLoginOk,
    /// Challenge for an explicit client-held signer (no credential record).
    SignerChallenge {
        challenge: Vec<u8>,
    },
    /// Challenge bytes returned in response to `SessionKeyChallenge`. The
    /// client signs these with the named pubkey's private key and returns the
    /// signature in `SessionKeyRegister`.
    SessionKeyChallenge {
        challenge: Vec<u8>,
    },
    PassiveReadRoute {
        address: Address,
        tips: Snapshot,
    },
    /// The exact serving frontier verified by the daemon.
    PassiveReadSnapshot(Snapshot),
    /// Route selected for a ticket bootstrap (response to
    /// `TicketBootstrapPrepare`).
    TicketBootstrapRoute {
        address: Address,
        peer: PublicKey,
        tips: Snapshot,
    },
    /// Installation-local login names.
    LocalAccounts(Vec<String>),
    /// Opaque installation-local state, never a replicated Entry.
    LocalAccountState(Option<Vec<u8>>),
    /// False means resolve the current mapping and perform a normal open.
    LoginDatabaseProbed(bool),
    /// Whether observed-byte replacement succeeded.
    LocalAccountStateExchanged(bool),
    /// Result of a ticket bootstrap (response to `TicketBootstrap`).
    TicketBootstrapOutcome(TicketBootstrapOutcome),
    AccessRequests(Vec<(String, crate::sync::BootstrapRequest)>),
}

// These names classify only the four optional extension points. Keep them in
// step with the wire enums above. Recognized payloads go through their original
// serde decoders; a malformed known message must never become Unsupported.
const REQUEST_VARIANTS: &[&str] = &[
    "RegisterLocalAccount",
    "ListLocalAccounts",
    "LocalAccountState",
    "ExchangeLocalAccountState",
    "ProbeLoginDatabase",
    "SetWantedBlobsAs",
    "FetchWantedBlobsAs",
    "SetWantedBlobs",
    "WantedBlobs",
    "FetchWantedBlobs",
    "ReleaseUntrackedBlobs",
    "BlobStatus",
    "SignerChallenge",
    "GetBlob",
    "GetBlobRef",
    "PutBlob",
    "GetBlobRange",
    "GcBlobs",
    "TrustedLoginUser",
    "TrustedLoginProve",
    "GetInstanceMetadata",
    "SessionKeyChallenge",
    "SessionKeyRegister",
    "PassiveReadPrepare",
    "PassiveRead",
    "TicketBootstrapPrepare",
    "TicketBootstrap",
    "AccessRequests",
    "FinishAccessRequest",
    "AuthenticatedDb",
];
const DATABASE_OP_VARIANTS: &[&str] = &[
    "ResolveStoreState",
    "BeginStoreStateStaging",
    "StageStoreStateRecords",
    "PublishStoreState",
    "AbortStoreState",
    "StoreStateRecordGet",
    "StoreStateRecordScan",
    "BeginTransaction",
    "SubmitSignedEntry",
    "GetSnapshot",
    "GetStoreState",
    "GetStoreEntries",
    "GetStoreTipsUpToEntries",
    "TryVerifiedStoreSnapshot",
    "TryVerifiedStoreTips",
    "ComputeMergeState",
    "GetEntry",
    "VerifiedIndexParents",
    "VerifyEntrySignature",
    "SetInstanceMetadata",
    "SubscribeWrites",
    "UnsubscribeWrites",
    "CreateTicket",
    "FetchBlobRange",
];
const RESPONSE_VARIANTS: &[&str] = &[
    "LocalAccounts",
    "LocalAccountState",
    "LoginDatabaseProbed",
    "LocalAccountStateExchanged",
    "SignerChallenge",
    "Blob",
    "BlobRefSizeMismatch",
    "BlobUnavailable",
    "GcReport",
    "Cids",
    "BlobStatus",
    "Entry",
    "Entries",
    "Ids",
    "VerifiedStoreTips",
    "VerifiedIndexParents",
    "Ok",
    "Unsupported",
    "EntrySignatureValid",
    "Record",
    "RecordPage",
    "RecordView",
    "Token",
    "TransactionContext",
    "CrdtValue",
    "MergeState",
    "InstanceMetadata",
    "Error",
    "DatabaseTicket",
    "TrustedLoginChallenge",
    "TrustedLoginOk",
    "SessionKeyChallenge",
    "PassiveReadRoute",
    "PassiveReadSnapshot",
    "TicketBootstrapRoute",
    "TicketBootstrapOutcome",
    "AccessRequests",
];

/// Read an externally tagged JSON enum's name without erasing duplicate keys
/// or changing its payload. RawValue preserves the original known-wire decoder.
/// Only a string or a single-key object can represent an optional variant.
fn variant_name(raw: &RawValue) -> serde_json::Result<String> {
    struct VariantName;
    impl<'de> de::Visitor<'de> for VariantName {
        type Value = String;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("an enum name or single-key enum object")
        }

        fn visit_str<E: de::Error>(self, name: &str) -> Result<String, E> {
            Ok(name.to_owned())
        }

        fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<String, A::Error> {
            let name = map
                .next_key::<String>()?
                .ok_or_else(|| de::Error::custom("empty enum object"))?;
            map.next_value::<de::IgnoredAny>()?;
            if map.next_key::<de::IgnoredAny>()?.is_some() {
                return Err(de::Error::custom("enum object must have exactly one key"));
            }
            Ok(name)
        }
    }
    let mut decoder = serde_json::Deserializer::from_str(raw.get());
    let name = de::Deserializer::deserialize_any(&mut decoder, VariantName)?;
    decoder.end()?;
    Ok(name)
}

/// Inbound-only classification: unsupported operations never reach dispatch,
/// including its auth transitions and private-build expiry cleanup.
pub(crate) enum IncomingRequest {
    Known(Box<ServiceRequest>),
    Unsupported,
}

impl<'de> Deserialize<'de> for IncomingRequest {
    fn deserialize<D: de::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        let raw = Box::<RawValue>::deserialize(decoder)?;
        let decode = || -> serde_json::Result<Self> {
            let name = variant_name(&raw)?;
            if !REQUEST_VARIANTS.contains(&name.as_str()) {
                return Ok(Self::Unsupported);
            }
            if name == "AuthenticatedDb" {
                #[derive(Deserialize)]
                enum Envelope {
                    AuthenticatedDb(Scope),
                }
                #[derive(Deserialize)]
                struct Scope {
                    root_id: ID,
                    identity: SigKey,
                    op: Box<RawValue>,
                }
                let Envelope::AuthenticatedDb(scope) = serde_json::from_str(raw.get())?;
                let name = variant_name(&scope.op)?;
                if !DATABASE_OP_VARIANTS.contains(&name.as_str()) {
                    return Ok(Self::Unsupported);
                }
                let request = ServiceRequest::AuthenticatedDb(Box::new(AuthenticatedDbRequest {
                    root_id: scope.root_id,
                    identity: scope.identity,
                    op: serde_json::from_str(scope.op.get())?,
                }));
                return Ok(Self::Known(Box::new(request)));
            }
            serde_json::from_str(raw.get()).map(Self::Known)
        };
        decode().map_err(de::Error::custom)
    }
}

/// Outer envelopes and known nested types remain required. Only an unknown
/// Response variant maps to Unsupported; only an unknown Notification is ignored.
pub(crate) enum IncomingServerFrame {
    Response(Box<ServiceResponse>),
    Notification(Option<Notification>),
}

impl<'de> Deserialize<'de> for IncomingServerFrame {
    fn deserialize<D: de::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        enum Envelope {
            Response(Box<RawValue>),
            Notification(Box<RawValue>),
        }
        let envelope = Envelope::deserialize(decoder)?;
        let decode = || -> serde_json::Result<Self> {
            match envelope {
                Envelope::Response(raw) => {
                    let name = variant_name(&raw)?;
                    let response = if RESPONSE_VARIANTS.contains(&name.as_str()) {
                        serde_json::from_str(raw.get())?
                    } else {
                        ServiceResponse::Unsupported
                    };
                    Ok(Self::Response(Box::new(response)))
                }
                Envelope::Notification(raw) => {
                    let notification = if variant_name(&raw)? == "DatabaseWrite" {
                        Some(serde_json::from_str(raw.get())?)
                    } else {
                        None
                    };
                    Ok(Self::Notification(notification))
                }
            }
        };
        decode().map_err(de::Error::custom)
    }
}

/// Write a length-prefixed JSON frame to an async writer.
pub async fn write_frame<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> crate::Result<()> {
    EncodedFrame::new(value)?.write(writer).await
}

/// A serialized frame whose size has been checked before any socket I/O.
pub(super) struct EncodedFrame(Vec<u8>);

impl EncodedFrame {
    pub(super) fn new(value: &impl Serialize) -> crate::Result<Self> {
        Self::from_payload(serde_json::to_vec(value)?)
    }

    pub(super) fn from_payload(payload: Vec<u8>) -> crate::Result<Self> {
        let len = payload.len();
        if len > MAX_FRAME_SIZE as usize {
            return Err(crate::Error::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("frame too large: {len} bytes (max {MAX_FRAME_SIZE})"),
            )));
        }
        Ok(Self(payload))
    }

    pub(super) async fn write(self, writer: &mut (impl AsyncWrite + Unpin)) -> crate::Result<()> {
        writer
            .write_all(&(self.0.len() as u32).to_be_bytes())
            .await?;
        writer.write_all(&self.0).await?;
        writer.flush().await?;
        Ok(())
    }
}

/// Read a length-prefixed JSON frame from an async reader.
///
/// Returns `None` only on EOF before any length-prefix bytes are read.
/// EOF within the length prefix or payload returns an `UnexpectedEof` I/O error.
pub async fn read_frame<R: AsyncRead + Unpin, T: for<'de> Deserialize<'de>>(
    reader: &mut R,
) -> crate::Result<Option<T>> {
    let mut len_buf = [0u8; 4];
    if reader.read(&mut len_buf[..1]).await? == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut len_buf[1..]).await?;
    let len = u32::from_be_bytes(len_buf);
    if len > MAX_FRAME_SIZE {
        return Err(crate::Error::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("frame too large: {len} bytes (max {MAX_FRAME_SIZE})"),
        )));
    }
    let mut payload = vec![0u8; len as usize];
    reader.read_exact(&mut payload).await?;
    let value = serde_json::from_slice(&payload)?;
    Ok(Some(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Helper to make a simple entry for testing
    fn test_id() -> ID {
        ID::from_bytes("test-entry-id")
    }

    fn wrap(op: DatabaseOp) -> ServiceRequest {
        ServiceRequest::AuthenticatedDb(Box::new(AuthenticatedDbRequest {
            root_id: ID::default(),
            identity: SigKey::default(),
            op,
        }))
    }

    #[test]
    fn v0_classifier_names_match_derived_wire_variants() {
        #[derive(Debug)]
        struct VariantNames(Option<&'static [&'static str]>);

        impl std::fmt::Display for VariantNames {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("expected an unknown enum variant")
            }
        }

        impl std::error::Error for VariantNames {}

        impl de::Error for VariantNames {
            fn custom<T: std::fmt::Display>(_message: T) -> Self {
                Self(None)
            }

            fn unknown_variant(_variant: &str, expected: &'static [&'static str]) -> Self {
                Self(Some(expected))
            }
        }

        fn derived_names<T: for<'de> Deserialize<'de>>() -> &'static [&'static str] {
            // Serde's derive supplies the complete wire-name table to this hook.
            // Do not duplicate it here or parse a formatted error message.
            match T::deserialize(de::value::StrDeserializer::<VariantNames>::new(
                "__unknown_classifier_test_variant",
            )) {
                Err(VariantNames(Some(names))) => names,
                _ => panic!("derived decoder did not report its variant names"),
            }
        }

        for (classifier, derived) in [
            (REQUEST_VARIANTS, derived_names::<ServiceRequest>()),
            (DATABASE_OP_VARIANTS, derived_names::<DatabaseOp>()),
            (RESPONSE_VARIANTS, derived_names::<ServiceResponse>()),
        ] {
            let mut classifier = classifier.to_vec();
            let mut derived = derived.to_vec();
            classifier.sort_unstable();
            derived.sort_unstable();
            // Comparing lists (not sets) also rejects stale extras and duplicates.
            assert_eq!(classifier, derived);
        }
    }

    #[test]
    fn passive_read_prepare_wire_round_trip() {
        use crate::auth::crypto::generate_keypair;

        let ticket = DatabaseTicket::new(test_id());
        let (_, peer) = generate_keypair();
        let (_, key) = generate_keypair();
        let agent = test_id();
        let fixture = serde_json::json!({"PassiveReadPrepare": {
            "ticket": ticket.to_string(), "peer": peer, "agent": agent, "key": key,
        }});
        let request = ServiceRequest::PassiveReadPrepare {
            ticket: Box::new(ticket),
            peer,
            agent,
            key,
        };
        assert_eq!(serde_json::to_value(request).unwrap(), fixture);
        let IncomingRequest::Known(decoded) = serde_json::from_value(fixture.clone()).unwrap()
        else {
            panic!("passive read prepare fixture was not recognized");
        };
        assert_eq!(serde_json::to_value(decoded).unwrap(), fixture);
    }

    #[test]
    fn v0_1_known_wire_fixtures_are_pinned() {
        assert_eq!(
            serde_json::to_string(&Handshake {
                protocol_version: 0,
                protocol_revision: PROTOCOL_REVISION,
            })
            .unwrap(),
            r#"{"protocol_version":0,"protocol_revision":1}"#
        );
        assert_eq!(
            serde_json::to_string(&HandshakeAck {
                protocol_version: 0,
                protocol_revision: PROTOCOL_REVISION,
            })
            .unwrap(),
            r#"{"protocol_version":0,"protocol_revision":1}"#
        );
        for fixture in [
            r#""GetInstanceMetadata""#,
            r#"{"TrustedLoginUser":{"username":"alice"}}"#,
            r#"{"TrustedLoginProve":{"signature":[1,2,3]}}"#,
            r#"{"AuthenticatedDb":{"root_id":"","identity":{"Direct":{"hint":{}}},"op":{"BeginTransaction":{"stores":["data"],"scope":"Verified"}}}}"#,
            r#"{"AuthenticatedDb":{"root_id":"","identity":{"Direct":{"hint":{}}},"op":{"GetSnapshot":{"scope":"Verified"}}}}"#,
            r#"{"AuthenticatedDb":{"root_id":"","identity":{"Direct":{"hint":{}}},"op":{"VerifyEntrySignature":{"id":""}}}}"#,
        ] {
            let IncomingRequest::Known(request) = serde_json::from_str(fixture).unwrap() else {
                panic!("known fixture was classified Unsupported: {fixture}");
            };
            assert_eq!(serde_json::to_string(&request).unwrap(), fixture);
        }
        for fixture in [
            r#"{"Response":"Ok"}"#,
            r#"{"Response":{"Ids":[]}}"#,
            r#"{"Response":{"EntrySignatureValid":true}}"#,
            r#"{"Response":{"EntrySignatureValid":false}}"#,
            r#"{"Response":{"InstanceMetadata":null}}"#,
            r#"{"Response":{"SessionKeyChallenge":{"challenge":[1,2,3]}}}"#,
            r#"{"Response":{"Error":{"module":"instance","kind":"AuthenticationRequired","message":"authentication required"}}}"#,
            r#"{"Notification":{"DatabaseWrite":{"root_id":"","subscription_id":42,"snapshot":[]}}}"#,
        ] {
            let frame = match serde_json::from_str::<IncomingServerFrame>(fixture).unwrap() {
                IncomingServerFrame::Response(response) => ServerFrame::Response(response),
                IncomingServerFrame::Notification(Some(notification)) => {
                    ServerFrame::Notification(notification)
                }
                IncomingServerFrame::Notification(None) => panic!("known notification was ignored"),
            };
            assert_eq!(serde_json::to_string(&frame).unwrap(), fixture);
        }
        assert_eq!(
            serde_json::to_string(&ServerFrame::Response(Box::new(
                ServiceResponse::Unsupported
            )))
            .unwrap(),
            r#"{"Response":"Unsupported"}"#
        );
    }

    #[test]
    fn historical_signature_query_rejects_malformed_known_payloads() {
        for op in [
            r#""VerifyEntrySignature""#,
            r#"{"VerifyEntrySignature":{}}"#,
        ] {
            let request = format!(
                r#"{{"AuthenticatedDb":{{"root_id":"","identity":{{"Direct":{{"hint":{{}}}}}},"op":{op}}}}}"#
            );
            assert!(
                serde_json::from_str::<IncomingRequest>(&request).is_err(),
                "{request}"
            );
        }
        for verdict in ["null", "1", r#""true""#] {
            let response = format!(r#"{{"Response":{{"EntrySignatureValid":{verdict}}}}}"#);
            assert!(
                serde_json::from_str::<IncomingServerFrame>(&response).is_err(),
                "{response}"
            );
        }
    }

    /// Extract the inner `DatabaseOp` from a deserialised request, panicking if
    /// the variant isn't `AuthenticatedDb`.
    fn unwrap_op(req: ServiceRequest) -> DatabaseOp {
        match req {
            ServiceRequest::AuthenticatedDb(inner) => inner.op,
            other => panic!("expected AuthenticatedDb, got {other:?}"),
        }
    }

    #[test]
    fn test_handshake_serde() {
        let h = Handshake {
            protocol_version: PROTOCOL_VERSION,
            protocol_revision: crate::service::protocol::PROTOCOL_REVISION,
        };
        let json = serde_json::to_string(&h).unwrap();
        let h2: Handshake = serde_json::from_str(&json).unwrap();
        assert_eq!(h2.protocol_version, PROTOCOL_VERSION);
    }

    #[test]
    fn test_handshake_ack_serde() {
        let h = HandshakeAck {
            protocol_version: PROTOCOL_VERSION,
            protocol_revision: crate::service::protocol::PROTOCOL_REVISION,
        };
        let json = serde_json::to_string(&h).unwrap();
        let h2: HandshakeAck = serde_json::from_str(&json).unwrap();
        assert_eq!(h2.protocol_version, PROTOCOL_VERSION);
    }

    #[test]
    fn test_request_get_entry_serde() {
        let req = wrap(DatabaseOp::GetEntry { id: test_id() });
        let json = serde_json::to_string(&req).unwrap();
        let req2: ServiceRequest = serde_json::from_str(&json).unwrap();
        match unwrap_op(req2) {
            DatabaseOp::GetEntry { id } => assert_eq!(id, test_id()),
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn test_request_get_instance_metadata_serde() {
        let req = ServiceRequest::GetInstanceMetadata;
        let json = serde_json::to_string(&req).unwrap();
        let req2: ServiceRequest = serde_json::from_str(&json).unwrap();
        assert!(matches!(req2, ServiceRequest::GetInstanceMetadata));
    }

    #[test]
    fn test_request_trusted_login_user_serde() {
        let req = ServiceRequest::TrustedLoginAccount {
            username: "alice".to_string(),
        };
        let json = serde_json::to_string(&req).unwrap();
        assert_eq!(json, r#"{"TrustedLoginUser":{"username":"alice"}}"#);
        let req2: ServiceRequest = serde_json::from_str(&json).unwrap();
        match req2 {
            ServiceRequest::TrustedLoginAccount { username } => assert_eq!(username, "alice"),
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn test_request_trusted_login_prove_serde() {
        let req = ServiceRequest::TrustedLoginProve {
            signature: b"sig-bytes".to_vec(),
        };
        let json = serde_json::to_string(&req).unwrap();
        let req2: ServiceRequest = serde_json::from_str(&json).unwrap();
        match req2 {
            ServiceRequest::TrustedLoginProve { signature } => assert_eq!(signature, b"sig-bytes"),
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn test_response_ok_serde() {
        let resp = ServiceResponse::Ok;
        let json = serde_json::to_string(&resp).unwrap();
        let resp2: ServiceResponse = serde_json::from_str(&json).unwrap();
        assert!(matches!(resp2, ServiceResponse::Ok));
    }

    #[test]
    fn test_response_ids_serde() {
        let resp = ServiceResponse::Ids(Snapshot::new(vec![test_id(), ID::from_bytes("other")]));
        let json = serde_json::to_string(&resp).unwrap();
        let resp2: ServiceResponse = serde_json::from_str(&json).unwrap();
        match resp2 {
            ServiceResponse::Ids(ids) => {
                assert_eq!(ids.len(), 2);
                assert!(ids.contains(&test_id()));
                assert!(ids.contains(&ID::from_bytes("other")));
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn test_response_error_serde() {
        let se = ServiceError {
            module: "backend".to_string(),
            kind: "EntryNotFound".to_string(),
            message: "Entry not found: abc".to_string(),
        };
        let resp = ServiceResponse::Error(se);
        let json = serde_json::to_string(&resp).unwrap();
        let resp2: ServiceResponse = serde_json::from_str(&json).unwrap();
        match resp2 {
            ServiceResponse::Error(e) => {
                assert_eq!(e.module, "backend");
                assert_eq!(e.kind, "EntryNotFound");
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn test_response_instance_metadata_none_serde() {
        let resp = ServiceResponse::InstanceMetadata(None);
        let json = serde_json::to_string(&resp).unwrap();
        let resp2: ServiceResponse = serde_json::from_str(&json).unwrap();
        assert!(matches!(resp2, ServiceResponse::InstanceMetadata(None)));
    }

    #[test]
    fn test_response_trusted_login_challenge_serde() {
        use crate::account::{AccountCredentials, AccountInfo, AccountStatus, KeyStorage};
        use crate::auth::crypto::generate_keypair;

        let (_signing, pubkey) = generate_keypair();
        let account_info = AccountInfo {
            username: "alice".to_string(),
            account_id: ID::from_bytes("alice-db"),
            credentials: AccountCredentials {
                root_key_id: pubkey.clone(),
                bundle: KeyStorage::Encrypted {
                    bundle: serde_json::from_value(serde_json::json!({
                        "version": 1, "salt": "salt-string", "ciphertext": b"ct".to_vec(),
                        "nonce": b"123456789012".to_vec(),
                    }))
                    .unwrap(),
                },
            },
            created_at: 1_700_000_000,
            status: AccountStatus::Active,
        };

        let resp = ServiceResponse::TrustedLoginChallenge {
            challenge: b"random-bytes".to_vec(),
            login_id: "uuid-alice".to_string(),
            account_info: account_info.clone(),
        };
        let json = serde_json::to_string(&resp).unwrap();
        // API vocabulary must not silently rewrite stored credentials or the
        // trusted-login envelope. Mask only the randomly generated public key.
        let mut encoded: serde_json::Value = serde_json::from_str(&json).unwrap();
        encoded["TrustedLoginChallenge"]["user_info"]["credentials"]["root_key_id"] =
            serde_json::json!("PUBLIC_KEY");
        assert_eq!(
            encoded,
            serde_json::json!({"TrustedLoginChallenge": {
                "challenge": b"random-bytes".to_vec(),
                "user_uuid": "uuid-alice",
                "user_info": {
                    "username": "alice",
                    "user_database_id": account_info.account_id,
                    "credentials": {
                        "root_key_id": "PUBLIC_KEY",
                        "bundle": {"type": "encrypted", "bundle": {
                            "version": 1, "salt": "salt-string",
                            "ciphertext": b"ct".to_vec(), "nonce": b"123456789012".to_vec()
                        }}
                    },
                    "created_at": 1_700_000_000, "status": "Active"
                }
            }})
        );
        let resp2: ServiceResponse = serde_json::from_str(&json).unwrap();
        match resp2 {
            ServiceResponse::TrustedLoginChallenge {
                challenge,
                login_id,
                account_info: ui2,
            } => {
                assert_eq!(challenge, b"random-bytes");
                assert_eq!(login_id, "uuid-alice");
                assert_eq!(ui2.username, account_info.username);
                assert_eq!(ui2.account_id, account_info.account_id);
                assert_eq!(ui2.credentials.root_key_id, pubkey);
                assert_eq!(
                    serde_json::to_value(&ui2.credentials).unwrap(),
                    serde_json::to_value(&account_info.credentials).unwrap()
                );
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn test_response_trusted_login_ok_serde() {
        let resp = ServiceResponse::TrustedLoginOk;
        let json = serde_json::to_string(&resp).unwrap();
        let resp2: ServiceResponse = serde_json::from_str(&json).unwrap();
        assert!(matches!(resp2, ServiceResponse::TrustedLoginOk));
    }

    #[test]
    fn snapshot_watch_v0_1_rejects_legacy_required_payloads() {
        assert!(serde_json::from_str::<Handshake>(r#"{"protocol_version":0}"#).is_err());
        assert!(serde_json::from_str::<HandshakeAck>(r#"{"protocol_version":0}"#).is_err());
        assert!(serde_json::from_str::<DatabaseOp>(r#"{"SubscribeWrites":{"tips":[]}}"#).is_err());
        assert!(serde_json::from_str::<Notification>(r#"{"DatabaseWrite":{"root_id":"","previous_tips":[],"post_tips":[],"source":"Remote"}}"#).is_err());
        assert!(
            serde_json::from_str::<DatabaseOp>(
                r#"{"SubscribeWrites":{"subscription_id":1,"scope":"FutureScope"}}"#
            )
            .is_err()
        );
        // The new frame is also not a legacy bracket; old required fields
        // cannot be synthesized with a default and mistaken for continuity.
        #[derive(serde::Deserialize)]
        struct LegacyNotice {
            #[serde(rename = "previous_tips")]
            _previous: Snapshot,
            #[serde(rename = "post_tips")]
            _post: Snapshot,
        }
        let notice = serde_json::json!({"root_id":"", "subscription_id":1, "snapshot":[]});
        assert!(serde_json::from_value::<LegacyNotice>(notice).is_err());
    }

    #[test]
    fn test_database_op_watch_scope_serde_and_permission() {
        for scope in [ReadScope::Verified, ReadScope::AllowUnverified] {
            let req = wrap(DatabaseOp::SubscribeWrites {
                subscription_id: 42,
                scope,
            });
            let json = serde_json::to_string(&req).unwrap();
            let decoded: ServiceRequest = serde_json::from_str(&json).unwrap();
            match unwrap_op(decoded) {
                DatabaseOp::SubscribeWrites {
                    subscription_id,
                    scope: actual,
                } => {
                    assert_eq!(subscription_id, 42);
                    assert_eq!(actual, scope);
                }
                other => panic!("unexpected {other:?}"),
            }
            assert_eq!(
                DatabaseOp::SubscribeWrites {
                    subscription_id: 42,
                    scope
                }
                .required_permission(),
                Permission::Read
            );
        }
        let op = DatabaseOp::UnsubscribeWrites {
            subscription_id: 42,
        };
        assert_eq!(op.required_permission(), Permission::Read);
        let decoded: ServiceRequest =
            serde_json::from_str(&serde_json::to_string(&wrap(op)).unwrap()).unwrap();
        assert!(matches!(
            unwrap_op(decoded),
            DatabaseOp::UnsubscribeWrites {
                subscription_id: 42
            }
        ));
    }

    #[test]
    fn test_server_frame_response_serde() {
        let frame = ServerFrame::Response(Box::new(ServiceResponse::Ok));
        let json = serde_json::to_string(&frame).unwrap();
        let frame2: ServerFrame = serde_json::from_str(&json).unwrap();
        match frame2 {
            ServerFrame::Response(resp) => match *resp {
                ServiceResponse::Ok => {}
                other => panic!("expected ServiceResponse::Ok, got {other:?}"),
            },
            other => panic!("expected ServerFrame::Response(Ok), got {other:?}"),
        }
    }

    #[test]
    fn test_server_frame_notification_serde() {
        let snapshot = Snapshot::new(vec![ID::from_bytes("post-1")]);
        let frame = ServerFrame::Notification(Notification::DatabaseWrite {
            root_id: test_id(),
            subscription_id: 42,
            snapshot: snapshot.clone(),
        });
        let json = serde_json::to_value(frame).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"Notification":{"DatabaseWrite":{
                "root_id":test_id(), "subscription_id":42, "snapshot":snapshot,
            }}})
        );
        let decoded: ServerFrame = serde_json::from_value(json).unwrap();
        assert!(
            matches!(decoded, ServerFrame::Notification(Notification::DatabaseWrite { subscription_id:42, snapshot:actual, .. }) if actual == snapshot)
        );
    }

    #[test]
    fn ticket_wire_remains_tree_scoped() {
        let tree = test_id();
        let request = ServiceRequest::AuthenticatedDb(Box::new(AuthenticatedDbRequest {
            root_id: tree.clone(),
            identity: SigKey::default(),
            op: DatabaseOp::CreateTicket,
        }));
        let encoded = serde_json::to_string(&request).unwrap();
        let decoded: ServiceRequest = serde_json::from_str(&encoded).unwrap();
        match decoded {
            ServiceRequest::AuthenticatedDb(request) => assert_eq!(request.root_id, tree),
            other => panic!("expected database request, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_frame_eof_returns_none() {
        // Use a real Unix socket pair for proper EOF semantics
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("eof-test.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();

        let client = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
        let (server_stream, _) = listener.accept().await.unwrap();

        // Drop the server stream to close the connection
        drop(server_stream);

        let (mut reader, _writer) = tokio::io::split(client);
        let result: crate::Result<Option<ServiceRequest>> = read_frame(&mut reader).await;
        assert!(result.unwrap().is_none());
    }

    async fn assert_truncated_header(header: &[u8]) {
        let mut reader = header;
        let result: crate::Result<Option<ServiceRequest>> = read_frame(&mut reader).await;
        assert!(matches!(
            result,
            Err(crate::Error::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof
        ));
    }

    #[tokio::test]
    async fn test_frame_truncated_header_one_byte() {
        assert_truncated_header(&[0]).await;
    }

    #[tokio::test]
    async fn test_frame_truncated_header_two_bytes() {
        assert_truncated_header(&[0, 0]).await;
    }

    #[tokio::test]
    async fn test_frame_truncated_header_three_bytes() {
        assert_truncated_header(&[0, 0, 0]).await;
    }

    #[tokio::test]
    async fn test_frame_complete_then_clean_eof() {
        let payload = br#"{"protocol_version":0,"protocol_revision":1}"#;
        let mut frame = (payload.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(payload);
        let mut reader = frame.as_slice();
        let handshake: Handshake = read_frame(&mut reader).await.unwrap().unwrap();
        assert_eq!(handshake.protocol_version, 0);
        assert!(
            read_frame::<_, Handshake>(&mut reader)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_frame_truncated_body() {
        let payload = br#"{"protocol_version":0,"protocol_revision":1}"#;
        for received in 0..payload.len() {
            let mut frame = (payload.len() as u32).to_be_bytes().to_vec();
            frame.extend_from_slice(&payload[..received]);
            let result: crate::Result<Option<Handshake>> = read_frame(&mut frame.as_slice()).await;
            assert!(matches!(
                result,
                Err(crate::Error::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof
            ));
        }
    }

    #[test]
    fn test_blob_array_budget_counts_json_bytes() {
        for bytes in [vec![], vec![0, 9, 10, 99, 100, 255]] {
            assert_eq!(
                blob_array_size(&bytes),
                serde_json::to_vec(&bytes).unwrap().len()
            );
        }
    }

    #[tokio::test]
    async fn test_frame_max_size_rejection_on_write() {
        let mut written = Vec::new();
        let huge_string = "x".repeat(MAX_FRAME_SIZE as usize + 1);
        let result = write_frame(&mut written, &huge_string).await;
        assert!(matches!(
            result,
            Err(crate::Error::Io(e)) if e.kind() == std::io::ErrorKind::InvalidData
        ));
        assert!(written.is_empty(), "size check must precede the prefix");
    }

    #[tokio::test]
    async fn test_frame_max_size_rejection_on_read() {
        let (client, server) = tokio::io::duplex(1024 * 1024);
        let (mut client_read, _client_write) = tokio::io::split(client);
        let (_server_read, mut server_write) = tokio::io::split(server);

        // Write a fake frame header with size > MAX_FRAME_SIZE from the server end
        let fake_len = MAX_FRAME_SIZE + 1;
        tokio::spawn(async move {
            server_write
                .write_all(&fake_len.to_be_bytes())
                .await
                .unwrap();
        });

        let result: crate::Result<Option<ServiceRequest>> = read_frame(&mut client_read).await;
        assert!(result.is_err());
    }
}

#[cfg(test)]
mod blob_compatibility_tests {
    use super::*;
    #[test]
    fn blob_extensions_are_known_but_application_pins_stay_unsupported() {
        let cid = ID::from_bytes(b"wire blob");
        for request in [
            ServiceRequest::AuthenticatedDb(Box::new(AuthenticatedDbRequest {
                root_id: ID::from_dagcbor_bytes(b"database"),
                identity: SigKey::default(),
                op: DatabaseOp::FetchBlobRange {
                    cid: cid.clone(),
                    start: 0,
                    end: 4,
                },
            })),
            ServiceRequest::GetBlob { cid: cid.clone() },
            ServiceRequest::GetBlobRef {
                cid: cid.clone(),
                expected_size: 9,
            },
            ServiceRequest::PutBlob {
                cid: cid.clone(),
                data: b"wire blob".to_vec(),
            },
            ServiceRequest::GetBlobRange {
                cid: cid.clone(),
                start: 0,
                end: 4,
            },
            ServiceRequest::GcBlobs {
                opts: GcOptions::default(),
            },
            ServiceRequest::SetWantedBlobs {
                login_id: "login".into(),
                database: ID::from_dagcbor_bytes(b"database"),
                cids: vec![cid.clone()],
            },
            ServiceRequest::WantedBlobs {
                login_id: "login".into(),
                database: ID::from_dagcbor_bytes(b"database"),
            },
            ServiceRequest::FetchWantedBlobs {
                login_id: "login".into(),
                database: ID::from_dagcbor_bytes(b"database"),
            },
            ServiceRequest::ReleaseUntrackedBlobs {
                login_id: "login".into(),
                database: ID::from_dagcbor_bytes(b"database"),
            },
            ServiceRequest::BlobStatus {
                cids: vec![cid.clone()],
            },
        ] {
            let json = serde_json::to_string(&request).unwrap();
            assert!(matches!(
                serde_json::from_str::<IncomingRequest>(&json).unwrap(),
                IncomingRequest::Known(_)
            ));
        }
        for response in [
            ServiceResponse::BlobUnavailable {
                cid: cid.clone(),
                attempt: crate::blob::BlobFetchAttempt::default(),
            },
            ServiceResponse::Blob(Some(vec![1, 2, 3])),
            ServiceResponse::BlobRefSizeMismatch { actual: 9 },
            ServiceResponse::Cids(vec![cid.clone()]),
            ServiceResponse::BlobStatus(vec![crate::blob::WantedBlobStatus {
                cid: cid.clone(),
                state: crate::blob::WantedBlobState::Pending { last_fetch: None },
            }]),
            ServiceResponse::GcReport(GcReport {
                evicted_count: 1,
                reclaimed_bytes: 3,
                retained_bytes: 0,
                pinned_bytes: 0,
            }),
        ] {
            let json = serde_json::to_string(&ServerFrame::Response(Box::new(response))).unwrap();
            assert!(
                !matches!(serde_json::from_str::<IncomingServerFrame>(&json).unwrap(), IncomingServerFrame::Response(r) if matches!(*r, ServiceResponse::Unsupported))
            );
        }
        for json in [r#"{"PinBlob":{}}"#, r#"{"UnpinBlob":{}}"#] {
            assert!(matches!(
                serde_json::from_str::<IncomingRequest>(json).unwrap(),
                IncomingRequest::Unsupported
            ));
        }
        assert!(
            serde_json::from_str::<IncomingRequest>(r#"{"GetBlobRange":{"cid":""}}"#).is_err(),
            "malformed known op is not Unsupported"
        );
        let cid = ID::from_bytes(b"wire blob");
        let missing_size = format!(r#"{{"GetBlobRef":{{"cid":"{cid}"}}}}"#);
        assert!(serde_json::from_str::<IncomingRequest>(&missing_size).is_err());
    }
}
