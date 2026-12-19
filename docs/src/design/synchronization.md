> ✅ **Status: Implemented**
>
> The sync engine, transports, bootstrap approval and declarative registration described here are implemented.
> [Selective sync design direction](#selective-sync-design-direction) and the other items under
> [Future Evolution](#future-evolution) are not.

# Synchronization Design Document

This document outlines the design principles, architecture decisions, and implementation strategy for Eidetica's synchronization system.

## Design Goals

### Primary Objectives

1. **Decentralized Architecture**: No central coordination required
2. **Performance**: Minimize latency and maximize throughput
3. **Reliability**: Handle network failures and recover gracefully
4. **Scalability**: Support many peers and large datasets
5. **Security**: Authenticated and verified peer communications
6. **Simplicity**: Easy to configure and use

### Non-Goals

- **Selective sync**: Sync entire databases only (not partial)
- **Multi-hop routing**: Direct peer connections only
- **Complex conflict resolution**: CRDT-based automatic resolution only
- **Centralized coordination**: No dependency on coordination servers

## Key Design Innovation: Bootstrap-First Sync

**Problem:** Traditional distributed databases require complex setup procedures for new nodes to join existing networks. Peers must either start with empty databases or go through complex initialization.

**Solution:** Eidetica's bootstrap-first sync protocol lets a peer with no local copy of a database join it with the same request that later performs incremental sync:

- **Single protocol** handles both bootstrap and incremental sync for one database
- **Automatic detection** determines whether full bootstrap or incremental whole-Entry transfer is needed from the requester's tips
- **Bidirectional capability** - any peer that serves a database can bootstrap another

Joining still needs a registered transport, a reachable address (usually from a ticket), and
authorization: the request is signed, and a protected database answers `BootstrapPending` until
an administrator approves the key. Approval does not complete the requester's join; the requester
retries. Later replication needs the configuration described in
[Ongoing Replication](../user_guide/synchronization_guide.md#ongoing-replication).

**Use Cases Enabled:**

- **Chat/messaging apps**: Join conversation rooms instantly with full history
- **Collaborative documents**: Open shared documents from any device
- **Data synchronization**: Sync app data to new devices automatically
- **Backup/restore**: Restore complete application state from peers

## Core Design Principles

### 1. Merkle-CRDT Foundation

The sync system builds on Merkle DAG and CRDT principles:

- **Content-addressable entries**: Immutable, hash-identified data
- **DAG structure**: Parent-child relationships form directed acyclic graph
- **CRDT merging**: Deterministic conflict resolution
- **Causal consistency**: Operations maintain causal ordering

**Benefits:**

- Natural deduplication (same content = same hash)
- Efficient diff computation (compare tips)
- Automatic conflict resolution
- Partition tolerance

### 2. BackgroundSync Engine with Command Pattern

**Decision:** One background engine with a command channel and bounded peer-round tasks

**Rationale:**

- **Clean architecture**: Eliminates circular dependencies
- **Ownership clarity**: Background thread owns transport state
- **Non-blocking**: Commands sent via channels don't block operations
- **Flexibility**: Fire-and-forget or request-response patterns

**Implementation:**

The sync system uses a thin frontend that sends commands to a background thread:

- Frontend handles API and peer/relationship management in sync database
- Background owns transport and handles network operations
- Both components access sync database directly for peer data
- Commands used only for operations requiring background processing
- Failed operations added to retry queue

**Trade-offs:**

- ✅ No circular dependencies or complex locking
- ✅ Clear ownership model (transport in background, data in sync database)
- ✅ Works in both async and sync contexts
- ✅ Graceful startup/shutdown handling

### 3. Internal Write Hook and Verified Checkpoints

`Instance::enable_sync` installs an internal hook for local writes, including
writes to databases created after sync was enabled. It reconciles tracked sync
preferences and queues data only when the database's combined settings enable
sync-on-commit.

Sync selects the retained Verified frontier, regardless of an application's
read visibility or delivered notification state. It keeps a separate last-queued
Snapshot for each peer/database pair. A new peer starts at the empty Snapshot,
so its first batch includes the Verified ancestry. Later writes enumerate the
frontier delta; concurrent hooks serialize checkpoint selection and advancement.
A checkpoint advances only after the IDs have been queued, not when an
application callback runs and not as an acknowledgment from the peer.

The queue and these checkpoints are volatile. Automatic reconciliation and
explicit pulls compare Verified frontiers to recover lost updates or restart
gaps. In v0 the automatic transfer is a pull: the receiver must run its own
round against a reachable source to recover a lost final broadcast.
Bootstrap and incremental responses serve only locally Verified entries.
Explicit sends and retries recheck the complete payload batch before transport
submission; an unheld, Unverified or Failed entry refuses the batch.

Incoming entries remain Unverified until the receiver validates them locally.
Peer authentication and a successful transfer never confer local trust.

#### Automatic reconciliation

The engine keeps one monotonic due-time per registered peer/database pair and
waits on the earliest eligible peer deadline. A round selects a route once,
then attempts each eligible database shared with that peer using the existing
v0 per-database request. A success or database-specific error advances that
pair to its normal interval, but only success updates the last-success time.
A refused or failed tree cannot join another database's round before its next
due-time. A transport failure leaves interrupted or unattempted pairs due and
backs off the peer.
Automatic rounds include only databases whose combined local settings enable
sync. Opted-out databases neither schedule a round nor join another database's
round. Eligibility is checked again at admission against current local state.
Malformed settings are reported and exclude the database whose effective policy
cannot be resolved; unrelated databases still run. A failed snapshot read retains
the previous schedule and cannot authorize a dial.
The registration matrix selects candidates; it does not confer authority.
Live read checks still run when the peer serves each request. If the source
revokes read access while the pair is still eligible locally, the refusal
does not remove the route or stop future polls at the normal interval. If
the pair loses local eligibility, polling stops even if the route remains.

A registered delegated dependency without direct policy inherits the merged
settings of its enabled ancestors. Disabled ancestors cannot shorten the interval.
Direct policy takes precedence; malformed
direct policy never falls back to inheritance. Registration without direct or
inherited policy is not enough to schedule a poll.

An eligible parent can require historical proof from an opted-out dependency.
That request carries the delegation path and immutable snapshot bounds and
requires server authorization. It cannot refresh the dependency's current tips,
enroll it for automatic sync or count as a successful poll of that dependency.
A failed poll's cooldown also blocks proof requests through that database;
the parent poll fails rather than retrying the refused tree early.

The target interval is per database, defaults to 300 seconds and is clamped to
5–3,600 seconds before ±25% jitter. Startup spreads the first due-times across
60 seconds. The schedule is not persisted. There is no catch-up burst for
missed ticks and no new reconnect trigger.

Only one automatic round per peer can run at a time, with at least one second
between completion and the next start. The engine serves oldest eligible work
first, with 16 concurrent rounds and a burst of up to 32 starts refilling at one
per second. Route failure or a transport failure that ends the tree walk backs
off that peer exponentially, capped at 3,600 seconds before jitter. An
unreachable peer is not evicted. These limits do not change manual sync.

### 4. Connection Architecture: Outbound vs Inbound Separation

**Decision:** Separate outbound (client) and inbound (server) connection handling with explicit opt-in for incoming connections.

**Rationale:**

- **Security by default**: Nodes don't accept incoming connections unless explicitly enabled
- **Zero-config outbound**: Applications can sync data immediately without server setup
- **Explicit opt-in**: Server functionality requires deliberate action each restart
- **Flexible deployment**: Support client-only, server-only, or full peer-to-peer modes

**State Model:**

```text
register_transport()
    │ - Transport ready for outbound requests
    ▼
[OUTBOUND READY]
    │ - sync_with_peer() works
    │ - Push hooks work
    │ - NO incoming connections accepted
    ▼
accept_connections()
    │ - Starts server on registered transports
    ▼
[FULL P2P]
    │ - Outbound works
    │ - Inbound works
```

**Benefits:**

- ✅ Secure by default (no listening without explicit call)
- ✅ Zero-config for client-only usage
- ✅ Clear separation of concerns
- ✅ Predictable behavior across restarts

### 5. Modular Transport Layer with TransportManager

**Decision:** Abstract transport layer with handler-based request processing, transport metadata, and multi-transport support via TransportManager

**Core Interface:**

```rust,ignore
pub trait SyncTransport: Send + Sync {
    /// Get the transport type identifier (e.g., "http", "iroh")
    fn transport_type(&self) -> &'static str;

    /// Check if this transport can handle the given address
    fn can_handle_address(&self, address: &Address) -> bool;

    /// Start server with handler for processing sync requests
    /// The transport uses its pre-configured bind address (set during construction)
    async fn start_server(&mut self, handler: Arc<dyn SyncHandler>) -> Result<()>;

    /// Send sync request and get response
    async fn send_request(&self, address: &Address, request: &SyncRequest) -> Result<SyncResponse>;
}

pub trait SyncHandler: Send + Sync {
    /// Process incoming sync requests with request context
    async fn handle_request(&self, request: &SyncRequest, context: &RequestContext) -> SyncResponse;
}

/// Context information about incoming requests
pub struct RequestContext {
    /// Remote address from which the request originated
    pub remote_address: Option<Address>,
    /// Peer public key from the sync request
    pub peer_pubkey: Option<String>,
}
```

**TransportManager** manages multiple named transports and routes requests:

```rust,ignore
pub struct TransportManager {
    transports: HashMap<String, Box<dyn SyncTransport>>,
}

impl TransportManager {
    /// Route request to appropriate transport based on address
    pub async fn send_request(&self, address: &Address, request: &SyncRequest) -> Result<SyncResponse>;

    /// Start servers on all registered transports
    pub async fn start_all_servers(&mut self, handler: Arc<dyn SyncHandler>) -> Result<()>;
}
```

**RequestContext** captures transport metadata (remote address, peer pubkey after handshake) for automatic peer registration and address discovery.

**Rationale:**

- **Multi-Transport**: Support multiple transports simultaneously (HTTP + Iroh)
- **Address-Based Routing**: Requests routed to appropriate transport via `can_handle_address()`
- **Database Access**: Handlers can store received entries via backend
- **Stateful Processing**: Support GetTips, GetEntries, SendEntries operations
- **Clean Separation**: Transport handles networking, handler handles sync logic
- **Flexibility**: Support different network environments
- **Evolution**: Easy to add new transport protocols
- **Testing**: Mock transports for unit tests

**Supported Transports:**

#### HTTP Transport

```rust,ignore
pub struct HttpTransport {
    client: reqwest::Client,
    server: Option<HttpServer>,
    handler: Option<Arc<dyn SyncHandler>>,
}
```

**Implementation:**

- Axum server with handler state injection
- JSON serialization at `/api/v0` endpoint
- Handler processes requests with database access

**Use cases:**

- Simple development and testing
- Firewall-friendly environments
- Integration with existing HTTP infrastructure

**Trade-offs:**

- ✅ Widely supported and debuggable
- ✅ Works through most firewalls/proxies
- ✅ Full database access via handler
- ❌ Less efficient than P2P protocols
- ❌ Requires port management

#### Iroh P2P Transport

```rust,ignore
pub struct IrohTransport {
    endpoint: Option<Endpoint>,
    server_state: ServerState,
    handler: Option<Arc<dyn SyncHandler>>,
}
```

**Implementation:**

- QUIC bidirectional streams for request/response
- Handler integration in stream processing
- JsonHandler for serialization consistency

**Use cases:**

- Production deployments
- NAT traversal required
- Direct peer-to-peer communication

**Trade-offs:**

- ✅ Efficient P2P protocol with NAT traversal
- ✅ Built-in relay and hole punching
- ✅ QUIC-based with modern networking features
- ✅ Full database access via handler
- ❌ More complex setup and debugging
- ❌ Additional dependency

### 6. Automatic Peer and Relationship Management

**Decision:** Automatically register peers during handshake and track tree/peer relationships when peers request trees

**Peer Registration:** Records advertised addresses from the handshake and the remote address when the transport supplies one. These are routing hints, not proof that a peer is reachable.

**Relationship Tracking:** A served tree request records a relationship for the requesting peer's device key, and a successful outgoing tree sync records one for the responder.
A Pending bootstrap records none.
A relationship selects which peers receive queued commits and periodic rounds; it does not authorize them.
Commits are queued only when the database's combined preferences enable `sync_on_commit`, and a peer's pulls succeed only when the signing key is authorized on that database.

Inbound HTTP is an exception: it does not register either peer addresses or tree/peer relationships.
An authorized pull is not permission to send future writes to the requester.

### 7. Declarative Sync API

**Decision:** Provide `register_sync_peer()` for recording a route and database relationship, with `SyncHandle` for status tracking.

`register_sync_peer()` records the peer, its address hints and a relationship in one local write; it performs no network exchange and does not enable replication.
For [cold enrollment](../user_guide/synchronization_guide.md#cold-enrollment), pull in the foreground before tracking with sync enabled.
Background pulls use the device key; `SyncPeerInfo::auth` is not stored.
`SyncHandle::status()` (and `Sync::get_sync_status`) reports whether this instance holds any local entries for the database and when the last successful round with the peer finished.
Neither is convergence: `has_local_data` is true for a locally created database, and `wait_for_initial_sync()` only polls until it is true.
Status is polled; there are no async events.

### 8. Persistent State Management

**Decision:** All peer and relationship state stored persistently in sync database;
observational liveness timestamps are the one exception and stay in memory

**Architecture:**

```text
Sync Database (Persistent):
├── peers/{peer_pubkey} -> PeerInfo (addresses, status, metadata)
└── relationships/{peer}/{database} -> SyncRelationship

BackgroundSync (Transient):
├── retry_queue: Vec<RetryEntry> (failed sends pending retry)
├── peer_state: per-peer last-successful-sync timestamps, shared with the Sync
│   frontend and written only by the engine
└── sync_tree_id: ID (reference to sync database for peer lookups)
```

**Design:**

- All peer data is stored in the sync database via PeerManager
- BackgroundSync reads peer information on-demand when needed
- Frontend writes peer/relationship changes directly to sync database
- Single source of truth in persistent storage
- One deliberate exception: last-successful-sync timestamps stay in memory. A
  successful round is a purely observational fact, and persisting one would cost
  a transaction per peer per round — on the order of a thousand entries a day
  for a handful of peers at the default interval. The accepted cost is that a
  peer reads back as never having synced until the next successful round after a
  restart.

**Rationale:**

- **Durability**: All critical state survives restarts
- **Consistency**: Single source of truth in sync database
- **Recovery**: Full state recovery after failures
- **Simplicity**: No duplicate state management

## Architecture Deep Dive

### Component Interactions

```mermaid
graph LR
    subgraph "Change Detection"
        A[Transaction::commit] --> B[WriteCallbacks]
        B --> C[Sync::queue_entry_for_sync]
    end

    subgraph "Command Channel"
        C --> D[Command TX]
        D --> E[Command RX]
    end

    subgraph "BackgroundSync Thread"
        E --> F[BackgroundSync]
        F --> TM[TransportManager]
        TM --> H1[HTTP Transport]
        TM --> H2[Iroh Transport]
        TM --> H3[Custom Transport]
        F --> I[Retry Queue]
        F -.->|reads| ST[Sync Database]
    end

    subgraph "Peer Management"
        M[PeerManager] --> N[Peer Registry]
        F --> M
    end
```

The TransportManager routes requests to the appropriate transport based on address type, enabling simultaneous use of multiple transports for different network conditions.

### Data Flow Design

#### 1. Entry Commit Flow

```text
1. Application commits a transaction
2. Transaction stores entry in backend
3. The internal write hook calls Sync::on_local_write for the database
4. Combined preferences must enable sync and sync_on_commit; otherwise stop
5. For each related peer, Verified frontier delta IDs are queued (SyncQueue)
6. BackgroundSync drains the queue about every 5 seconds and sends batches
7. Failed sends are added to the in-memory retry queue
```

#### 2. Peer Connection Flow

```text
1. Application calls sync.connect_to_peer(address)
2. Sync creates HandshakeRequest with device info
3. Transport sends handshake to peer
4. Peer responds with HandshakeResponse
5. Initiator verifies the responder's challenge signature and protocol version
6. Successful peers are registered in PeerManager (except on the inbound side of HTTP)
7. Connection state updated to Connected
```

#### 3. Sync Relationship Flow

```text
1. Application calls sync.add_tree_sync(peer_id, tree_id)
2. PeerManager stores relationship in sync database
3. Future commits to database trigger sync callbacks
4. Callbacks query relationships from sync database
5. Entries queued for sync with configured peers
```

### BackgroundSync Command Management

#### Command Structure

The BackgroundSync engine processes commands sent from the frontend:

- **SendEntries**: Direct entry transmission to peer
- **SyncWithPeer**: Trigger bidirectional sync
- **AddTransport**: Register a named transport
- **StartServer/StopServer**: Transport server control
- **GetServerAddress/GetAllServerAddresses**: Listener addresses
- **ConnectToPeer**: Handshake with an address
- **SendRequest**: Send one sync request and return its response
- **Flush**: Drain the commit queue and retry queue now
- **Shutdown**: Graceful termination

Peers and relationships are written to the sync database by the frontend, not through commands;
committed entries reach the engine through the shared `SyncQueue`.

#### Processing Model

**Commands** are handled as received; request-response commands use oneshot channels.

**Timers** (in `sync/background/mod.rs`):

- Commit queue drained about every 5 seconds, batching entries per peer
- Periodic pulls follow the [automatic reconciliation schedule](#automatic-reconciliation)
- Retry queue checked every 30 seconds
- The connection health check is a placeholder; there is no automatic reconnection

**Retry queue:** Failed sends with exponential backoff

- 2^attempts seconds delay (2s to 64s; the first retry waits 2s)
- Dropped after 10 attempts
- In memory; see [Recovering unsent writes after a restart](../user_guide/synchronization_guide.md#recovering-unsent-writes-after-a-restart)

#### Error Handling Strategy

**Transient errors:** Retry with exponential backoff

- Network timeouts
- Temporary peer unavailability
- Transport-level failures

**Persistent errors:** Remove after max retries

- Invalid peer addresses
- Authentication failures
- Protocol incompatibilities

**Recovery:** periodic pulls back off on transport failure. A database-specific refusal waits for that database's next normal interval.
Queue and retry state are not persisted and expose no metrics API.

### Transport Layer Design

#### Iroh Transport Configuration

**Design Decision:** Builder pattern for transport configuration

The Iroh transport uses a builder pattern to support different deployment scenarios:

**RelayMode Options:**

- **Default**: Production deployments use n0's global relay infrastructure
- **Staging**: Testing against n0's staging infrastructure
- **Disabled**: Local testing without internet dependency
- **Custom**: Enterprise deployments with private relay servers

**Rationale:**

- **Flexibility**: Different environments need different configurations
- **Performance**: Local tests run faster without relay overhead
- **Privacy**: Enterprises can run private relay infrastructure
- **Simplicity**: Defaults work for most users without configuration

**Upstream networking defaults:** Eidetica enables iroh's default Cargo features
and uses `presets::N0` without overriding its networking settings unless the
caller chooses an override. This includes router port mapping (UPnP, PCP,
NAT-PMP). Relay selection also follows iroh's defaults, including its
`IROH_FORCE_STAGING_RELAYS` environment switch; explicit `relay_mode(...)`
choices take precedence.

To disable router discovery and mapping at runtime, including when Cargo feature
unification enables the capability through another dependency:

```rust,no_run
use eidetica::sync::transports::iroh::IrohTransport;
use iroh::endpoint::PortmapperConfig;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let builder = IrohTransport::builder()
    .portmapper_config(PortmapperConfig::Disabled);
# let _transport = builder.build()?;
# Ok(())
# }
```

Pass this builder to `Sync::register_transport`, or call `build` for a standalone
transport. The override applies to that transport's lifetime and is not persisted
with its identity. Supply it again when constructing or registering a transport
after a restart.

Local mDNS address lookup is added best-effort to the native N0 endpoint.
`mdns(false)` disables local advertisement and lookup; `n0_dns(false)` removes
n0 publication and DNS/HTTPS resolution without changing relay or portmapper
settings. Multicast initialization failure logs a warning but does not prevent
direct connections or enabled n0 services. These selections are also runtime-only.

**Address Serialization:**

The Iroh transport uses iroh's standard `EndpointTicket` format
(postcard + base32-lower with `endpoint` prefix) for addresses.
HTTP transport addresses can be `http://` or `https://` origins, or bare
`host:port` strings (plain HTTP). In `DatabaseTicket` URLs, each address is
prefixed by its transport name and a colon (e.g., `iroh:endpoint...`,
`http:192.168.1.1:8080`, `http:https://sync.example.com`).

Both transports expose `get_server_address()` for addresses used in
`DatabaseTicket` URLs and peer handshakes.

### Security Design

#### Authentication Model

**Device Identity:**

- Each instance has an Ed25519 device keypair
- Public key serves as device identifier
- The device key answers handshake challenges and, by default, signs tree requests;
  a caller can sign a tree request with a granted user key instead (`sync_tree_with_peer_as`)

**Peer Verification:**

- The initiator sends a challenge; the responder signs it with its device key
- The initiator verifies that signature and records the responder's key.
  The responder's returned challenge is not answered. For non-HTTP transports, the responder registers
  the initiator under its claimed key; the handshake alone does not authenticate it
- Each tree request carries a separate signed proof; the responder authorizes reads against that signing key

**Entry Authentication:**

- Entries are signed by the writer's key (for example a user key granted on the database), not necessarily the sending device
- The receiver verifies signatures and permissions locally; see Verification on Receipt

#### Verification on Receipt

Entries do **not** become trusted simply by arriving from an authenticated
peer. The storage layer stores every new received entry as `Unverified`
(duplicate receipt preserves existing local status) — the
sync protocol carries no way for a peer to assert a verification status, so a
malicious-but-authenticated peer cannot inject "pre-verified" data.

Promotion to `Verified` is a purely local, whole-Entry decision. Main links
establish causality; ordinary Store links establish consumption. A valid Entry
can omit an observed ordinary Store tip without invalidating it or hiding that
tip from reads. Store snapshots derive unconsumed contributions from accepted
Store edges within the main cut, not by filtering main tips. `_settings` pins
and writes retain exact causal-frontier validation; ordinary branching does not
relax historical signature, permission or delegation checks. See the
[A/B/C and explicit-join example](verification.md#store-parent-frontiers).

Store-only sparse sync/verification and contribution-local status are not
implemented. A partial transfer is an incomplete set of whole Entries, not a
partially accepted Entry or a payload-confidentiality mechanism.

Promotion also obeys these boundaries:

- `Database::verify()` walks the received entries and validates each against
  the `_settings` it pins in its signed metadata.
- A normal read also triggers an opportunistic verification pass when a tip
  is still `Unverified` (the access-time hook).

Verification is **prefix-closed**: an entry is promoted only once its entire
ancestor history is `Verified`. A `Failed` ancestor (definitively bad
signature/permission) taints its descendants to `Failed`; an ancestor that
is still `Unverified` _or not yet received_ (the normal partial-sync case)
leaves the entry `Unverified` to be retried on a later pass once the missing
entries arrive. This is why `Unverified` and `Failed` are distinct states:
`Unverified` is a transient "not yet / can't tell" pending state, `Failed`
is a terminal rejection.

Consequently a `Database` read exposes only the **Verified frontier** (the
maximal ancestor-closed all-`Verified` prefix) by default; freshly synced,
not-yet-verified data is invisible until verified, unless the caller opts in
with `.allow_unverified()`. That opt-in filters `Failed` tips, not every ancestor
of raw history; it is not an accepted-prefix proof. Rejected Entries remain in
storage. The [verification contract](verification.md#default-reads-and-allow_unverified)
distinguishes these read boundaries from raw Entry access.

#### Trust Model

**Assumptions:**

- Peers are semi-trusted (authenticated but may be malicious)
- Private keys are secure
- Transport layer provides integrity

**Threat Mitigation:**

- **Man-in-middle:** Ed25519 signatures prevent tampering
- **Replay attacks:** Entry IDs are content-based (no replays possible)
- **Denial of service:** Rate limiting and queue size limits
- **Data corruption:** Signature verification catches corruption

#### Protocol Security

**Handshake Protocol:**

```text
A -> B: HandshakeRequest {
    device_id, public_key, display_name, protocol_version, challenge,
    listen_addresses: [Address]  // Advertised addresses for A
}

B -> A: HandshakeResponse {
    device_id, public_key, display_name, protocol_version,
    challenge_response, new_challenge, available_trees
}

// Both peers check for an exact protocol_version match.
```

**Bootstrap-First Protocol:**

The sync protocol supports zero-state joining through automatic bootstrap detection:

```text
# Bootstrap Scenario (client has no local database)
A -> B: SyncTreeRequest {
    tree_id: ID,
    our_tips: [], // Empty = bootstrap needed
    peer_pubkey: Some(device_pubkey) // For automatic peer tracking
}

B -> A: BootstrapResponse {
    tree_id: ID,
    root_entry: Entry,
    all_entries: Vec<Entry> // Complete database
}

# Incremental Scenario (client has database)
A -> B: SyncTreeRequest {
    tree_id: ID,
    our_tips: [tip1, tip2, ...], // Current tips
    peer_pubkey: Some(device_pubkey) // For automatic peer tracking
}

B -> A: IncrementalResponse {
    tree_id: ID,
    missing_entries: Vec<Entry>, // New changes for client
    their_tips: [tip1, tip2, ...] // Server's tips for bidirectional sync
}

# Bidirectional Completion (client sends missing entries to server)
A -> B: SendEntriesRequest {
    tree_id: ID,
    entries: Vec<Entry> // Entries server is missing
}

B -> A: SendEntriesResponse {
    success: bool
}
```

**Design Benefits:**

- **Unified API:** Single request type handles both scenarios
- **Auto-detection:** Server determines sync type from empty tips
- **Zero-configuration:** No manual bootstrap setup required
- **Efficient:** Only transfers necessary data (full or incremental)
- **True Bidirectional:** Complete synchronization in single operation using existing protocol fields

### Performance Considerations

#### Memory Usage

**Queue sizing:**

- Default: 100 entries per peer × 100 bytes = 10KB per peer
- Configurable limits prevent memory exhaustion
- Automatic cleanup of failed entries

**Persistent state:**

- Minimal: ~1KB per peer relationship
- Periodic cleanup of old history entries
- Efficient serialization formats

#### Network Efficiency

**Batching benefits:**

- Reduce TCP/HTTP overhead
- Better bandwidth utilization
- Fewer transport-layer handshakes

**Compression potential:**

- Similar entries share structure
- JSON/binary format optimization
- Transport-level compression (HTTP gzip, QUIC)

#### CPU Usage

**Background worker:**

- Configurable check intervals
- Async processing doesn't block application
- Efficient queue scanning

**Hook execution:**

- Fast in-memory operations only
- Hook failures don't affect commits
- Minimal serialization overhead

### Configuration Design

#### Queue Configuration

```rust,ignore
pub struct SyncQueueConfig {
    pub max_queue_size: usize,      // Size-based flush trigger
    pub max_queue_age_secs: u64,    // Age-based flush trigger
    pub batch_size: usize,          // Max entries per network call
}
```

**Tuning guidelines:**

- **High-frequency apps:** Lower max_queue_age_secs (5-15s)
- **Batch workloads:** Higher max_queue_size (200-1000)
- **Low bandwidth:** Lower batch_size (10-25)
- **High bandwidth:** Higher batch_size (100-500)

#### Worker Configuration

```rust,ignore
pub struct SyncFlushConfig {
    pub check_interval_secs: u64,   // How often to check for flushes
    pub enabled: bool,              // Enable/disable background worker
}
```

**Trade-offs:**

- Lower check_interval = more responsive, higher CPU
- Higher check_interval = less responsive, lower CPU

## Implementation Strategy

### Phase 1: Core Infrastructure ✅

- [x] BackgroundSync engine with command pattern
- [x] Hook-based change detection
- [x] Basic peer management
- [x] HTTP transport
- [x] Ed25519 handshake protocol

### Phase 2: Production Features ✅

- [x] Iroh P2P transport (handler needs fix)
- [x] Retry queue with exponential backoff
- [x] Sync state persistence via DocStore
- [x] Channel-based communication
- [x] RequestContext for transport metadata
- [x] Automatic peer registration
- [x] Automatic tree/peer relationship tracking
- [x] Declarative sync API (register_sync_peer)
- [x] SyncHandle and SyncStatus tracking
- [x] 78 integration tests passing

### Phase 3: Advanced Features

- [ ] Sync priorities and QoS
- [ ] Bandwidth throttling
- [ ] Monitoring and metrics
- [ ] Multi-database coordination

### Phase 4: Scalability

- [ ] Persistent queue spillover
- [ ] Streaming for large entries
- [ ] Advanced conflict resolution
- [ ] Performance analytics

## Testing Strategy

### Unit Testing

**Component isolation:**

- Mock transport layer for networking tests
- In-memory backends for storage tests
- Deterministic time for age-based tests

**Coverage targets:**

- Queue operations: 100%
- Hook execution: 100%
- Error handling: 95%
- State management: 95%

### Integration Testing

**Multi-peer scenarios:**

- 2-peer bidirectional sync
- 3+ peer mesh networks
- Database sync relationship management
- Network failure recovery

**Performance testing:**

- Large queue handling
- High-frequency updates
- Memory usage under load
- Network efficiency measurement

### End-to-End Testing

**Real network conditions:**

- Simulated network failures
- High latency connections
- Bandwidth constraints
- Concurrent peer connections

## Migration and Compatibility

### Backward Compatibility

Version negotiation and graceful degradation for older peers are design goals, not current behavior. The [peer handshake](../internal/sync.md#peer-protocol-compatibility) requires an exact protocol match. [Upgrade peers together](../index.md#upgrading-eidetica); there is no downgrade.

**Data format evolution:**

- Extensible serialization formats
- Schema migration strategies
- Rollback procedures

### Deployment Considerations

**Configuration migration:**

- Default configuration for new installations
- Migration scripts for existing data
- Validation of configuration parameters

**Operational procedures:**

- Health check endpoints
- Monitoring integration
- Log aggregation and analysis

## Future Evolution

### Planned Enhancements

1. **Selective sync:** Per-store sync control
2. **Conflict resolution:** Advanced merge strategies
3. **Performance:** Compression and protocol optimization
4. **Monitoring:** Rich metrics and observability
5. **Scalability:** Large-scale deployment support

### Selective sync design direction

One motivating case is a database with a large append-only log Store. A client
could sync `_settings` and the Stores it needs to read, then, if authorized,
append to the log without first fetching its entire history. An append that
names no prior log tips would leave existing tips intact. This illustrates why
[ordinary Store links do not imply consumption of every observed tip](verification.md#why-ordinary-store-links-are-independent).
It is not supported by today's whole-Entry sync and verification. A future
protocol must specify which causal, authority and Store dependencies a writer
needs and how peers verify a contribution when other payloads are absent.

### Research Areas

1. **Byzantine fault tolerance:** Handle malicious peers
2. **Incentive mechanisms:** Economic models for sync
3. **Privacy:** Encrypted sync protocols
4. **Consensus:** Distributed agreement protocols
5. **Sharding:** Horizontal scaling techniques

## Success Metrics

These are design targets, not measured or guaranteed properties of the current implementation.
The benchmarks under `crates/lib/benches/` do not establish them.

### Performance Targets

- **Queue latency:** < 1ms for queue operations
- **Sync latency:** < 5s for small changes in normal conditions
- **Throughput:** > 1000 entries/second per peer
- **Memory usage:** < 10MB for 100 active peers

### Reliability Targets

- **Availability:** 99.9% sync success rate
- **Recovery:** < 30s to resume after network failure
- **Consistency:** 100% eventual consistency (no data loss)
- **Security:** 0 known authentication bypasses

### Usability Targets

- **Setup time:** < 5 minutes for basic configuration
- **Documentation:** Complete API and troubleshooting guides
- **Error messages:** Clear, actionable error descriptions
- **Monitoring:** Built-in observability for operations teams
