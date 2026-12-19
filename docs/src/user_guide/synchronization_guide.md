# Synchronization Guide

Eidetica's sync system exchanges whole signed Entries between peers over one or more transports.
This guide walks through sharing an ordinary database with another independently authorized peer,
the access-request outcomes that peer can observe, and the configuration that later replication needs.

## Embedded Sync and Daemon-Owned Sync

An application uses sync in one of two ways:

- **Embedded**: the process owns an `Instance` and calls `instance.enable_sync()`.
  `instance.sync()` returns the `Sync` handle; the application registers transports,
  starts listeners and calls sync operations itself.
  The background engine runs inside this process and stops with it.
- **Daemon-owned**: the process connects to a service daemon with `Instance::connect`.
  The connected client has no `Sync` handle (`instance.sync()` is `None`); the daemon owns
  transports, network exchanges and background replication.
  `AccountSession::join` and `Database::share`/`ticket` work the same way on both, and the
  user's private key stays in the client process.
  See [Service Architecture](../internal/service.md) for the client/daemon boundary and
  [HTTP peer sync](service.md#http-peer-sync) for daemon listener configuration.

The walkthrough below uses two embedded instances in one process so it can run as a test.
The same calls apply when each peer is a separate process or host.

## Two-Peer Walkthrough

This example is compiled and executed by the book tests.
Each peer listens on an ephemeral loopback HTTP port when the other needs to pull from it.
Use the [Getting Started dependencies](getting_started.md#installation). Expand the hidden lines for the imports, error checks, Tokio entry point and listener shutdown.

To share the [SQLite database you reopened](getting_started.md#working-with-data) instead of creating an in-memory room, continue before `Ok(())` in that program. Drop `people` and `txn`, use `instance` as `owner_instance`, `session` as `owner` and `database` as `room`. Keep the transport setup and `owner_key` lookup but skip both owner creation calls. The peer receives the database history, not just the `messages` Store. Use only disposable example data and passwordless demo accounts here.

```rust
# extern crate eidetica;
# extern crate tokio;
# use eidetica::{
#     Error, Instance, NewAccount,
#     account::types::SyncSettings,
#     auth::Permission,
#     backend::database::InMemory,
#     crdt::Doc,
#     store::DocStore,
#     sync::{Address, SyncError, transports::http::HttpTransport},
# };
#
# fn is_pending(error: &Error) -> bool {
#     matches!(error, Error::Sync(e) if matches!(**e, SyncError::BootstrapPending { .. }))
# }
# fn is_rejected(error: &Error) -> bool {
#     matches!(error, Error::Sync(e) if matches!(**e, SyncError::BootstrapRejected { .. }))
# }
#
# #[tokio::main]
# async fn main() -> eidetica::Result<()> {
// --- Owner: enable sync, register a transport and accept connections.
let (owner_instance, mut owner) =
    Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("owner"))
        .await?;
owner_instance.enable_sync().await?;
let owner_sync = owner_instance.sync().expect("sync enabled");
owner_sync
    .register_transport("http", HttpTransport::builder().bind("127.0.0.1:0"))
    .await?;
owner_sync.accept_connections().await?;

// Create a database, write to it, and share it.
let owner_key = owner.get_default_key()?;
let room = owner.create_database(Doc::new(), &owner_key).await?;
room.with_transaction(|tx| async move {
    tx.get_store::<DocStore>("messages")
        .await?
        .set_string("welcome", "hello from the owner")
        .await
})
.await?;
room.share().await?; // durable preference: serve this database
let ticket = room.ticket().await?; // point-in-time locator, not a grant

// --- Joiner: a separate instance with its own account and key.
let (joiner_instance, mut joiner) =
    Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("joiner"))
        .await?;
joiner_instance.enable_sync().await?;
let joiner_sync = joiner_instance.sync().expect("sync enabled");
// Outbound requests need only a registered transport. We'll listen later.
joiner_sync
    .register_transport("http", HttpTransport::builder().bind("127.0.0.1:0"))
    .await?;
let joiner_key = joiner.get_default_key()?;

// The room's auth settings do not cover the joiner's key, so the request waits.
let first = joiner
    .join(&ticket, &joiner_key, Permission::Write(10), SyncSettings::enabled(), None)
    .await
    .unwrap_err();
assert!(is_pending(&first));
assert!(joiner.open_database(room.root_id()).await.is_err());

// --- Owner: inspect and approve the signed request.
let requests = owner.pending_bootstrap_requests(&owner_sync).await?;
assert_eq!(requests.len(), 1);
let (request_id, request) = &requests[0];
assert_eq!(request.requesting_pubkey, joiner_key);
owner
    .approve_bootstrap_request(&owner_sync, request_id, &owner_key)
    .await?;

// --- Joiner: approval does not complete the join; retry with the same arguments.
let joined = joiner
    .join(&ticket, &joiner_key, Permission::Write(10), SyncSettings::enabled(), None)
    .await?;
let welcome = joined
    .get_store_viewer::<DocStore>("messages")
    .await?
    .get_string("welcome")
    .await?;
assert_eq!(welcome, "hello from the owner");

// The joiner's write is signed with its granted user key.
let tx = joined.new_transaction().await?;
tx.get_store::<DocStore>("messages")
    .await?
    .set_string("reply", "hello from the joiner")
    .await?;
let reply_id = tx.commit().await?;

// Approval granted the joiner's user key, not its instance device key, so a
// sync signed by the device key (the default) is refused.
assert!(joiner_sync
    .sync_tree_with_peer(&owner_instance.id(), room.root_id())
    .await
    .is_err());

// The joiner can pull as the granted user. This does not push the reply.
let joiner_signer = joiner.get_signing_key(&joiner_key)?;
joiner_sync
    .sync_tree_with_peer_as(&owner_instance.id(), room.root_id(), Some(&joiner_signer))
    .await?;
assert!(!owner_instance.has_entry(&reply_id).await);

// The join enabled sharing. Start listening so the owner can pull the reply.
joiner_sync.accept_connections().await?;
let joiner_addr = Address::http(joiner_sync.get_server_address_for("http").await?);
let owner_signer = owner.get_signing_key(&owner_key)?;
owner_sync
    .sync_with_peer_as(&joiner_addr, Some(room.root_id()), Some(&owner_signer))
    .await?;
let reply = room
    .get_store_viewer::<DocStore>("messages")
    .await?
    .get_string("reply")
    .await?;
assert_eq!(reply, "hello from the joiner");

// --- A request the owner rejects.
let (other_instance, mut other) =
    Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless("other"))
        .await?;
other_instance.enable_sync().await?;
other_instance
    .sync()
    .expect("sync enabled")
    .register_transport("http", HttpTransport::builder())
    .await?;
let other_key = other.get_default_key()?;
let pending = other
    .join(&ticket, &other_key, Permission::Write(10), SyncSettings::enabled(), None)
    .await
    .unwrap_err();
assert!(is_pending(&pending));
let requests = owner.pending_bootstrap_requests(&owner_sync).await?;
let (request_id, _) = &requests[0];
owner
    .reject_bootstrap_request(&owner_sync, request_id, &owner_key)
    .await?;
let rejected = other
    .join(&ticket, &other_key, Permission::Write(10), SyncSettings::enabled(), None)
    .await
    .unwrap_err();
assert!(is_rejected(&rejected));
assert!(!other_instance.has_database(room.root_id()).await);
#
# joiner_sync.stop_server().await?;
# owner_sync.stop_server().await?;
# Ok(())
# }
```

### What each step establishes

- **`share()`** stores this user's durable signed preference to serve the database.
  A peer receives `Tree not found` for a database that no local user shares.
  The preference is not the daemon's applied runtime state; see [Database Sharing](database_management.md).
- **`ticket()`** returns a locator: the database ID plus the addresses currently advertised.
  It grants nothing. It may contain no addresses when no listener is running.
- **`join`** signs a request with the joiner's key and asks for `requested_permission`.
  The outcome is one of:
  - **Success**: the database is synced, the key mapping and `sync_settings` are recorded,
    and an opened `Database` is returned.
  - **`SyncError::BootstrapPending`**: approval is required.
    Nothing is recorded in the joiner's Account.
    Retrying while pending reuses the same request.
  - **`SyncError::BootstrapRejected`**: an administrator rejected the request; nothing is recorded.
  - A network or sync error when no ticket address answered.
- **Approval** requires Admin permission on the database. In this example it adds a new grant within the approver's authority. If existing access already suffices, approval can record the decision without changing Auth. It does not finish the joiner's local join:
  nothing resumes a join automatically, so the joiner calls `join` again.
- **A granted user key is not device authority.** The joiner's background engine signs requests
  with the instance's device key, which the approval did not add.
  The example therefore syncs explicitly with `sync_tree_with_peer_as(..., Some(&signer))`.
  Ongoing background replication needs the device key authorized separately, or a global
  permission that covers it.

When a global (`*`) grant already covers the requested permission, a new request can
succeed without manual approval. See [Bootstrapping](bootstrap.md) for both approval
methods and their trust tradeoffs.

Received entries start `Unverified`. Reads expose the Verified frontier, and a read triggers a
verification pass, which is why the owner sees the reply only after checking it against its own
auth settings. Missing main/settings/delegated proof stays pending until it arrives and a later
verification pass succeeds. Store-only sparse verification is not implemented.
Main links observe history, while ordinary Store links consume contributions;
omitting an observed ordinary tip leaves it available to reads. `_settings`
still requires its exact causal pre-write frontier and signed pin. See
[Store-parent frontiers](../design/verification.md#store-parent-frontiers) and the
[verification examples](examples_snippets.md#10-verifying-synced-data).

### Delegated proofs and historical reads

If received entries use delegated authentication, sync acquires and locally verifies their required historical snapshots from that peer before retrying blocked parents.
This includes already-present Unverified proof, nested/shared dependencies, authenticated bootstrap and periodic sync.
Later delegation removal does not erase the ability to acquire an older authorized proof, but an old grant never authorizes newer child data or unrelated branches.
Explicitly disabled direct tracking and unreadable local serving policies still prevent serving through a parent path.

One unavailable or refused proof does not stop independent children from settling.
`SyncError::PartialSync` carries verification reports and original unresolved errors; it is not a promise that all received data was verified.
Default reads retain the Verified frontier; use the existing `Database::allow_unverified()` opt-in to inspect retained Unverified data.
Its existing [Failed-tip filter](../design/verification.md#default-reads-and-allow_unverified) is unchanged, not a recursive pruning of rejected ancestry.
Retry sync later when missing proof becomes available.
Storage errors and proven-invalid proof are reported, not hidden as successful or pending verification.

For ordinary historical access, `Sync::sync_tree_snapshot_with_peer_as` pulls only the selected authorized snapshot, its ancestry and required proofs.
For delegated sync, the database's Verified cut determines which Identity changes apply. A grant or revocation in the Identity does not change sync access until the database adopts it.
After adoption, a revoked reader can still fetch an older authorized snapshot, including writes made while the database still recorded the old grant. A current reader can select ancestry of the current authorized snapshot.
This operation does not push unrelated local history or grant new permissions.
Use ordinary full-replica sync when independently authorized to read current data.

## Ongoing Replication

A successful join or sync performs one exchange.
Later exchanges happen only when they are configured:

| Mechanism                | Requires                                                                                                                          |
| ------------------------ | --------------------------------------------------------------------------------------------------------------------------------- |
| Explicit sync            | A call such as `sync_tree_with_peer_as`, `sync_with_ticket` or `sync_with_peer`                                                   |
| Sync on commit           | A running background engine, a user preference with `sync_enabled` and `sync_on_commit`, and a peer relationship for the database |
| Periodic sync            | A running background engine, an `Active` peer with a relationship for the database                                                |
| Background authorization | The remote database authorizes this instance's device key (directly, by delegation or globally)                                   |

A pull uses the request signer's authority. A **protected push**, including a reverse send during sync,
requires Read for the receiving device at the sender's current Verified cut and a connection that
proves that device's key (currently Iroh). HTTP supports authenticated pulls and public pushes,
not protected pushes. See [adding a second laptop](identity_guide.md#add-a-second-laptops-device-key).

A successful outgoing tree sync records a peer relationship. So does a successful incoming
non-HTTP tree sync. Inbound HTTP does not register the peer, its addresses or a relationship:
configure the serving peer separately if it should initiate future sync with the requester.
Use `register_sync_peer`, or configure the peer and address separately before calling `add_tree_sync`.
A Pending join records no new relationship on either side.

Background engine behavior traced in `crates/lib/src/sync/background/mod.rs`:

- `enable_sync()` prepares sync. Registering a transport starts the background engine.
- Committed entries are queued for each related peer and sent in batches about every 5 seconds.
  Queued means not acknowledged. Each in-memory queue holds up to 128 peer/database groups
  of 256 entry IDs each. A timer tick serves up to four groups in rotation, with at most 32
  entries and 128 KiB of canonical entry data per batch. Larger entries require a pull.
- Periodic sync runs every 300 seconds by default, or at the smallest `interval_seconds`
  among tracked databases (checked once a minute). Each round attempts to pull each `Active` peer's
  related databases. These rounds only receive data. To recover missed pushes or restart gaps
  in both directions, configure both peers to serve and to make authorized pulls from each other.
- Only network failures enter the bounded in-memory retry queue, checked every 30 seconds
  with exponential backoff from 2 to 64 seconds. After 10 attempts the sender drops the entry.
  `flush()` reports incomplete delivery, including discarded work. A refusal or an unsupported
  recipient proof requires a change of access or route, or an authorized pull.
- There is no connection health check or automatic reconnection beyond these rounds.

These timers schedule attempts; they do not guarantee delivery, ordering or latency.

### Recovering unsent writes after a restart

If a writer restarts before sending a persisted write, its in-memory queues are lost.
The writer's own periodic pulls only bring entries into the writer. If no new writes occur
and only the writer pulls, the receiving peer can stay stale indefinitely.

The receiving peer can recover the write by pulling from the writer over a reachable route
while the writer is serving the database. For a protected database, a periodic pull needs
read access for the receiver's device key; a grant to its user key alone is not enough.
If the user key is already authorized, the receiver can use `sync_tree_with_peer_as` with that
key. The writer can also initiate an authorized ordinary incremental sync, which can send
missing entries back to the receiver. A bounded historical pull does not send local entries back.

Check the expected value with an ordinary Store read on the receiving peer, as in the
example above. Waiting for a periodic round or calling `flush_sync()` does not prove
that the peer received and verified the write.

### Sync Settings

`SyncSettings` records one user's preference for a database:

```rust
# extern crate eidetica;
# extern crate tokio;
# use eidetica::{Instance, backend::database::Sqlite, crdt::Doc};
# use eidetica::account::types::SyncSettings;
#
# #[tokio::main]
# async fn main() -> eidetica::Result<()> {
# let backend = Box::new(Sqlite::in_memory().await?);
# let (instance, _) = Instance::connect_or_create_backend(
#     backend,
#     eidetica::NewAccount::passwordless("admin"),
# ).await?;
# instance.enable_sync().await?;
# let admin = instance.login_account("admin", "").await?;
# admin.admin().await?.create_account(eidetica::NewAccount::passwordless("alice")).await?;
# let mut user = instance.login_account("alice", "").await?;
# let key = user.get_default_key()?;
# let db = user.create_database(Doc::new(), &key).await?;
# let db_id = db.root_id().clone();
// Share, queue on every commit, and request a 60s periodic interval
user.track_database(
    db_id,
    &user.get_default_key()?,
    SyncSettings::on_commit().with_interval(60),
).await?;
# Ok(())
# }
```

The instance combines all local users' preferences for a database: sync is enabled or
sync-on-commit is on if any user wants it, and the shortest interval wins.
Preferences describe intent; they do not register a peer or authorize a key.

### Declarative peer registration

`register_sync_peer` records a peer, its address hints and a relationship for one database,
then returns a `SyncHandle`. It performs no network exchange; the background engine syncs on its
next periodic round, signing with the device key. The `auth` field is not stored.

```rust
# extern crate eidetica;
# extern crate tokio;
# use eidetica::sync::{SyncPeerInfo, Address};
# use eidetica::auth::PublicKey;
# use eidetica::{Instance, backend::database::Sqlite, crdt::Doc};
#
# #[tokio::main]
# async fn main() -> eidetica::Result<()> {
# let backend = Box::new(Sqlite::in_memory().await?);
# let (instance, mut user) = Instance::create_backend(
#     backend,
#     eidetica::NewAccount::passwordless("alice"),
# ).await?;
# instance.enable_sync().await?;
# let default_key = user.get_default_key()?;
# let db = user.create_database(Doc::new(), &default_key).await?;
# let tree_id = db.root_id().clone();
# let sync = instance.sync().expect("Sync enabled");
# let peer_pubkey = PublicKey::random();
let handle = sync.register_sync_peer(SyncPeerInfo {
    peer_pubkey,
    tree_id,
    addresses: vec![Address::http("peer.example.com:8080")],
    auth: None,
    display_name: Some("Peer Device".to_string()),
}).await?;

// Status is local: whether this instance holds any entries for the database,
// and when the engine last completed a round with the peer.
let status = handle.status().await?;
assert!(status.has_local_data); // the database was created locally
assert!(status.last_sync.is_none());
# Ok(())
# }
```

`has_local_data` is not convergence. `SyncHandle::wait_for_initial_sync` polls until any local
data exists and has no timeout; wrap it in one if the peer may be unreachable.

## Connection Architecture

The sync system separates **outbound** and **inbound** connection handling:

- **Outbound** (`sync_with_peer()`, `join`): Works immediately after `register_transport()`. No server needed.
- **Inbound** (`accept_connections()`): Must be called to accept incoming connections.

```text
register_transport()
    │ - Transport ready for outbound requests
    ▼
[OUTBOUND READY]
    │ - sync_with_peer() works
    │ - Push hooks work
    │ - NO incoming connections
    ▼
accept_connections()
    │ - Starts server on registered transports
    ▼
[FULL P2P]
    │ - Outbound works
    │ - Inbound works
```

Nodes don't accept incoming connections unless explicitly enabled, and client-only,
server-only and full peer-to-peer deployments use the same API.

## Transport Options

Eidetica supports multiple transports simultaneously, allowing peers to be reachable via different networks.

### HTTP

Simple request/response sync. Good for development, loopback and fixed-address deployments.

If an HTTP pull or bootstrap fails because the response exceeds the default 64 MiB, restarting the receiving process with a higher limit and retrying over HTTP can recover the history. For example, add `--http-sync-max-response-bytes 134217728` to `eidetica daemon` or `eidetica serve` to allow 128 MiB per response. Keep your usual options and use the smallest limit that fits the history and available memory. Concurrent responses and decoded entries can consume more memory than this limit. Remove the option at the next restart if you no longer need it. It does not enable a listener or change inbound HTTP, Iroh, or local service limits.

<!-- Code block ignored: binds a fixed port; the walkthrough above binds 127.0.0.1:0 and runs -->

```rust,ignore
use eidetica::sync::transports::http::HttpTransport;

sync.register_transport("http", HttpTransport::builder().bind("127.0.0.1:8080")).await?;
sync.accept_connections().await?;
```

### Iroh P2P

QUIC-based transport addressed by endpoint ID, with relay support.

<!-- Code block ignored: default Iroh settings contact public relay and DNS services -->

```rust,ignore
use eidetica::sync::transports::iroh::IrohTransport;

sync.register_transport("iroh", IrohTransport::builder()).await?;
sync.accept_connections().await?;
let my_address = sync.get_server_address_for("iroh").await?;  // Share this with peers
```

Eidetica uses iroh's native default features and N0 networking settings, including relay selection and router port mapping.
Unset relay settings also honor iroh's `IROH_FORCE_STAGING_RELAYS` environment switch; explicit relay choices take precedence.
By default, Iroh advertises and resolves addresses on the local network using mDNS, and publishes to and resolves from n0's DNS service (via DNS and HTTPS).
Known peers can be reached by endpoint ID even when their ticket's direct addresses are missing or stale.
This address lookup does not discover databases or grant access to them.
Reachability across NATs and firewalls depends on iroh's relays and hole punching in the actual network; Eidetica's tests do not exercise cross-network traversal.

For same-host or same-LAN sync without public lookup or relay services, the example also imports `iroh` directly. Match the workspace's `iroh` dependency. See `test_iroh_sync_end_to_end_no_relays` in `crates/lib/tests/it/sync/dag_sync_tests.rs` for a local exchange.

<!-- Code block ignored: transport setup shown in isolation; behavior covered by the Iroh transport tests -->

```rust,ignore
use iroh::{RelayMode, endpoint::PortmapperConfig};
use eidetica::sync::transports::iroh::IrohTransport;

sync.register_transport(
    "iroh",
    IrohTransport::builder()
        .relay_mode(RelayMode::Disabled)
        .portmapper_config(PortmapperConfig::Disabled)
        .n0_dns(false),
).await?;
sync.accept_connections().await?;
```

Use `.mdns(false)` to disable local address advertisement and lookup where multicast is unavailable or unwanted.
If mDNS cannot initialize, the transport logs a warning and still permits direct connections and any enabled n0 services.
These lookup and portmapper selections are runtime builder options; the transport's persisted node identity is unchanged.
Supply the overrides again when constructing or registering the transport after a restart.

### Multiple Transports

Register each transport under its own name; `accept_connections()` starts all of them:

<!-- Code block ignored: default Iroh settings contact public relay and DNS services -->

```rust,ignore
use eidetica::sync::transports::http::HttpTransport;
use eidetica::sync::transports::iroh::IrohTransport;

sync.register_transport("http", HttpTransport::builder().bind("127.0.0.1:0")).await?;
sync.register_transport("iroh", IrohTransport::builder()).await?;
sync.accept_connections().await?;

for (transport_name, addr) in sync.get_all_server_addresses().await? {
    println!("{transport_name}: {addr}");
}
```

An explicit address selects a transport by address type. A ticket lists the advertised listener
addresses. When `sync_with_ticket`, `join` or background sync chooses among routes, it races
bounded handshakes within each tier: Iroh first, then custom transports, then HTTP.
Sync tries HTTP only with an address supplied explicitly in a ticket or registered locally, and
only when non-HTTP routes are absent, unsupported or fail to connect. Identity, protocol or
authentication errors and failures during transfer do not trigger HTTP fallback. A peer
advertising an HTTP address does not enable fallback. If you rely on an HTTP address saved by
an older version, re-add it with `add_peer_address` or `register_sync_peer`.
See [internal transport options](../internal/sync.md#transport-options) for details.

### Recover a large history over HTTP

An authorized cold pull can exceed Iroh's 1 MiB encoded response limit. The
request fails with a response read error (`stream too long`); even a configured
HTTP alternative is not tried after a transfer starts. Retrying the same pull
over Iroh with unchanged tips won't make the response smaller.

To pull from the **same peer** without changing access grants:

1. On the serving installation, keep the database shared. Register the HTTP
   transport as shown [above](#http), start just that listener with
   `accept_connections_on("http")`, and get its origin with
   `get_server_address_for("http")`. Send the origin through a trusted channel.
   Use plaintext HTTP only
   over loopback or a trusted link that protects the traffic end to end, such
   as an authenticated encrypted tunnel. Otherwise use a trusted HTTPS origin.
   Request signatures do not encrypt the history or authenticate a plaintext
   HTTP server.
2. On the receiver, register `HttpTransport` (no listener required). When no
   other sync is running for this peer, save its original routes with
   `get_peer_addresses(&owner, None)`, where `owner` is the already-known
   Instance public key. Add the trusted route with
   `sync.add_peer_address(&owner, Address::http(origin)).await?`, then use
   `remove_peer_address(&owner, &address)` to leave only that route for the
   retry. Leaving an Iroh address in the list still prefers Iroh.
3. Call `sync.sync_tree_with_peer_as(&owner, &database_id, signing_key).await`
   with the same authorized key as before (`None` for the enrolled device key).
   This checks the handshake against `owner` before the tree exchange; don't
   substitute an address-only pull that discovers whichever peer answers.
   Restore the saved addresses with `add_peer_address` after the attempt, even
   on error. Remove the HTTP address if it was added only for recovery.
4. Check the replica's Verified snapshot and read the expected data. HTTP can
   pull protected history but does not perform protected pushes. If the
   response exceeds HTTP's default 64 MiB budget, follow the receiver-side
   limit instructions [above](#http). There is no history pagination.

## Troubleshooting

| Symptom                              | Check                                                                                                            |
| ------------------------------------ | ---------------------------------------------------------------------------------------------------------------- |
| `NoTransportForAddress`              | Call `register_transport()` for that address type before sync operations                                         |
| Peers can't connect to you           | Call `accept_connections()`; the ticket only lists running listeners                                             |
| `Tree not found` from the peer       | No user on the peer shares that database (`share()` / `SyncSettings::enabled()`)                                 |
| `BootstrapPending`                   | An administrator must approve; then call `join` again with the same arguments                                    |
| `BootstrapRejected`                  | The request was rejected; a retry with the same key and permission stays rejected                                |
| Join works but later sync is refused | The device key is not authorized; sync as the granted user key or authorize the device                           |
| Commits don't propagate              | Need `sync_on_commit`, a peer relationship and an `Active` peer; see [Ongoing Replication](#ongoing-replication) |
| Received data not visible            | Entries stay `Unverified` until their pinned `_settings` arrive and verify                                       |

## Example

The [Chat Example](https://github.com/arcuru/eidetica/blob/main/examples/chat/README.md) runs the
same share, ticket and join sequence between two terminal processes.
