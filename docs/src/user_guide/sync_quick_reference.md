# Sync Quick Reference

A concise reference for Eidetica's synchronization API.
The [Synchronization Guide](synchronization_guide.md) has a runnable two-peer walkthrough that exercises
sharing, a pending request, approval, retry, a signed write and rejection; the snippets below are excerpts of the same calls.
Blocks marked `no_run` are compiled against the current API but not executed because they need a reachable peer.

## Setup

### Enable Sync and Listen

```rust
# extern crate eidetica;
# extern crate tokio;
# use eidetica::{Instance, backend::database::InMemory};
use eidetica::sync::transports::http::HttpTransport;

# #[tokio::main]
# async fn main() -> eidetica::Result<()> {
let (instance, _user) = Instance::create_backend(
    Box::new(InMemory::new()),
    eidetica::NewAccount::passwordless("alice"),
).await?;
instance.enable_sync().await?;

// enable_sync() started the background engine with no transports.
// Outbound sync works once a transport is registered; inbound needs accept_connections().
let sync = instance.sync().expect("sync enabled");
sync.register_transport("http", HttpTransport::builder().bind("127.0.0.1:0")).await?;
sync.accept_connections().await?;

let address = sync.get_server_address().await?;
println!("Listening at {address}");

sync.stop_server().await?;
# Ok(())
# }
```

A connected client (`Instance::connect`) has no `Sync` handle; its daemon owns transports and background replication.

## Share and Join

### Share a Database

```rust
# extern crate eidetica;
# extern crate tokio;
# use eidetica::{Instance, backend::database::Sqlite, crdt::Doc, store::DocStore};
#
# #[tokio::main]
# async fn main() -> eidetica::Result<()> {
# use eidetica::sync::transports::http::HttpTransport;
# let backend = Box::new(Sqlite::in_memory().await?);
# let (instance, _) = Instance::connect_or_create_backend(
#     backend,
#     eidetica::NewAccount::passwordless("admin"),
# ).await?;
# instance.enable_sync().await?;
# let sync = instance.sync().expect("Sync enabled");
# sync.register_transport("http", HttpTransport::builder().bind("127.0.0.1:0")).await?;
# sync.accept_connections().await?;
# let admin = instance.login_account("admin", "").await?;
# admin.admin().await?.create_account(eidetica::NewAccount::passwordless("alice")).await?;
# let mut user = instance.login_account("alice", "").await?;
// Create a database to share
let mut settings = Doc::new();
settings.set("name", "My Chat Room");
settings.set("description", "A room for team discussions");

let default_key = user.get_default_key()?;
let database = user.create_database(settings, &default_key).await?;

// Add some initial data
let txn = database.new_transaction().await?;
let store = txn.get_store::<DocStore>("messages").await?;
store.set("welcome", "Welcome to the room!").await?;
txn.commit().await?;

// Save durable sharing intent, then build a point-in-time locator.
database.share().await?;
let ticket = database.ticket().await?;
println!("Share this locator with peers: {ticket}");
# Ok(())
# }
```

For failure handling and migration from the removed ID-based `AccountSession` helpers, see
[Database Sharing](database_management.md).

A ticket (`eidetica:?db=<database id>&pr=<transport>:<address>`) locates a database.
It grants no access: the database's auth settings or an administrator decide.

### Join from a Ticket

```rust,no_run
# extern crate eidetica;
# use eidetica::{AccountSession, Database, Error, account::types::SyncSettings, auth::Permission, sync::{DatabaseTicket, SyncError}};
# async fn example(user: &mut AccountSession, ticket: &DatabaseTicket) -> eidetica::Result<Option<Database>> {
let key = user.get_default_key()?;
match user
    .join(ticket, &key, Permission::Write(10), SyncSettings::on_commit(), None)
    .await
{
    Ok(database) => Ok(Some(database)),
    Err(Error::Sync(e)) if matches!(*e, SyncError::BootstrapPending { .. }) => {
        // Nothing recorded locally. Call join again with the same
        // arguments after an administrator approves.
        Ok(None)
    }
    Err(Error::Sync(e)) if matches!(*e, SyncError::BootstrapRejected { .. }) => {
        Err(Error::Sync(e))
    }
    Err(e) => Err(e),
}
# }
```

`Permission::Write` and `Permission::Admin` carry a priority (`u32`, lower is stronger); `Permission::Read` has none.
`request_database_access(&sync, &ticket, &key, permission, settings, metadata)` is the embedded-only
equivalent that records the same mapping but returns `()` instead of the opened database.

### Approve or Reject Requests

```rust,no_run
# extern crate eidetica;
# use eidetica::{AccountSession, sync::Sync};
# async fn example(owner: &AccountSession, sync: &Sync) -> eidetica::Result<()> {
let admin_key = owner.get_default_key()?; // needs Admin on the database
for (request_id, request) in owner.pending_bootstrap_requests(sync).await? {
    println!(
        "{} wants {:?} on {}",
        request.requesting_pubkey, request.requested_permission, request.tree_id
    );
    owner.approve_bootstrap_request(sync, &request_id, &admin_key).await?;
    // or: owner.reject_bootstrap_request(sync, &request_id, &admin_key).await?;
}
# Ok(())
# }
```

Approval adds the requesting key to the database's auth settings.
Approving a user key does not complete the requester's join or authorize the requester's device key.
See [Bootstrapping](bootstrap.md) for global-permission auto-approval.

## Explicit Sync

```rust,no_run
# extern crate eidetica;
# use eidetica::{AccountSession, ID, auth::PublicKey, sync::{Address, DatabaseTicket, Sync}};
# async fn example(sync: &Sync, user: &AccountSession, ticket: &DatabaseTicket, tree_id: &ID, peer: &PublicKey) -> eidetica::Result<()> {
// Choose among the ticket's address hints and sync its database once.
sync.sync_with_ticket(ticket).await?;

// Sync one database with a peer at an address. `None` for the tree ID syncs nothing.
sync.sync_with_peer(&Address::http("peer.example.com:8080"), Some(tree_id)).await?;

// Sign the request with a granted user key instead of the device key.
let key = user.get_default_key()?;
let signer = user.get_signing_key(&key)?;
sync.sync_tree_with_peer_as(peer, tree_id, Some(&signer)).await?;
# Ok(())
# }
```

These calls sign with the instance's device key unless a signing key is supplied.
The peer authorizes a pull against that key, so a database that granted only a user key refuses a device-signed sync.
A successful outgoing tree sync records a relationship for later background rounds.
Inbound HTTP does not register the requester, its addresses or a relationship for future pushes;
configure those separately on the serving peer.
A signed pull does not entitle the peer to a reverse send. For protected pushes, the receiving device
must prove its key on the connection (currently Iroh) and have Read at the sender's current Verified cut.
Over HTTP, have each peer pull as an authorized key instead.

## Ongoing Replication

Background replication needs all of: a registered transport, a peer relationship,
an `Active` peer, an authorized device key on the remote database, and (for sync on commit)
a user preference with `sync_on_commit`. See [Ongoing Replication](synchronization_guide.md#ongoing-replication).

### Preferences

```rust
# extern crate eidetica;
# extern crate tokio;
# use eidetica::{Instance, backend::database::InMemory, crdt::Doc};
use eidetica::account::types::SyncSettings;
# #[tokio::main]
# async fn main() -> eidetica::Result<()> {
# let (instance, mut user) = Instance::create_backend(
#     Box::new(InMemory::new()),
#     eidetica::NewAccount::passwordless("alice"),
# ).await?;
# instance.enable_sync().await?;
# let key = user.get_default_key()?;
# let db = user.create_database(Doc::new(), &key).await?;
// Shared, queued on every commit, periodic round requested every 60 seconds.
user.track_database(db.root_id().clone(), &key, SyncSettings::on_commit().with_interval(60)).await?;
assert!(user.is_sync_enabled(db.root_id()).await?);
# Ok(())
# }
```

`SyncSettings::disabled()` (the default), `enabled()` and `on_commit()` set `sync_enabled`/`sync_on_commit`;
`with_interval(seconds)` sets `interval_seconds`. The engine uses the smallest interval among tracked databases, or 300 seconds when none sets one.

### Peers and Relationships

```rust
# extern crate eidetica;
# extern crate tokio;
# use eidetica::{Instance, backend::database::InMemory, crdt::Doc};
# use eidetica::auth::PublicKey;
use eidetica::sync::{Address, PeerStatus, SyncPeerInfo};
# #[tokio::main]
# async fn main() -> eidetica::Result<()> {
# let (instance, mut user) = Instance::create_backend(
#     Box::new(InMemory::new()),
#     eidetica::NewAccount::passwordless("alice"),
# ).await?;
# instance.enable_sync().await?;
# let key = user.get_default_key()?;
# let db = user.create_database(Doc::new(), &key).await?;
# let tree_id = db.root_id().clone();
# let sync = instance.sync().expect("sync enabled");
let peer = PublicKey::random();

// Declarative: peer, address hints and relationship in one local write.
let handle = sync.register_sync_peer(SyncPeerInfo {
    peer_pubkey: peer.clone(),
    tree_id: tree_id.clone(),
    addresses: vec![Address::http("peer.example.com:8080")],
    auth: None, // not stored
    display_name: Some("Peer Device".to_string()),
}).await?;
let status = handle.status().await?; // local data present / last successful round
assert!(status.last_sync.is_none());

// Inspect and adjust what the background engine will use.
assert_eq!(sync.get_peer_trees(&peer).await?, vec![tree_id.clone()]);
let info = sync.get_peer_info(&peer).await?.expect("registered");
assert_eq!(info.status, PeerStatus::Active);
sync.add_peer_address(&peer, Address::http("192.168.1.100:8080")).await?;
sync.update_peer_status(&peer, PeerStatus::Inactive).await?; // skipped by periodic rounds
sync.remove_tree_sync(&peer, &tree_id).await?;
assert!(sync.get_tree_peers(&tree_id).await?.is_empty());
println!("{} known peers", sync.list_peers().await?.len());
# Ok(())
# }
```

Lower-level equivalents are `register_peer(&pubkey, name)` and `add_tree_sync(&pubkey, &tree_id)`.
Registration performs no network exchange.
`SyncHandle::wait_for_initial_sync` polls until any local data exists and has no timeout.

### Background Engine Timing

Traced in `crates/lib/src/sync/background/mod.rs`; these schedule attempts and guarantee neither delivery nor latency.

| Activity           | Interval                                                                  |
| ------------------ | ------------------------------------------------------------------------- |
| Commit queue drain | About 5 seconds (batches commits per peer)                                |
| Periodic round     | 300 seconds, or the smallest tracked `interval_seconds`                   |
| Retry queue        | Checked every 30 seconds; backoff 2–64 seconds; dropped after 10 attempts |
| Connection health  | Not implemented                                                           |

Queues are in memory. See [Recovering unsent writes after a restart](synchronization_guide.md#recovering-unsent-writes-after-a-restart).
`instance.flush_sync()` (or `sync.flush()`) processes the queues immediately.

## Verifying Synced Entries

Entries received from a peer are stored **`Unverified`** — a peer cannot
assert that data is trusted. By default a `Database` read exposes only the
**Verified frontier** (the maximal all-`Verified` prefix of the history), so
freshly synced, not-yet-verified data is invisible until this node validates
it. A read triggers an opportunistic verification pass automatically, or you
can drive it explicitly. This is whole-Entry acceptance, not sparse verification.
Store reads derive separate frontiers from explicit Store edges in the accepted
main ancestry. An ordinary write may observe a Store tip without consuming it;
that tip remains visible until explicitly joined. `_settings` retains exact
causal pre-write pin and write-parent validation. See the
[A/B/C example](../design/verification.md#store-parent-frontiers).

<!-- Code block ignored: Requires synced data from a peer -->

```rust,ignore
// Explicitly verify everything received so far. Validates each Unverified
// entry against the _settings it pins; prefix-closed (an entry verifies
// only once its whole history does). Already-Verified entries are skipped.
let report = database.verify().await?;
println!(
    "verified={}, failed={}, still_unverified={}",
    report.verified, report.failed, report.still_unverified
);

// Default read: only the Verified frontier is visible.
let tips = database.snapshot().await?;

// Opt into the looser view to also see Unverified tips (e.g. to inspect
// data whose pinned _settings this node has not received yet). Failed tips
// are dropped; the diagnostic raw view does not sanitize every ancestor.
let pending = database.clone().allow_unverified().snapshot().await?;
```

`still_unverified` counts entries left pending because their pinned
`_settings` (or an ancestor) has not arrived yet — re-run `verify()` after
more sync completes and retry. `failed` counts Entries considered in that pass
and definitively rejected; they are excluded from default reads. Raw storage
keeps them, and ordinary retry cannot clear them. Retained history checked under
changed rules needs the explicit [offline trust reset](cli.md#db-reset-local-verification-offline-trust-reset).

## Transports

```rust,no_run
# extern crate eidetica;
# extern crate iroh;
# use eidetica::sync::Sync;
use eidetica::sync::transports::{http::HttpTransport, iroh::IrohTransport};
use iroh::RelayMode;
# async fn example(sync: &Sync) -> eidetica::Result<()> {
sync.register_transport("http", HttpTransport::builder().bind("0.0.0.0:8080")).await?;
// Default relays and n0 DNS; or RelayMode::Disabled for same-host/LAN only.
sync.register_transport("iroh", IrohTransport::builder().relay_mode(RelayMode::Default)).await?;
sync.accept_connections().await?;

for (name, address) in sync.get_all_server_addresses().await? {
    println!("{name}: {address}");
}
let iroh_address = sync.get_server_address_for("iroh").await?;
# let _ = iroh_address;
sync.stop_server().await?;
# Ok(())
# }
```

For automatic route selection, sync prefers Iroh, then custom transports, then explicitly configured HTTP.
See [Transport Options](synchronization_guide.md#transport-options) for Iroh lookup settings and HTTP fallback.
Cross-network NAT traversal depends on iroh's relays and the actual network and is not exercised by Eidetica's tests.

## Error Handling

```rust
# extern crate eidetica;
# extern crate tokio;
# use eidetica::{Error, Instance, backend::database::InMemory, entry::ID};
use eidetica::sync::{Address, DatabaseTicket, SyncError};
# #[tokio::main]
# async fn main() -> eidetica::Result<()> {
# let (instance, _user) = Instance::create_backend(
#     Box::new(InMemory::new()),
#     eidetica::NewAccount::passwordless("alice"),
# ).await?;
instance.enable_sync().await?;
let sync = instance.sync().expect("sync enabled");
let ticket = DatabaseTicket::with_addresses(
    ID::from_bytes("example"),
    vec![Address::http("127.0.0.1:9")],
);

// No registered transport handles an HTTP address yet.
match sync.sync_with_ticket(&ticket).await {
    Err(Error::Sync(e)) if matches!(*e, SyncError::NoTransportForAddress { .. }) => {
        println!("register a transport first");
    }
    other => panic!("unexpected: {other:?}"),
}
# Ok(())
# }
```

| Error                                     | Meaning                                                    |
| ----------------------------------------- | ---------------------------------------------------------- |
| `NoTransportForAddress`                   | No registered transport handles the address type           |
| `NoTransportEnabled`                      | The background engine is not running                       |
| `SyncNotEnabled`                          | `join` on an embedded instance without `enable_sync()`     |
| `BootstrapPending`                        | Waiting for approval; retry `join` with the same arguments |
| `BootstrapRejected`                       | Rejected; the same key and permission stays rejected       |
| `InvalidAddress`                          | The ticket has no address hints                            |
| `SyncProtocolError("… not authorized …")` | The signing key lacks read access on the peer's database   |
| `Network`, `Timeout`, `ConnectionFailed`  | Route failures; `is_network_error()` classifies them       |

## Limitations

- `discover_peer_trees` returns an empty list and `sync_with_peer(addr, None)` syncs no database.
- `SyncPeerInfo::auth` is not stored; background rounds sign with the device key.
- A join is not resumed after restart or approval; the caller retries.
- There is no connection health check or automatic reconnection beyond periodic rounds.

## Testing

Connected behavior is covered by integration tests rather than book snippets:
`crates/lib/tests/it/service_ticket_join.rs` (embedded and daemon-owned `join`, Pending, approval, retry and rejection),
`crates/lib/tests/it/sync/ticket_sync_tests.rs` (ticket routing and address failures),
`crates/lib/tests/it/sync/manual_approval_test.rs` (approval policy) and
`crates/lib/tests/it/sync/bootstrap_with_key_tests.rs` (key-based bootstrap and incremental sync).
