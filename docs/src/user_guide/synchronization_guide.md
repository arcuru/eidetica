# Synchronization Guide

Eidetica's sync system enables real-time data synchronization between distributed peers.

## Quick Start

### 1. Enable Sync

```rust
# extern crate eidetica;
# extern crate tokio;
# use eidetica::{Instance, backend::database::Sqlite};
#
# #[tokio::main]
# async fn main() -> eidetica::Result<()> {
# let backend = Box::new(Sqlite::in_memory().await?);
let (instance, mut user) = Instance::create_backend(
    backend,
    eidetica::NewAccount::passwordless("alice"),
).await?;
instance.enable_sync().await?;

// Create and login a user via the bootstrapped admin
# Ok(())
# }
```

### 2. Start a Server

```rust,ignore
use eidetica::sync::transports::http::HttpTransport;

let sync = instance.sync().unwrap();

// Register transport with bind address and start accepting connections
sync.register_transport("http", HttpTransport::builder().bind("127.0.0.1:8080")).await?;
sync.accept_connections().await?;
```

### 3. Connect and Sync

```rust,ignore
use eidetica::sync::{Address, DatabaseTicket};

// Using a typed Address
sync.sync_with_peer(&Address::http("127.0.0.1:8080"), Some(&tree_id)).await?;

// Or using a ticket (contains both address and database ID)
let ticket: DatabaseTicket = "eidetica:?db=bafyr4i...&pr=http:127.0.0.1:8080".parse()?;
sync.sync_with_ticket(&ticket).await?;
```

The system automatically detects whether you need full bootstrap or incremental sync.
Tickets embed the database ID, so `sync_with_ticket` requires no separate tree ID.

Transfer and acceptance are separate: received whole Entries start `Unverified`.
Missing main/settings/delegated proof stays pending until it arrives and a later
verification pass succeeds. Store-only sparse verification is not implemented.
Main links observe history, while ordinary Store links consume contributions;
omitting an observed ordinary tip leaves it available to reads. `_settings`
still requires its exact causal pre-write frontier and signed pin. See
[Store-parent frontiers](../design/verification.md#store-parent-frontiers) and the
[verification examples](examples_snippets.md#10-verifying-synced-data).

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

### 4. Share a Database

Sharing has two caller-visible operations: save this user's durable signed
preference, and separately create a point-in-time locator. The daemon's combined
configuration remains internal:

```rust,ignore
database.share().await?;

assert!(database.is_shared().await?);

let ticket = database.ticket().await?;
println!("Send this locator to your peer: {ticket}");
```

A successful write acknowledges durable intent, not daemon reconciliation or
network readiness. If the connection fails while committing, the write may have
succeeded; reading the user-scoped settings or retrying is safe. A ticket is a
point-in-time locator and may contain no addresses when the owner is not currently
advertising one. See [Database Sharing](database_management.md) for settings,
ticket, and migration details.

A peer who receives the ticket calls `sync.sync_with_ticket(&ticket)` as
shown in step 3. The ticket identifies the database and address hints; it does
not grant access, so protected databases still require authorization or the
bootstrap approval flow.

## Connection Architecture

The sync system separates **outbound** and **inbound** connection handling:

- **Outbound** (`sync_with_peer()`): Works immediately after `register_transport()`. No server needed.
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

This separation provides:

- **Security by default**: Nodes don't accept incoming connections unless explicitly enabled
- **Zero-config outbound**: Applications can sync data immediately without server setup
- **Flexible deployment**: Support client-only, server-only, or full peer-to-peer modes

## Transport Options

Eidetica supports multiple transports simultaneously, allowing peers to be reachable via different networks.

### HTTP

Simple REST-based sync. Good for development and fixed-IP deployments.

```rust,ignore
use eidetica::sync::transports::http::HttpTransport;

sync.register_transport("http", HttpTransport::builder().bind("127.0.0.1:8080")).await?;
sync.accept_connections().await?;
```

### Iroh P2P (Recommended)

QUIC-based with NAT traversal. Works through firewalls.

```rust,ignore
use eidetica::sync::transports::iroh::IrohTransport;

sync.register_transport("iroh", IrohTransport::builder()).await?;
sync.accept_connections().await?;
let my_address = sync.get_server_address_async().await?;  // Share this with peers
```

Eidetica uses iroh's native default features and N0 networking settings, including relay selection and router port mapping.
Unset relay settings also honor iroh's `IROH_FORCE_STAGING_RELAYS` environment switch; explicit relay choices take precedence.
By default, Iroh advertises and resolves addresses on the local network using mDNS, and publishes to and resolves from n0's DNS service (via DNS and HTTPS).
Known peers can be reached by endpoint ID even when their ticket's direct addresses are missing or stale.
This address lookup does not discover databases or grant access to them.

For same-host or same-LAN sync without public lookup or relay services:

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

Enable multiple transports for maximum connectivity:

<!-- Code block ignored: Requires network connectivity for transport setup -->

```rust,ignore
use eidetica::sync::transports::http::HttpTransport;
use eidetica::sync::transports::iroh::IrohTransport;

// Register both HTTP (for local network) and Iroh (for P2P)
sync.register_transport("http", HttpTransport::builder().bind("127.0.0.1:0")).await?;
sync.register_transport("iroh", IrohTransport::builder()).await?;

// Start servers on all transports
sync.accept_connections().await?;

// Get all server addresses
let addresses = sync.get_all_server_addresses_async().await?;
for (transport_name, addr) in addresses {
    println!("{}: {}", transport_name, addr);
}
```

Requests are automatically routed to the appropriate transport based on address type.
When sync chooses among several addresses for a peer, it tries Iroh first.
HTTP is a fallback only when no non-HTTP route can connect and the HTTP address was supplied explicitly in a ticket or registered locally.
A peer advertising an HTTP address does not enable that fallback. If you rely on an HTTP address saved by an older version, re-add it with `add_peer_address` or `register_sync_peer`.

## Declarative Sync API

For persistent sync relationships:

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
# let (instance, _) = Instance::connect_or_create_backend(
#     backend,
#     eidetica::NewAccount::passwordless("admin"),
# ).await?;
# instance.enable_sync().await?;
# let admin = instance.login_account("admin", "").await?;
# admin.admin().await?.create_account(eidetica::NewAccount::passwordless("alice")).await?;
# let mut user = instance.login_account("alice", "").await?;
# let default_key = user.get_default_key()?;
# let db = user.create_database(Doc::new(), &default_key).await?;
# let tree_id = db.root_id().clone();
# let sync = instance.sync().expect("Sync enabled");
# let peer_pubkey = PublicKey::random();
// Register a peer for automatic background sync
let handle = sync.register_sync_peer(SyncPeerInfo {
    peer_pubkey,
    tree_id,
    addresses: vec![Address {
        transport_type: "http".to_string(),
        address: "http://peer.example.com:8080".to_string(),
    }],
    auth: None,
    display_name: Some("Peer Device".to_string()),
}).await?;
# Ok(())
# }
```

Background sync happens automatically. Check status with `handle.status()?`.

## Sync Settings

Configure per-database sync behavior:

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
// Track this database with sync on every commit + periodic sync every 60s
user.track_database(
    db_id,
    &user.get_default_key()?,
    SyncSettings::on_commit().with_interval(60),
).await?;
# Ok(())
# }
```

## Authenticated Bootstrap

For joining databases that require authentication:

```rust,ignore
use eidetica::{sync::DatabaseTicket, account::types::SyncSettings};

// Request database access through AccountSession API
user.request_database_access(
    &sync,
    &ticket,
    &key_id,  // Account's key ID from user.add_private_key()
    eidetica::auth::Permission::Write,
    SyncSettings::on_commit(),
    None,
).await?;
```

See [Bootstrap Guide](bootstrap.md) for approval workflows.

## Automatic Behavior

Once configured, the sync system handles:

- **Immediate sync** on commit (if `sync_on_commit: true`)
- **Periodic sync** at configured intervals
- **Retry** with exponential backoff for failed sends
- **Reverse sends** when the receiving peer is entitled to the data

Public databases can send over any configured transport. Protected sends need a channel that proves the receiving device's key (currently Iroh) and Read permission at the sender's current Verified cut. A grant to a user key supports authenticated pulls; it does not authorize a push to that user's device. See [device membership on a second laptop](identity_guide.md#add-a-second-laptops-device-key).

## Troubleshooting

| Issue                     | Solution                                                        |
| ------------------------- | --------------------------------------------------------------- |
| "No transport enabled"    | Call `register_transport()` with HTTP or Iroh transport builder |
| Can't receive connections | Call `accept_connections()` to start servers                    |
| Sync not happening        | Check peer status, network connectivity                         |
| Auth failures             | Verify keys are configured, protocol versions match             |

## Example

See the [Chat Example](https://github.com/arcuru/eidetica/blob/main/examples/chat/README.md) for a complete working application demonstrating multi-transport sync, bootstrap, and real-time updates.
