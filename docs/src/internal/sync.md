# Sync

Eidetica uses a Merkle-CRDT based sync protocol. Peers exchange tips (current DAG heads) and send only the entries the other is missing.

## Sync Flow

```mermaid
sequenceDiagram
    participant A as Peer A
    participant B as Peer B

    A->>B: SyncTreeRequest (my tips)
    B->>A: Response (entries you're missing, my tips)
    A->>B: SendEntries (entries you're missing)
```

1. Peer A sends its current tips for a Tree
2. Peer B compares DAGs, returns entries A is missing plus B's tips
3. A sends entries B is missing based on the tip comparison

This is **stateless** and **self-correcting** - no tracking of previously synced entries.

Sync advertises the local retained Verified frontier and serves only its Verified
ancestry. Unverified and Failed entries are not outgoing payloads, even when an
application opts into an unverified read view. Received Entries are still stored
Unverified: a sender's acceptance is not evidence of the receiver's acceptance.
The receiver runs its own validation. See the [verification contract](../design/verification.md).

The internal write hook owns a checkpoint per peer and database, independently
of application notifications. The first queueing includes the Verified ancestry;
later queueing walks from the current Verified frontier to the last queued one.
An unchanged frontier queues nothing. These checkpoints mean queued, not
acknowledged, and are volatile like the queue. Periodic DAG comparison recovers
restart gaps without relying on an application's last processed Snapshot.

Explicit sends and queued/retried batches recheck local verification before
submitting entry payloads to the transport. A non-Verified or unheld entry refuses
the whole batch rather than reporting a successful partial send. Existing
permission and revocation checks still apply.

Main ancestry and Store consumption are distinct. For main `A(X) -> B(X) -> C(X)`
with B.X and C.X both parenting A.X, acceptance retains both Store tips and reads
merge both contributions. Only an explicit Store join consumes both. `_settings`
remains an exact causal authority frontier; omitted ordinary tips do not relax
its signed pin checks. Transfers contain whole Entries, and missing evidence
stays pending: there is no sparse verification or contribution-local status.

## Bootstrap vs Incremental

The same protocol handles both cases:

- **Empty tips** (new database): Peer sends complete Tree from root
- **Has tips** (existing database): Peer sends only missing entries

## Transport Options

- **HTTP**: REST API for server-based sync
- **Iroh P2P**: QUIC-based with NAT traversal for peer-to-peer sync

Both transports implement the same `SyncTransport` trait. Multiple transports can be enabled simultaneously.

## Architecture

```mermaid
graph LR
    App[Application] --> Sync[Sync Module]
    Sync --> BG[Background Thread]
    BG --> TM[TransportManager]
    TM --> HTTP[HTTP Transport]
    TM --> Iroh[Iroh Transport]
```

`Instance::enable_sync` creates the Sync module and starts its background engine with no transports.
The Sync module queues operations for that engine, which uses a `TransportManager` to route requests to the appropriate transport based on address type.
Failed sends are retried from an in-memory queue with exponential backoff (2–64 seconds, 10 attempts).
Periodic rounds (300 seconds by default, or the smallest tracked `interval_seconds`) sync every `Active` peer's related trees.
The connection health check is a placeholder.

A process that connects to a service daemon (`Instance::connect`) runs no Sync module of its own;
the daemon's instance owns transports, queues and rounds, and the client signs only the request proofs it is asked for.
See [Service](service.md).

### Multi-Transport Support

The `TransportManager` enables simultaneous use of multiple transports:

- **Address-based routing**: Each transport declares which addresses it can handle via `can_handle_address()`
- **First-match routing**: Requests are routed to the first transport that can handle the address
- **Independent servers**: Each transport runs its own server on different ports/protocols
- **Unified API**: `accept_connections()` starts all registered transports, `get_all_server_addresses()` returns all addresses

## Authorization and Relationships

A ticket or address locates a peer; it grants nothing.
Each tree request carries a signed proof, and the responder authorizes the read against that signing key.
The background engine signs with the device key, so a database that granted only a user key
(the usual result of an approved join) refuses background pulls until the device key is authorized
or a global permission covers it. `sync_tree_with_peer_as` signs with a supplied key instead.

Peer relationships (`relationships/{peer}/{database}` in the sync database) choose which peers receive
queued commits and periodic rounds. A served tree request, a successful outgoing tree sync,
`register_sync_peer` and `add_tree_sync` record one; a Pending bootstrap records none.

## Current Limitations

- Peers are reached at explicit addresses or ticket hints; `discover_peer_trees` returns an empty list.
- Each peer and tree is synced independently; there is no multi-peer orchestration or relay coordination.
- Joins and retries are caller-driven; nothing resumes them after restart or approval.

See [Bootstrap System](bootstrap.md) for the key exchange flow when joining a database.
