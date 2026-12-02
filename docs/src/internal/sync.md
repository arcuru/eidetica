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

### Instance-local Account state

The canonical genesis Entry can mark a root as ineligible for ordinary peer
sync with the reserved `_local_account_state` subtree. The marker takes effect
with the first Entry and does not depend on mutable settings or a login
locator. Sync excludes the marked root from discovery, tickets, peer links,
and inbound and outbound transfers, including when other Entries in the
database are Verified and sharing preferences would otherwise allow transfer.
An unknown marker payload is still excluded.

On a fresh managed primary, the verified local working set is one source of
derived activation per exact Account on this Instance, not one source per login
alias. The device uses only its existing Account Read authority, not unlocked
credentials. Derived links are a candidate index: when serving a tree, scheduling
an on-commit send or selecting a sync interval, only linked Accounts whose
verified preference the device can still read contribute. A device grant can
end before the next reconciliation updates the stored combined settings.
This does not cancel a transfer already admitted or remove an explicit peer link.
Direct host backup/restore is a separate operation, not a peer-sync exception.
See [local Account state and the format boundary](account_credentials.md#instance-local-account-state-database).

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

The Sync module queues operations for a background thread, which uses a `TransportManager` to route requests to the appropriate transport based on address type. Failed sends are retried with exponential backoff.

### Multi-Transport Support

The `TransportManager` enables simultaneous use of multiple transports:

- **Address-based routing**: Each transport declares which addresses it can handle via `can_handle_address()`
- **First-match routing**: Requests are routed to the first transport that can handle the address
- **Independent servers**: Each transport runs its own server on different ports/protocols
- **Unified API**: `accept_connections()` starts all registered transports, `get_all_server_addresses_async()` returns all addresses

## Current Limitations

The sync system is currently simple and 1:1. Each peer connection requires manual setup with explicit peer addresses. Planned improvements include:

- Peer discovery
- Address sharing and relay coordination
- Multi-peer sync orchestration

See [Bootstrap System](bootstrap.md) for the key exchange flow when joining a database.
