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

Outbound ticket, known-peer and background sync prefer Iroh, then custom transports, then explicitly configured HTTP.
Each tier races bounded handshakes, cancels losing attempts and performs the tree exchange only on the selected route.
HTTP is tried only if the non-HTTP routes are absent, unsupported or fail to connect (including a connection-phase timeout).
Wrong peer identities, protocol or authentication errors, request timeouts and other non-connect failures do not authorize HTTP fallback.
Transfer failures never trigger a second exchange on another route.
APIs given a specific address still use that address directly.

HTTP hints learned during handshakes are not used for automatic outbound sync.
Supply HTTP through a ticket, `add_peer_address` or `register_sync_peer` to opt in.
`sync_with_ticket` remembers the ticket's explicit HTTP alternatives even when Iroh wins; later sync checks that the alternative answers as the same peer.
Older saved addresses without local provenance remain visible but must be explicitly re-added to enable HTTP fallback.

## Independent main History over Iroh

For one read, sign `HistoryRequest::sign` with the reader key, expected serving Instance public key, database root and current time in milliseconds.
Pass it and a trusted Iroh ticket address to `IrohTransport::read_main_history`.
The reader needs no local database, peer registration or sync server.
Both endpoints must support the `eidetica/main-history/1` ALPN; upgrade both before use.
There is no fallback to ordinary sync, HTTP or Join. Existing sync connections still use their own ALPN.

The server requires a fresh, single-use proof in the History signature domain, direct local sync enablement and a complete indexed Verified boundary.
Only the current main cut with unchanged genesis Settings and direct or global Read is supported.
No delegation, dependency request, historical selection, registration, route update or reverse exchange is attempted.
The proof authorizes this read, not subsequent reads. Sign again after cancellation or failure.

One bidirectional QUIC stream carries a length-prefixed JSON request and FIN, then a start context (tree, nonce, pinned tips), parent-first blocks and a matching terminal context followed by FIN.
Each block header gives the canonical Entry CID and total length. Frames use a big-endian 16-bit length; raw chunks fill 32 KiB except the last.
The reader checks canonical bytes, IDs, parent closure and the exact frontier. Treat every block as provisional until the call returns the cut; discard partial output on any error.
This is not signature verification, import or replica admission.

The request is capped at 16 KiB, frames at 32 KiB and blocks at 8 MiB.
The main walk allows 32,768 reads, 128 MiB of reads (non-root blocks count twice), 65,536 edges and 16,384 index slots, separate from the bounded local policy fold.
The server admits four concurrent History streams per listener without a wait queue. The producer waits for each block write before continuing.
Each endpoint limits the whole exchange to 30 seconds after connection setup, including stalls during proof, delivery or consumption.

## Delegated database dependencies

Verification can discover that an entry's delegated authentication snapshot is missing or present but not locally Verified.
Immediate, authenticated-bootstrap and periodic sync share an acquisition walker that pulls each required immutable proof scope once from the same peer, verifies even empty exchanges, and retries waiting parents when local proof advances.
Configured historical pointers and signed delegation paths identify the required snapshots; later delegation removal does not erase those references.
Nested requests retain every direct step, including intermediate serving policies.
Replica cycles with finite signed history can settle; no-progress cycles terminate without turning incomplete proof into a verdict.

A denied or unavailable child does not stop independent acquisition.
`SyncError::PartialSync` exposes per-database verification reports and original acquisition errors when proof remains pending, invalid, or unavailable.
Storage/operational errors are not replaced with empty successful reports, and invalid proof remains Failed rather than pending.
Received bytes stay local: default reads use the Verified frontier and `Database::allow_unverified()` uses the existing opt-in projection.
Neither API changes its [Failed-exclusion semantics](../design/verification.md#default-reads-and-allow_unverified).
Later retries can promote valid history when its proof becomes available.

Dependency edges are retained lifecycle state, including declarations in older ancestry and already-Verified shared children.
They preserve peer relationships and inherited local settings; direct tracking takes precedence without duplicating the database.
Historical-only acquisition is **not** permission to fetch a full current dependency replica.
Full replicas remain available through independently authorized ordinary sync.

## Peer protocol compatibility

Peer sync protocol v3 adds the `PassiveRead` request and response. The handshake requires an exact version match; v2 and v3 peers cannot sync, even for ordinary transfers. Upgrade all peers that need to sync with one another together, including service daemons that participate as peers. There is no downgrade.

## Historical read bounds

`SyncTreeRequest::bounds` selects a target snapshot and one historical parent snapshot per dependency-path step.
The signatures introduced in peer protocol v2 still authenticate these bounds, the path, peer tips, responding server, timestamp and nonce; no unsigned bounds are accepted as a fallback.
A signed dependency request without explicit bounds selects server-side required history, not unrestricted child heads.
Wire snapshots are limited to 64 tips, paths to ten steps; nonce/freshness and finite scope deduplication still apply.

The server admits historical reads only from complete locally Verified historical authorization state.
A historical reader may fetch its authorized snapshot and ancestry even after later removal; a current reader may select ancestry of its current authorized snapshot.
Neither mode includes newer descendants or unrelated siblings.
Pubkey-only sync authorization remains one hop. It resolves membership at the effective Identity frontier recorded by the delegating database: at the Verified head for ordinary sync, or at the selected Verified snapshot for a historical pull.
A verified change on the Identity alone does not grant or revoke sync access. The delegating database must adopt the new frontier, whether through Settings or a signed entry that advances it without changing Settings.
An intervening write under the old grant remains eligible, even if the serving peer already knows of the revocation. After adoption, the old member can select an authorized older cut, but not newer data through that grant.
The server derives required child history from Verified declarations and signed paths, checks tree membership and ancestry bounds, and respects explicit local serving choices, including disabled direct tracking and fail-closed policy-read errors.
Invalid/missing historical authority receives an opaque refusal; operational failures remain errors.
For a full pull containing an invalid sibling, acquisition can request proof through the actual referencing ancestor rather than asking the server to authorize that invalid raw frontier.

`Sync::sync_tree_snapshot_with_peer_as` offers a bounded historical pull and recursive proof acquisition without a reverse full-replica push.
Historical requests do not enter the named-key grant/approval lifecycle or add read authority.
The existing unbounded API continues to perform independently authorized bidirectional full-replica sync.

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
queued commits and periodic rounds. A successful outgoing tree sync, a successful non-HTTP
incoming tree sync, `register_sync_peer` and `add_tree_sync` record one. Inbound HTTP does not
register requesting peers, addresses or relationships, and a Pending bootstrap records no relationship.

## Current Limitations

- Peers are reached at explicit addresses or ticket hints; `discover_peer_trees` returns an empty list.
- Each peer and tree is synced independently; there is no multi-peer orchestration or relay coordination.
- Joins and retries are caller-driven; nothing resumes them after restart or approval.

See [Bootstrap System](bootstrap.md) for the key exchange flow when joining a database.
