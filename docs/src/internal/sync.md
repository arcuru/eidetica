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
3. On an unbounded foreground incremental sync, A may send entries B is missing if the reverse send passes the outgoing checks.

Tip comparison does not track previously synced entries. A pull alone only closes gaps on the pulling peer.

Sync advertises the local retained Verified frontier and serves only its Verified
ancestry. Unverified and Failed entries are not outgoing payloads, even when an
application opts into an unverified read view. Received Entries are still stored
Unverified: a sender's acceptance is not evidence of the receiver's acceptance.
The receiver runs its own validation. See the [verification contract](../design/verification.md).

The internal write hook owns a checkpoint per peer and database, independently
of application notifications. The first queueing includes the Verified ancestry;
later queueing walks from the current Verified frontier to the last queued one.
An unchanged frontier queues nothing. These checkpoints mean queued, not
acknowledged, and are volatile like the queue. Periodic pulls can recover gaps
from missed pushes or restarts without relying on an application's last processed
Snapshot. Periodic rounds are receive-only: for recovery in both directions,
both peers must be set up to pull from each other. On each side that means an
active peer relationship, a usable route, and a device key authorized to read
from the other peer, which must enable serving the database.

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
Each tier races up to eight handshakes at a time, trying later addresses as slots open.
Foreground and background route attempts share a per-engine limit of 128 outstanding handshakes. Direct and incremental send-back handshakes use the same limit, including any recipient proof. The slot is released before transferring entries.
Local overload is retryable and does not authorize HTTP fallback.
Route selection cancels losing attempts and performs the tree exchange only on the selected route.
HTTP is tried only if the non-HTTP routes are absent, unsupported or fail to connect (including a connection-phase timeout).
Wrong peer identities, protocol or authentication errors, request timeouts and other non-connect failures do not authorize HTTP fallback.
Transfer failures never trigger a second exchange on another route.
APIs given a specific address still use that address directly.

HTTP hints learned during handshakes are not used for automatic outbound sync.
Supply HTTP through a ticket, `add_peer_address` or `register_sync_peer` to opt in.
`sync_with_ticket` remembers the ticket's explicit HTTP alternatives even when Iroh wins; later sync checks that the alternative answers as the same peer.
Older saved addresses without local provenance remain visible but must be explicitly re-added to enable HTTP fallback.
`Sync::sync_tree_with_peer_over_http_as` takes one caller-supplied origin and expected peer key, and uses that origin for the tree and its delegated proofs without changing stored routes or their eligibility.

An Iroh response that exceeds 1 MiB returns `SyncError::IrohResponseTooLarge`.
It is a transfer failure, not a lost connection: periodic sync still attempts the peer's remaining trees. It does not trigger HTTP fallback.

### HTTP response budget

The HTTP client accepts up to 64 MiB of JSON per successful response by default, including chunked bodies.
It rejects a larger declared length immediately or stops before buffering a chunk that would cross the limit.
`SyncError::HttpResponseTooLarge` is not a network failure: it does not trigger queued retries or a second exchange on another route.

Bootstrap, passive reads and recovery after missed writes can each return a whole authorized history, not just one push batch.
The default allows substantially more than Iroh's 1 MiB response limit and uses the same working budget as one local service JSON frame.
That frame limit does not constrain peer history: previously accepted HTTP histories above 64 MiB will no longer fit by default.
There is no pagination; repeating the same pull with unchanged tips will not help.
For larger histories, set `--http-sync-max-response-bytes <BYTES>` on the receiving `eidetica daemon` or `eidetica serve` process before retrying via HTTP.
Library applications can register `HttpTransport::builder().max_response_bytes(limit)` on the receiving engine instead.
The CLI flag accepts only positive byte counts that fit in the platform's `usize`; it has no unlimited setting.
It applies to outbound HTTP peer sync even with no HTTP listener or with a shared dashboard listener, and does not change inbound HTTP, Iroh or local service frame limits.
This is a budget per successful response, not a process memory limit. Allow additional memory for concurrent transfers, buffer capacity and decoded entries.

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

Peer sync protocol v4 uses the `SendEntriesV4` wire tag for entry pushes. A v4 receiver rejects the old `SendEntries` tag before ingesting any entries, even if the sender skips the handshake. A v3 receiver cannot decode the new tag and could return `Ack` on the old tag even when single-entry ingestion failed. A v4 receipt confirms whole-request ingestion, not verification or an atomic commit across databases. `PassiveRead`, introduced in v3, remains available.

The handshake requires an exact version match: v4 cannot sync with v3 or earlier, even for ordinary transfers. Upgrade all peers that need to sync with one another together, including service daemons that participate as peers. There is no downgrade. This change does not alter stored Entries or the local client-daemon service protocol.

If you previously pushed protected entries over HTTP or without proving the recipient's device key, switch to a signed pull by an authorized reader over a trusted channel, or use an upgraded Iroh peer that can prove its Instance key on the push connection and grant that device Read on the databases being pushed. A protocol upgrade alone does not authorize the push.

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
Unbounded foreground sync settles the incoming history, including its dependencies, before trying to send entries back.
Authenticated sync also publishes the peer relationship after verifying the pull and checking any requested grant, before attempting the reverse send.
A successful pull does not authorize a reverse send.
If the recipient lacks Read, the transport does not support recipient proof, or the proof is invalid, sync skips the protected reverse send without undoing the completed pull.
Operational reverse-send failures, including transient I/O while exchanging the proof, are returned to the caller without undoing the settled pull or its published relationship.
No protected reverse payload is sent on a failed proof exchange.

## Outgoing entries

Queue drains, retries, direct sends and incremental send-back check every database in the batch at its current, locally adopted Verified cut. Prior grants, peer registration, and the sender's foreground credentials don't authorize disclosure. Removing a member from an Identity stops new protected sends after the sending replica adopts removal for the target database.

Public batches still travel over ordinary routes. Direct sends, including public incremental send-back, check local eligibility before dialing and verify a signed, exact-version handshake before submitting the batch. When the sender knows the recipient's device key, the handshake must answer as that key. This check does not register a peer on the sender or provide an encrypted recipient binding.

To send a protected batch, the recipient must hold Read and prove its Instance key on the same encrypted connection that will carry the entries. Iroh derives a connection binding using its TLS exporter; the receiving Instance signs it with a separate Ed25519ph context. This proof supports Ed25519 Instance keys (the keys generated by normal Instance setup), not other signing algorithms. The transport probe does not change application request or entry formats. HTTP and peers without that proof cannot receive protected pushes; an authorized user can still use a signed foreground pull over a trusted channel. The address-only `Sync::send_entries` cannot select a device for protected entries.

Use `Sync::send_entries` or `Sync::send_entries_to_peer` instead of the removed `SyncTransport::send_entries` convenience method. The checked `Sync` paths enforce eligibility, version, and the exact receipt. Raw `SyncTransport::send_request` does not apply those checks; receiver-side entry validation does not protect confidentiality once bytes have been sent.

### Capability differences between compatible peers

For protected pushes, including incremental send-back, the exact-version handshake runs on the same connection after recipient proof and before submitting entries. Matching the peer protocol version does not guarantee that a peer supports either of these capabilities:

- An Iroh receiver without the recipient-proof probe cannot receive protected pushes from a checked sender, even if its Instance key has Read. Upgrade the receiver or have an authorized, protocol-compatible peer pull; the sender does not fall back to an unbound push.
- A server that still requires named-key bootstrap for private databases rejects a proof-only cold pull even when the signer already has Read. Upgrade the serving peer for proof-only cold pulls. A proof-only pull is not a named-key access request and does not start approval.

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

The engine runs at most 16 foreground request exchanges at a time. This applies to checked `Sync::send_entries`, foreground tree pulls (including ticket and snapshot sync), bootstrap and membership requests, and incremental send-back. A rejected exchange returns `SyncError::RequestOverloaded` before that request reaches the transport. This is local saturation, not a peer error or a closed engine. Route negotiation may already have happened. Retry the operation with backoff; the engine does not queue or replay the rejected request. A pull may already have stored entries before its reverse send is rejected, and dependency acquisition can retain the overload in `SyncError::PartialSync` alongside progress reports.

Queued background sends have a separate retry path with exponential backoff (2–64 seconds, 10 attempts).
Periodic rounds (300 seconds by default, or the smallest tracked `interval_seconds`) sync every `Active` peer's related trees.
The connection health check is a placeholder.

A process that connects to a service daemon (`Instance::connect`) runs no Sync module of its own;
the daemon's instance owns transports, queues and rounds, and the client signs only the request proofs it is asked for.
Daemon-backed `AccountSession` bootstrap calls also return `SyncError::RequestOverloaded` when the daemon rejects the foreground request for lack of capacity.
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
