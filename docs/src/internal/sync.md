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

## Named blob protocol

Blob bytes do not travel in the Entry sync JSON protocol.
HTTP uses `POST /api/v0/blob` with `BlobRangeRequest { cid, start, end }` and an octet-stream Bao response.
A 404 with `x-eidetica-blob: 0` means absent; an unmarked 404 is an unsupported blob endpoint, not evidence about local possession.
Other errors remain errors.
`POST /api/v0/blob/has` accepts `BlobAvailabilityRequest { cids }` and returns `BlobAvailabilityResponse { available }` in request order.
A batch contains at most 64 explicit raw-codec BLAKE3 CIDv1 addresses, never prefixes or an inventory query.
Clients reject an answer with a different number of results and bound its body to 64 KiB.

Serve a merged `HttpTransport::create_router` with `HttpTransport::serve` so the listener can interrupt stalled writes.
With only `ConnectInfo<SocketAddr>`, ordinary sync still works but the blob endpoints return 503.
The 30-second HTTP deadline covers request extraction, preparation and the lifetime of the response allocation.
If the transport still holds the bytes at the deadline or listener shutdown, the server shuts down that TCP connection, including any other streams multiplexed on it.
The serving slot stays with the backing bytes until the last reference drops, not until the handler returns or the timer fires.

Iroh uses a separate `eidetica/blob/v0` ALPN, leaving `eidetica/v0` Entry sync unchanged.
Each bidirectional stream carries one JSON `BlobWireRequest` (Availability or Range), capped at 64 KiB, followed by FIN.
Responses start with one status byte: 0 absent, 1 success with payload, 2 invalid request, or 3 server failure.
Successful availability payloads use the same JSON response as HTTP; successful ranges carry the same Bao encoding.
Unknown status values, missing status and malformed payloads fail the read.
A peer on an older version without the blob endpoint or ALPN reports an error, not absence through a fallback JSON fetch operation.

A range payload starts with an eight-byte little-endian logical blob size, followed by the Bao proof and chunk-aligned bytes.
The receiver validates the CID envelope, the 64 MiB logical-size cap and the proof before returning the requested window.
Empty and past-EOF ranges of a nonempty blob carry its last leaf to authenticate the claimed EOF; a zero-size blob must match the empty-content CID.
Each transport bounds received bytes to the capped requested length plus 1 MiB of Bao alignment/proof overhead.
HTTP reuses its shared connect/read-timeout client; Iroh bounds connection establishment and the request exchange.
The handler serves only local bytes under the existing blob read/GC lock and cannot induce a fetch or retention request.

Explicit `Sync` commands select the transport by the supplied address.
Database reads select active peers from the existing Database/peer relation, not the Instance peer inventory, and try bounded address fallback.
At most four outbound blob commands execute concurrently; admission refuses excess work rather than waiting inside the engine loop or accumulating background tasks.
They run separately from Database synchronization and create no retry service or automatic publication path.
Dropping the caller or shutting down the sync engine cancels outstanding blob work.
One 60-second absolute deadline covers command admission and reply, on top of the transport phase limits.
The Database provider network round has a 120-second absolute deadline, leaving room for address fallback after a stalled command.
If the round expires, it counts the provider cut short as stalled, keeps earlier outcomes, and leaves remaining providers unqueried.

## Wanted blob reconciliation

Registration-owned wanted sets are engine retention records keyed by the registration owner (Account root and local login record) and Database.
Only pins within the installation's randomly allocated local namespace are managed; historical engine owners are not inferred from their spelling.
Duplicate login IDs in older directories block registration work without releasing pins. Inactive logins retain ownership but cannot fetch.
The Instance coalesces declarations, sync preference refreshes and 30-second retry ticks into one automatic runner with at most one pending wakeup.
Terminal peer drain prevents lazy startup and cancels and joins this runner before the final InMemory snapshot, including any local publication or cleanup after network work ends.
A shared CID rotates its starting Database across retries so that the 16-provider round limit cannot permanently exclude a later Database.
After getting a slot, the runner checks membership, sharing, current Read authority and local provider eligibility before releasing the blob lock for network I/O. Revocation prevents new admissions, not completion of work already admitted.
A round releases records whose registration no longer exists, such as after an interrupted untrack, and fetches missing blobs for registrations that are sharing; paused or unreadable registrations keep their records.
Explicit GC also prunes absent registrations even with sync disabled, and creating a registration drops abandoned pins from its previous lifetime before publishing the new registration.
Each missing CID is fetched at most once per round from the deduplicated peers of sharing Databases that wanted it when the round was planned, with at most four wanted fetches in flight across rounds and a CID already in flight skipped.
Each CID fetch checks that its candidate registrations are still sharing before starting; a fetch already started can finish after a pause or replacement.
Fetches use the bounded Database-peer read above and publish only bytes that re-verify as the whole blob.
They never add retention records, so a late completion cannot restore a released CID.
Declaring a set and every local preference change also start a round for the affected login without waiting for the tick.
Fetch outcomes are kept in memory only and describe observations, not ownership.
