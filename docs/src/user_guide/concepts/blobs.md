# Blob Storage

Blobs are content-addressed bytes stored outside the Entry DAG.
Use them for binary content and embed an optional `BlobRef { cid, size }` or a bare CID in an ordinary Store value.
There is no separate blob Store type.
Committing a reference does not copy the bytes into the DAG or retain them against garbage collection.
To keep bytes, an application names them in its Database registration's [wanted set](#wanted-blobs).

## Local byte access

```rust,no_run
# async fn example(instance: &eidetica::Instance) -> eidetica::Result<()> {
let reference = instance.put_blob_ref(b"attachment".to_vec()).await?;
assert_eq!(reference.size(), 10);
assert_eq!(instance.get_blob_ref(&reference).await?, Some(b"attachment".to_vec()));
assert_eq!(instance.get_blob_range(reference.cid(), 2..5).await?, Some(b"tac".to_vec()));
# Ok(())
# }
```

`put_blob` returns only the CID; `put_blob_ref` also returns the byte length.
Identical bytes produce the same raw-codec BLAKE3-256 CIDv1, regardless of backend or physical layout.
`get_blob`, `get_blob_local`, `get_blob_ref` and `get_blob_range` read local storage only, never peers.
For a connected Instance, “local” means the daemon's storage.
A missing blob returns `Ok(None)`; invalid addresses, corrupt bytes and missing backing files return errors instead.
Whole reads verify the hash and ranges verify the requested window against its Bao tree.
Ranges are half-open and clamped to the blob length; empty, reversed and past-EOF ranges return empty bytes for a held blob.
A partial range is not a complete local copy.

Puts are limited to 64 MiB.
A `BlobRef` declaring more is refused before reading; a declared length that disagrees with the stored bytes is also refused.
A CID establishes content identity, not confidentiality or permission to execute its contents.

## Storage and persistence

InMemory keeps blob bytes in memory and includes them in its saved snapshots.
SQLite and PostgreSQL persist blob metadata and Bao outboards in SQL.
SQL backends with a blob directory keep bytes up to 16 KiB inline and larger blobs in files owned by individual SQL rows.
File publication flushes and syncs a temporary file, atomically renames it and syncs the blob directory and its ancestors before committing its SQL row.
Re-storing a file-backed blob can repair its bytes and metadata on the same tier: the old file is retired only after the row durably points at the new file.
Replacement and eviction require a canonical file ID, a matching generation witness stored separately in the row, and no other claim in the same database.
The witness protects against a damaged file ID pointing into another database; it is not protection against replacement of both fields.
The backend process must be able to open and sync each of those directories for publication to succeed.
Independent databases sharing a directory do not share physical files, even when they store the same CID.
Back up the SQL database and its blob directory together while the backend is stopped; a restored copy must use its own copy of the files.
Opening one persistent backend from multiple Instances is unsupported; use the daemon for shared access.

`Sqlite::open(path)` uses `<path>.blobs`; URL connections store bytes inline unless configured with `with_blob_dir`.
Reopening without the disk tier does not allow reading, re-putting, or evicting rows that use it.
The CLI uses `<data-dir>/blobs` for SQL backends; `--blob-dir` / `EIDETICA_BLOB_DIR` overrides it.
InMemory has no disk tier and ignores that option.
Clearing derived Store-state caches does not delete blobs or Entry data.

## Explicit cache collection

A local put creates unowned cache bytes.
Storing a reference in a Store does not retain the content.
GC keeps backend retention roots (including every blob wanted by at least one registration) and recently accessed blobs.
Built-in backends record put recency just before commit, after storage lock waits and file syncs, so neither consumes the GC grace window.

```rust,no_run
# async fn example(instance: &eidetica::Instance) -> eidetica::Result<()> {
let report = instance.gc_blobs(eidetica::GcOptions {
    max_total_bytes: Some(32 * 1024 * 1024),
    min_age_ms: 60_000,
}).await?;
println!("{} bytes reclaimed", report.reclaimed_bytes);
# Ok(())
# }
```

`max_total_bytes: None` collects every eligible blob.
Otherwise GC evicts eligible blobs in least-recently-used order until the total is at or below the target, or only protected blobs remain.
The default grace window is 60 seconds since the last put or successful read.
Built-in engines record an Instance put's recency as part of publication.
GC shares a lock with publication, reads and access stamping, so it cannot collect a blob between reading its bytes and refreshing its recency.
At eviction the engine rechecks pins, size, recency and physical generation, and skips candidates that are no longer eligible.
For file-backed blobs the engine commits the row deletion durably before unlinking its file.
Reports contain aggregate counts and byte totals, never a hosted CID inventory.
Collection is explicit; it does not scan for or remove orphan files left by interrupted writes/deletes.

## Daemon access

Authenticated Unix-socket clients can put, read whole bytes or ranges, and run GC through the same Instance methods.
These operations are by CID and have no Database scope or per-blob authorization.
The existing authenticated-session requirement remains; no blob inventory is exposed over the socket.
Retention changes only through a login's own [wanted sets](#wanted-blobs).
For puts and replies, the compact JSON byte array may occupy up to 63 MiB, leaving space for the envelope within the 64 MiB service frame limit.
The array size depends on the bytes: values with more decimal digits take more space, so a blob below the raw 64 MiB cap can still exceed the service budget.
Puts and reads refused by the blob array budget return an error without closing the connection or refreshing the blob's GC grace window.
Read smaller ranges when a whole response does not fit.
These Instance methods never fetch from peers.
Use the Database read interface below for an explicit network read.

## Verified peer reads

`Database::get_blob_range(cid, range)` checks the caller's Database Read permission, reads local storage first, then asks only that Database's active sync peers with eligible outbound routes.
An HTTP(S) address learned from a peer is not used automatically unless it was also configured locally.
It tries at most 16 providers and 16 usable addresses per provider, using the registered transports and falling back after address failures.
To prepare those attempts in stored order, it inspects at most 256 peer entries and at most 256 raw address entries per inspected peer, stopping when 16 eligible providers are ready.
Addresses without a registered transport consume the scan budget but not the usable-address budget.
These limits bound candidate selection, not reading the stored Doc and JSON lists or decoding the configured HTTP provenance list.
The provider receives only the CID and byte range, not the requesting Database or Account.
HTTP and Iroh both return Bao-verified ranges; `0..u64::MAX` requests the whole blob up to the 64 MiB limit.
A 64 MiB response needs about 18 Mbit/s just for the payload to fit within the 30-second HTTP response or Iroh exchange deadline.
Request smaller ranges on slower connections or if preparation and network overhead leave too little time.
Empty and past-EOF ranges follow the local range semantics.
Neither partial nor whole network reads publish bytes to local storage or establish retention.
Serving a peer does not refresh the provider's GC grace window or change its eviction order.
An application can explicitly store received whole bytes with `Instance::put_blob`.

```rust,no_run
# async fn example(database: &eidetica::Database, cid: &eidetica::entry::ID) -> eidetica::Result<()> {
let bytes = database.get_blob_range(cid, 4096..8192).await?;
# let _ = bytes;
# Ok(())
# }
```

`Ok(None)` means every queried provider answered absent and the bounded round did not leave eligible candidates unaccounted for because of a preparation cutoff.
With sync enabled, no eligible providers, unreachable or stalled peers, unsupported transports and invalid streams are not absence: an unsuccessful read returns `SyncError::BlobUnavailable` with per-provider `BlobFetchAttempt` counters.
If preparation hits a cutoff before it can establish a negative result, the read also returns `SyncError::BlobUnavailable`.
The counters include only providers the round attempted to query, not necessarily peers it reached.
For example, a command can expire before transmission and count as stalled.
Without sync, a local miss returns `SyncError::SyncNotEnabled`.
Providers outside the bounded round are not covered by that observation.
A provider round that runs out of time (120 seconds for network attempts) returns `SyncError::BlobUnavailable`, never absence.
A connected Database performs the same read on its daemon and preserves those counters over the socket.
The daemon processes requests in connection order, so later requests on that connection wait for the provider round even if the caller stops waiting.
To keep unrelated requests off that queue, open a separate connection and authenticate it independently. Cloning the handle shares the same connection.
Oversized service responses still fail within the existing 64 MiB frame cap; request smaller ranges when JSON encoding does not fit.

For an explicit peer address, `Sync::fetch_blob_range_from_peer` receives bytes without a Database relationship, and `Sync::query_blob_availability` checks up to `MAX_BLOB_AVAILABILITY_BATCH` (64) named CIDs.
Availability returns one boolean per requested CID in the same order, including duplicates; no other CID is returned.
The answer is advisory, not a lease or a promise that a later read will succeed.
Malformed or oversized requests and responses are errors, never fabricated absence.
A custom sync handler that does not implement the blob methods returns a request failure rather than an absence answer, without disabling normal sync requests.
Peer serving reads only local bytes: it cannot recurse to another provider, reserve storage, or enumerate hosted content.
Naming a CID needs no peer-side blob or Database authorization; Database and Entry authorization is unchanged.

Blob commands run outside the Database sync command loop, with at most four active outbound blob commands per Instance.
Capacity exhaustion is an error, not absence; a stalled transfer does not hold the sync engine.
Transport connect and read deadlines and bounded response buffers remain in force.
Each blob command has a 60-second deadline covering queue wait and reply; expiration returns `SyncError::BlobCommandTimeout` for direct peer calls and cancels any running transfer.
Only [wanted sets](#wanted-blobs) fetch automatically; there is no provider advertisement or inventory discovery API.

## Wanted blobs

An application keeps blobs by naming them in its existing Database registration: the Account's local login record and a Database it tracks.
There is no separate blob owner, claim name or reference scanning; the application updates the set as its own references change.

```rust,no_run
# async fn example(
#     account: &eidetica::AccountSession,
#     database: &eidetica::Database,
#     x: eidetica::entry::ID,
#     y: eidetica::entry::ID,
# ) -> eidetica::Result<()> {
// Declare the set for a tracked Database, without opening it...
account.set_wanted_blobs(database.root_id(), [x.clone()]).await?;
// ...or replace it through the Database handle.
database.set_wanted_blobs([x.clone(), y.clone()]).await?;
assert_eq!(database.wanted_blobs().await?.len(), 2);

for status in database.wanted_blob_status().await? {
    println!("{}: available={}", status.cid, status.is_available());
}
// Wait for an explicitly chosen set; wrap long waits in a timeout.
database.wait_for_blobs(&[x, y]).await?;
# Ok(())
# }
```

Each call replaces the registration's whole set; duplicates are ignored and a set holds at most `MAX_WANTED_BLOBS` (4096) raw-codec CIDs.
Naming bytes that no Instance holds yet is valid: success records durable intent, not that the bytes have arrived.
The Instance holding the registration (the daemon, for a connected Account) stores the set locally.
It survives reconnects and, on persistent backends, restarts. An in-memory backend must be saved and restored to keep the set across restarts.
A nonempty declaration or explicit fetch requires current Read access through the registration's key and identity.
`open_database` uses the tracked key. A handle opened with a different key cannot declare a nonempty set or request a fetch; reopen it after changing the tracked key.
Changing the tracked key preserves the wanted set and automatic retries use the new key without another declaration.
Losing Read does not release existing pins: the Account can still inspect or clear its set and untrack the Database.
It is local operational state and does not replicate with the Account.
Caller-held sessions keep no registration on the Instance and cannot declare wanted blobs.
Use `AccountSession::track_database_with_wanted_blobs` to track and declare together; the registration is recorded before the wanted set, so inspect both if the call fails.

A blob is retained while at least one registration wants it, so the same bytes can be shared by several Accounts and Databases.
Replacement is atomic for one registration, so a CID in both sets stays retained throughout.
Changing or clearing one registration's set releases only that registration's CIDs.
`AccountSession::untrack_database` releases the registration's whole set.
Released bytes that no other registration wants become eligible for the next explicit GC; release itself deletes nothing.

While the registration is sharing and still has Read access, the Instance fetches missing wanted blobs from that Database's peers, exactly as `Database::get_blob_range` selects them, and publishes verified whole bytes locally.
Fetching runs when a set is declared, when sharing is enabled and on the sync engine's 30-second retry cadence, at most four blobs at a time.
Pausing sharing with `stop_sharing` stops new fetches for that registration but keeps the set and the held bytes for offline use; a fetch already started may finish.
A fetch never records ownership: bytes that arrive after their CID was removed from the set are ordinary unowned cache bytes.

Requested-blob status is separate from Database synchronization.
A Database stays usable under its normal sync guarantees while wanted blobs are missing.
`blob_status(cids)` and `wanted_blob_status()` report whole-blob availability after verified local publication, without rehashing stored bytes; byte reads verify their results.
Membership and each CID's availability are separate observations, not a simultaneous snapshot. A successful wait does not pin the bytes or prevent eviction.
An absent backing file for a recorded blob is an error rather than `Available` or `Pending`.
`Pending` carries the most recent recorded unsuccessful fetch round's `BlobFetchAttempt`, if any.
`fetch_wanted_blobs()` runs one round now, and does nothing while the registration is paused; it skips, rather than waits for, a CID another round is already fetching.
`wait_for_blobs(cids)` polls local status for the fixed set it was given, with backoff from 200 ms to 5 s.
It does not occupy the daemon connection with a network fetch round; automatic fetching runs independently.
Changing the wanted set later does not change what the wait observes, and cancelling it releases nothing.
