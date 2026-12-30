# Local Service and Peer Sync

**Proposed.** A notes app edits a Database on a laptop while a second device joins over a slow connection. The connection drops halfway through. Can the app keep committing? When the device reconnects, which Entries must it fetch, and when can it open the Database?

Both callers need a stable view of history. The app needs it for the lifetime of a Transaction. The device needs it across many requests, possibly across a restart. Making both chase the latest tips would let a concurrent edit change the basis of a write or move the finish line of a join. Sharing a `Snapshot` solves the naming problem. It doesn't give either caller access or tell the receiver what to trust.

## What runs today

The [regular Unix service](../internal/service.md) lets the app use ordinary Database and Store operations. The daemon owns the backend, verification and sync. The socket client unlocks its Account keys locally. For a single process, an embedded Instance avoids the socket round trips.

In either case, suppose the app starts a Transaction at Verified main tips `A`. It reads a note, edits it and signs a new Entry `B`. Store reads and parent selection use the [same main Snapshot](../user_guide/transactions.md#snapshot-and-store-parent-selection). If another writer commits in the meantime, the app may create a branch. It doesn't silently base `B` on a version of the note it never read.

The **opt-in v1 socket** replaces the regular socket protocol. It offers authenticated Capture only: a caller with a database key and Read can obtain a Verified cut, not the note, a login or a write path. A separate opt-in starts existing HTTP [Synchronization](synchronization.md) on the **same Instance**. That listener can accept incoming Entries even though the socket is read-only. This mode starts neither Iroh nor a general State service. See the [service guide](../user_guide/service.md#opt-in-read-only-v1-endpoint) for configuration.

Starting a listener doesn't enable sync for a Database. The daemon test `daemon_read_v1_capture_and_restart` pulls the captured cut over HTTP while another Capture succeeds. It also shows that the same key can capture a local-only Database but cannot pull it. Conversely, enabling sync doesn't grant a peer Read. [Bootstrap and Access Control](bootstrap.md) describes existing grants, approval and explicit retry.

### What the implementation experiments establish

- **Cold Capture tests.** On a freshly reopened SQLite backend, even writes to an unrelated Store in the same Database can exhaust the Entry or byte budget with unchanged settings. The large `cold_capture` cases are ignored by default. They measure the limitation, not a fix.
- **Internal history producer.** `serve_main_history` pins a current Verified cut and emits parents before children. It requires direct sync policy, unchanged genesis settings and direct or public Read. It trades a second read for retaining IDs and heights instead of queued payloads. Discovery itself can hit a limit. A partial result isn't success, and no peer protocol dispatches to this producer.
- **SQLite test fixture.** `join_transfer_private_restart_isolates_siblings_and_reclaims_quota` closes and reopens storage with separate private attempts. It checks isolation from ordinary reads, watches and Account tracking, and recovery of space after cleanup. This is neither production admission nor a crash-safety guarantee.

## Proposed service boundary

Expose whole operation families on one local Unix socket: **Database** for working with data, **Sync** for replication and **Credentials** for local login material. Keep signing keys with the caller. Expose **Sync only** to network peers. A peer should be able to request authorized history without opening a local Account session or enrolling for ongoing replication. It shouldn't gain a remote Database or Credentials interface in return.

Exposure answers which requests a listener accepts. Each request still needs authorization for its target. In particular, a delegation uses the Identity cut adopted by the target Database, not the Identity's latest tips or a cut suggested by the caller. A later grant or revocation there doesn't change the adopted cut. Needing another Database's history to check a proof doesn't by itself authorize reading it.

The following are shared meanings across local work and replication, **not six available RPCs**:

- **Capture** identifies a cut by Database, Snapshot and read scope. **ReadStore** computes the named Store at that cut. **Watch** notifies the app of newer cuts without changing an open Transaction.
- **History** supplies authorized Entries for a cut. **Submit** presents signed Entries for local validation. **Status** distinguishes what the receiving Instance has verified from what it merely holds. A sender's verdict cannot replace [local verification](verification.md).

## Proposed rollout and acceptance checks

1. **Keep local work bounded.** Compare cold Capture with the embedded Verified result as unrelated history grows. Use the relevant settings and adopted Identity frontiers rather than scanning every payload. Check both grants and denials. Raising the caps only moves the failure to a larger Database.
2. **Join a fixed cut.** Start the second device at `A`. Bound work and bytes per step, let a slow receiver pause the producer and retain progress privately. Interrupt the transfer while the laptop reads and commits `B`. Check that local work completes without waiting for the peer, that no partial join appears in reads or watches, and that restart continues from retained work rather than repeating the same bounded prefix.
3. **Publish, then activate.** Verify ancestry, signatures and causal authority locally before publishing the joined cut. Interrupt again after publication but before recording the Account's reference and key mapping. Retry activation without downloading history again. Restart, log in and reopen with the selected signer; an unrelated key must not substitute for it. Possessing all the bytes is not proof of verification, and publication alone is not a successful Account join.
4. **Catch up after divergence.** Suppose the second device commits `C` from `A` before learning of `B`. Its pull should fetch only missing history for `B`, not replay `A` or discard `C`. Check that both branches are readable together. Sending `C` back requires a separately authorized exchange. Deny that direction and confirm the pull still works.
5. **Change defaults last.** Exercise the interrupted join and divergent exchange over HTTP and Iroh, across supported backends, with matching daemon, SDK and application versions. Reopen pre-upgrade history without rewriting Entries. Version incompatible protocols, test explicit rejection of unsupported versions and coordinate [upgrades](../index.md#upgrading-eidetica). Never silently retry on an older protocol.

The storage representation for resumable work and publication remains open. The SQLite fixture tests what must stay private, not which format to adopt. Blob transfer can follow separately; joining existing Entry history must not depend on it.
