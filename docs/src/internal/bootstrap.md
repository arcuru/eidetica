# Bootstrap

Access requests, approval and verified ticket transfer for keys joining existing databases.
The [manual Account walkthrough](../user_guide/linked_accounts.md#reuse-the-root-on-another-installation) uses bootstrap to authorize the new installation's Account key. This does not authorize the daemon's device key to replicate private data.

## Architecture

The sharing peer stores named requests and decisions in its `_sync` database. The signed grant lives in the target's Auth, not in `_sync`. If the requester already has sufficient authority, no new grant is needed. A recorded rejection still applies to that exact request.

## Request Flow

```text
Requester                Sharing peer                    Direct Admin
   |-- signed request ------->|                                 |
   |                          | check proof, sharing, Auth      |
   |<-- Pending (request_id) -| if grant needed                  |
   |                          |<-- list request for this root --|
   |                          |<-- signed Auth change ----------| approve
   |                          |<-- complete request ------------| after grant
   |                          |    (or record rejection instead of a grant)
   |-- explicit retry ------->|                                 |
   |<-- outcome and, if authorized, supplied history             |
   | verify history and requested permission locally            |
```

In the connected flow, the caller signs the request or Auth change and its daemon forwards or verifies it. The request-decision RPCs never sign a grant on behalf of a socket client. See [the Account walkthrough](../user_guide/linked_accounts.md#2-request-and-approve-account-access) for the caller-facing steps.

## Existing-Authority Auto-Approval

If the requesting key already has sufficient permission on the target database, approval is immediate without adding a new key. The check resolves authority through the same discovery path the rest of the auth layer uses (`Database::find_sigkeys`), so it recognizes:

- a **direct** key entry for the requesting pubkey,
- a **global `*`** grant, and
- authority reaching the database **only through a delegated database** — the requesting key is a member of a database this one delegates to.

When no existing authority satisfies the request under the locally resolved settings, it falls through to the manual approval workflow below.
This uses the native [authority resolution model](../design/verification.md); bootstrap does not add a separate conflict resolver or guarantee that a competing grant cannot restore access.

Permission hierarchy uses **lower numbers = higher priority**:

- Global `Write(10)` allows requests for `Read`, `Write(11)`, `Write(15)`
- Global `Write(10)` rejects requests for `Write(5)`, `Admin(*)`

### Delegation discovery is one hop deep

Discovery searches only the databases the target database delegates to **directly**. A key whose authority arrives through a chain — the target delegates to A, A delegates to B, and the key is held in B — is not found, and the request falls through to manual approval.

This is a limitation of _discovery_, not of delegation itself. Entry validation handles explicit paths within the [causal delegation and size limits](../design/authentication.md#implementation-status-snapshot-pinning-and-causal-floors). It verifies each named snapshot and applies permission bounds at each step. Ordinary bootstrap has no explicit path: the client presents its public key, so the server searches one level for sufficient authority.

Lifting the limit means either making discovery recursive or letting the client supply its delegation path in the request as a search hint. The latter is cheaper, and safe for the same reason the named path is safe during validation — every step is checked against the server's own settings and tips, so a hint can only fail to resolve, never grant.

## Transfer Acceptance

Ticket bootstrap advertises empty tips and is pull-only: it neither reveals the
requester's held frontier nor accepts an incremental response asking for send-back.
Empty tips do not grant access to a held database; the requesting key must still
have local `Read` permission before acquisition proceeds.

The shared response path checks the bootstrap envelope and root against the
requested database (or the incremental response's tree ID). Remote batch ingestion
checks **every supplied Entry's owning tree before the first write**, so a foreign
Entry cannot be filed under its own root through a misleading response envelope.
Storage errors propagate and stop ingestion; previously persisted entries remain
for retry, not rollback.

The shared exchange attempts to acquire [bounded delegated proof](sync.md#delegated-database-dependencies) from the same peer. The embedded path can sign these pulls with the requesting key; for a socket client the daemon uses its device key instead. The client's signature on the initial request cannot authorize a different pull.

Success requires every supplied Entry to be locally `Verified`, not merely counted
as stored or present in raw tips. Prefix-closed verification establishes ancestry
for those entries, but cannot detect a branch the peer omitted. A named permission
request also requires the requesting key's **current requested permission** before
the requester publishes the tree/peer relationship. Pending, rejected, and failed
transfers do not publish that relationship; the serving side likewise tracks it
only after a successful authorized response.
Repeated registration of an existing peer address or tree/peer relationship is a
no-op when the stored configuration already matches, rather than another equivalent
Entry in the configuration history.

## Manual Approval API

<!-- Code block ignored: Caller supplies a Sync handle, AccountSession, request ID and Admin key ID -->

```rust,ignore
// Query requests
let pending = sync.pending_bootstrap_requests().await?;
let approved = sync.approved_bootstrap_requests().await?;

// Approve or reject using an Admin key held by this AccountSession.
user.approve_bootstrap_request(&sync, request_id, &admin_key_id).await?;
// Alternatively:
user.reject_bootstrap_request(&sync, request_id, &admin_key_id).await?;
```

The lower-level `Sync::approve_bootstrap_request_with_key` and
`Sync::reject_bootstrap_request_with_key` methods take `&DatabaseKey` and also
require current Admin permission.
Creating a grant cannot exceed the approving key's permission and priority;
an `Admin(5)` key can grant `Admin(5)` or lower authority, but not `Admin(0)`.
If sufficient authority already exists, approval only records the decision without
creating another grant.

## Request Status

- **Pending**: Awaiting admin review
- **Approved**: Approval recorded after sufficient target authority is established
- **Rejected**: Request denied; rejection itself adds no grant and does not revoke an independently committed grant

A named-key request must prove possession of the requesting key before the server
looks up, creates, or reports its lifecycle state. Missing, invalid, or mismatched
proof is rejected without creating a request. Anonymous sync remains available for
public databases when no named-key access request is made.

Retries use the request identity `(tree, requesting key, requested permission)`.
A pending retry without sufficient current authority returns the existing request
ID; with sufficient authority it can complete despite a still-Pending decision record.
A rejected retry returns a typed terminal rejection with that same ID. A different permission is a distinct request.
Approved history does not block a new request after its grant is no longer live.
Proof validation for a pending retry does not consume its nonce; a response that
serves database entries does.

### Split approval and retry reconciliation

Approval writes the target database grant and the `_sync` decision in separate
commits; these are not a cross-database atomic transaction. If the grant succeeds
but the decision write fails, a pending request can already have sufficient access.
A request retry recognizes that live authority, and an approval retry can finalize
the decision without writing an equivalent grant. Repeating an approved decision
acknowledges its history rather than restoring access; repeating a rejected decision
is also a no-op after the Admin check. Rejection remains terminal for the named
request, even if a retry advertises nonempty tips or live authority later changes.

When current authority is insufficient, approval conservatively refuses to replay a
Pending row if signed settings history contains the requesting key (including its
removal), global grants, or delegations, or if the raw frontier differs from the
Verified frontier. An admin must make a fresh explicit settings grant before
finalizing. Global and delegation history can cause refusal even when it did not
grant this particular key. This prevents replay from silently restoring reduced,
revoked, removed, or uncertain authority; it is **not** a general solution for
resolving conflicting authority.

Requests are retained indefinitely for audit trail.

## Identity membership

Initial and Pending `register_identity` calls send an explicit membership request through the same signed ticket bootstrap path (empty tips, including on a requester with a replicated public root). They require an active direct key grant at least as strong as the requested permission, both on the peer and after the supplied history verifies locally. Ordinary join still recognizes global or delegated authority. The membership proof uses its own signature domain and binds permission including priority; ordinary proofs keep their existing bytes. A peer that does not understand the membership proof cannot validate it as an ordinary request. The lifecycle still distinguishes ordinary access and membership when deduplicating or storing a rejection.

A matching retry for a locally Active Identity does not use ticket bootstrap. The original enrollment tuple identifies the request, but local tracking uses the currently selected owned key after checking its verified direct membership. This repairs the key mapping without changing existing database preferences. If the database tracking row is missing, it is initialized with the saved enrollment settings.

Connected requests use `TicketBootstrap`, and the daemon runs the exchange; the client only supplies its possession proof. `AccessRequests` lists pending requests for one target after checking Admin with a proven session key. `FinishAccessRequest` takes that target and an exact request ID, requires the same Admin gate, verifies the already-signed grant for approval, and records only the decision. Rejection adds no grant. The target grant itself is a normal client-signed settings transaction; neither daemon operation signs on behalf of a user or needs their private key. The same AccountSession calls use local Sync when embedded.

Decision bookkeeping does not promise automatic resume. Retry with the original tuple after reconnect or restart. A pending request can complete if a sufficient independently signed grant exists, even before the decision record is finalized, as with ordinary bootstrap. A rejected request still rejects retries; an independent grant is not revoked by rejection. The new membership operations require supporting readers. Do not assume rollback to an older request manager preserves the distinction in stored `_sync` records; there is no live migration or reader rollout here.

Behavior tests: [`service_ticket_join.rs`](https://github.com/arcuru/eidetica/blob/main/crates/lib/tests/it/service_ticket_join.rs) runs the real ticket/HTTP peer flow with embedded clients and two Unix-connected clients, including a fresh key on an already-replicated public Identity. [`identity_tests.rs`](https://github.com/arcuru/eidetica/blob/main/crates/lib/tests/it/account/identity_tests.rs) covers actual signers, exact delegation roots, and local selection.

See `crates/lib/src/sync/bootstrap.rs`,
`crates/lib/src/sync/bootstrap_request_manager.rs`, and
`crates/lib/src/sync/handler.rs` for implementation.
