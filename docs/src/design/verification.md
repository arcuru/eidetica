# Verification Model

**Implemented:** bounded delegated dependency acquisition, local entry status, causal authorization, ancestor-closed
promotion, retained Verified tips, cascading demotion and conservative repair.
**Not implemented:** retroactive branch invalidation or peer-attested `Trusted`
status.

This is the canonical contract for local verification status and visibility.
The [authentication design](authentication.md#causal-snapshot-validation) defines
signature, permission and delegation validity. Verification status records the
local outcome of applying those rules; it is not part of an immutable Entry or
an assertion accepted from its author.

## The three states

| Status       | Meaning on this node                                                                                                             |
| ------------ | -------------------------------------------------------------------------------------------------------------------------------- |
| `Unverified` | New or undecidable: not checked yet, or main/settings/delegated proof is missing or not yet locally `Verified`.                  |
| `Verified`   | Accepted by the local validator against causal pre-write settings, with locally `Verified` main ancestry.                        |
| `Failed`     | Definitively rejected: for example, an invalid signature, insufficient authority, a forged causal pin or a `Failed` main parent. |

`Unverified` is retryable, not a weaker acceptance. It can remain unsettled
indefinitely without the required dependencies and another verification attempt.
`Failed` is terminal during ordinary operation; repeated receipt or verification
does not clear it. An explicit offline trust reset is the exception.

### State transitions

| Operation                             | Transition and boundary                                                                                                       |
| ------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------- |
| Ingest a new Entry                    | Store `Unverified`, regardless of source.                                                                                     |
| Ingest an already-held Entry          | No change to content, status or retained Verified tips.                                                                       |
| Local validation succeeds             | `Unverified` → `Verified`, subject to the backend's atomic parent guard.                                                      |
| Local validation cannot decide        | Remain `Unverified`; retry after dependencies arrive or verify.                                                               |
| Local validation definitively rejects | `Unverified` → `Failed`.                                                                                                      |
| Privileged local demotion             | `Verified` → `Unverified` or `Failed`; dependent `Verified` descendants become `Unverified` atomically with the new frontier. |
| Conservative repair                   | Only inconsistent `Verified` entries become `Unverified`; no promotion and no clearing `Failed`.                              |
| Offline trust reset                   | All labels, including `Failed`, become `Unverified`; all retained Verified tips and disposable Store state are cleared.       |

Assigning the same status is a no-op. Ordinary `Database::verify()` skips settled
`Verified` and `Failed` boundaries: it is not a rule-upgrade revalidation pass.
A descendant demoted to `Unverified` after a parent fails is not immediately
labelled `Failed` by backend maintenance. A later validator pass can make that
rejection once it examines the descendant.

## Trust boundaries and responsibilities

### Callers, peers and service clients

A **new** Entry enters storage as `Unverified`. The wire carries no verification
label, and neither a sync peer nor a service client can invoke status promotion,
repair or trust reset. Re-receiving an Entry cannot overwrite this node's prior
decision. Authenticating a peer or a service session does not authenticate every
Entry it submits.

A local `Transaction::commit()` validates before storage, then stores the Entry
through the Unverified-only ingest path and promotes it locally. On the service
wire, `SubmitSignedEntry` stores `Unverified` and invokes the **server's**
verification pass. The call returns `EntryValidationFailed` if the Entry is
not `Verified` after that pass. A rejected or undecidable Entry can remain
stored without appearing in default reads.

Privileged `BackendImpl` status methods are a trusted, local validator/maintenance
surface, not an alternative public authorization API. They enforce ancestry but
do not independently prove a signer's authority. Code with direct backend access
can read stored Entries regardless of status. Verification is not a storage
confidentiality boundary; read/session permissions and encryption remain separate.

### Validator: signatures, settings and delegation

The signed `settings_tips` metadata must equal the complete canonical `_settings`
frontier derived from the Entry's **main parents**, excluding settings written by
that Entry. A signature protects the pin's bytes; it does not make a writer's
choice of pin authoritative. A complete but stale or non-settings pin is invalid.
Only genuine genesis can bootstrap against its own initial settings.

Both local commits and remote verification use this pre-write authority, not the
live head or a non-genesis Entry's newly staged grants. The resulting post-entry
settings separately determine delegation-pointer floors and effective removal.
See the [causal authorization contract](authentication.md#causal-snapshot-validation)
and [settings metadata](settings_storage.md#entry-metadata).

For delegation, configured pointers and signed claims require correct tree
membership and complete, locally `Verified` ancestry at every required snapshot.
Claims must cover the configured pointer and inherited per-root floors; a
`Verified` tip alone is not sufficient proof. A published derived authorization
projection is not a status promotion and cannot substitute for this check.

Missing or present-but-`Unverified` proof leaves the dependent Entry `Unverified`.
A complete invalid proof produces `Failed`. Operational storage errors and uncertain cache outcomes
propagate rather than becoming a denial, an empty floor or an acceptance.

`Database::verify()` holds a per-tree lock, walks the Unverified region from raw
tips and processes it parents-before-children. Access-time verification is
suppressed within that pass. The validator neither fetches dependencies nor
recursively verifies another tree under the lock. Verify delegated dependencies
first, then retry their dependents. A `VerifyReport` counts entries considered
in that pass, not all stored failures; an empty report is not a health inventory.

Receiving dependency bytes does not necessarily settle them. Access/sync may
attempt verification, but the validator does not fetch dependencies or recursively
verify another tree under its lock. The sync acquisition walker fetches required
historical proof scopes from the same peer, locally verifies dependencies and retries waiting
parents outside those locks.
Historical serving uses locally Verified authorization and snapshot bounds, even after later delegation removal; it does not expand an older entitlement to a full current child replica.
Independent acquisition continues after a refusal, with original errors and partial verification reported through `SyncError::PartialSync`. Empty exchanges still verify present-but-Unverified
history. Offline callers can explicitly verify dependencies first, then retry
the dependent database.

### Store-parent frontiers

**Main links define causality; Store links define consumption.** An ordinary
Store contribution may consume any subset of that Store's contributions in its
main-parent ancestry. Observing a contribution through main links does not
require consuming it. Empty Store parents start an independent Store branch,
even if earlier contributions exist. Nonmaximal or redundant ancestor parents
are also valid; there is no ordinary-Store exact-frontier equality requirement.

Named Store parents must still belong to the same database, contain the same
Store and be reachable through **main links alone**. A Store link cannot prove
its own causal membership. A same-database sibling outside that cut, a wrong-Store
target or a foreign-database reference is invalid. Each actual Store-parent edge
must also satisfy the [effective-height rule](#height-monotonicity).

For a selected accepted main-ancestry cut, the **Store frontier** is the Store
contributions not named as a Store parent by another contribution in that cut.
It is not the subset occurring at the main frontier. For example:

```text
Main:       A(X) -> B(X) -> C(X) -> D(X)
X parents:  A.X: []
            B.X: [A.X]
            C.X: [A.X]
            D.X: [B.X, C.X]
```

A, B and C all verify. At main snapshot `{C}`, the X frontier is `{B.X, C.X}`:
C observes B but does not consume B.X. Reads merge both branches, retaining both
contributions under the Store's CRDT rules. Only D's explicit Store join replaces
both tips with `{D.X}`. An intermediate Entry that does not touch X does not
consume either tip. Concurrent main branches follow the same Store-edge rule.
Normal transactions discover all Store tips at their selected main boundary;
that authoring default is not an acceptance restriction on received Entries.

**`_settings` is deliberately stricter.** A settings write must consume exactly
its main parents' complete causal `_settings` frontier, and every Entry's signed
`settings_tips` pin must identify that pre-write frontier. Omitting ordinary
Store tips is valid; omitting authority context is not. Snapshot comparisons for
settings are set comparisons, not list-order comparisons. The genesis exception
and historical signature, permission and delegation rules remain unchanged.

Local commits and received Entries use the same validation before acceptance.
Missing or Unverified main ancestry remains retryable, never proof of membership
or non-membership. Conclusive invalid evidence takes precedence over incomplete
proof. Once the main cut is complete, an outside Store reference is invalid even
if its bytes have not arrived. Raw storage still retains rejected and undecidable
Entries. Verification is whole-Entry: every Store contribution in a Verified
Entry is accepted; there is no contribution-local status, sparse verification,
automatic dependency fetching or recovery/splicing policy.

#### Why ordinary Store links are independent

Requiring a write to consume every observed Store tip would make a complete view
of that Store a prerequisite for writing to it. Independent links remove that
requirement from the Store graph. A goal for future selective sync is to let an
explicitly authorized client sync `_settings` and the Stores it reads, then append
to a separate, large log Store without downloading all its prior contents. Such
an append would not claim to replace unseen log tips. The client would still need
the required causal and authority evidence; see the
[selective sync design direction](synchronization.md#selective-sync-design-direction).

The same separation leaves room for Stores or their CRDTs to define which prior
contributions a write needs and how to validate it. It does not give them
independent verification status today, or let Store rules bypass database
authorization.

### Height monotonicity

Before promotion, the verifier requires the main-tree height to be strictly
greater than each locally `Verified` main parent's height. Equal or decreasing
heights produce `Failed`, as does a `Failed` parent; missing or `Unverified`
parents otherwise leave the Entry retryable. Heights need not equal
`max(parent heights) + 1`: timestamp heights and gaps remain valid.

Every Store-parent edge also requires strict growth of the **effective Store
height**: an explicit Store height when present, otherwise the main-tree height.
A valid main height cannot hide an equal or decreasing Store height. Independent
Store heights are compared with that Store's parents, not unrelated main parents;
positive gaps remain valid. Verification does not mandate a particular strategy
or an exact `max + 1` calculation.

Authoring follows the configured [height strategy](height_strategy.md). Returning
a Store to inheritance with `set_height_strategy(None)` includes its prior
effective parent heights in the main height calculation. Incremental then takes
`max(relevant parent heights) + 1`, so a previous Timestamp override can cause a
main-height gap rather than a height regression.

Height-based consumers such as `Database::ids_added` retain their best-effort
behavior for raw, unsettled history. Neither these height checks nor Store-parent
membership and settings-frontier checks automatically recheck existing `Verified` history. Use the
[offline trust reset](#explicit-trust-reset-on-verification-rule-upgrades) and
dependency-first re-verification before relying on the new rules for previously
accepted history; a format migration or closure repair is not that revalidation.

### Backend: same-tree ancestor closure

Promotion requires every direct main parent to exist in the Entry's canonical
storage tree and already be `Verified`. A root's tree ID is its own ID; a
non-root's is its declared root ID. An Entry's own ID does not create another
verification namespace in which that non-root can masquerade as a root.

The parent check, label update and retained-tip publication share one backend
serialization boundary. A missing, foreign or unsettled parent rejects promotion
without changing labels or tips. There is no provisional `Verified` label
waiting for its parent. Checking direct parents suffices inductively because
supported promotion and demotion maintain closure. It does **not** replace
signature, causal-settings or delegated-proof validation.

## Prefix-closed reads: the Verified frontier

For one tree, let `V` be the accepted set: entries labelled `Verified` whose
parents are all in `V`. The **Verified frontier** is the entries in `V` that
have no child in `V`. An unverified root therefore has an empty frontier. A
frontier can include an interior Entry of the raw DAG when its children are
not accepted.

The raw frontier instead contains entries with no held child in that tree,
regardless of verification status. Raw and Verified frontiers can differ even
when every Entry byte is present. Ingest and verification are separate events.

Concrete InMemory and SQL backends retain **only the Verified tips**, not a
second membership set for the entire accepted history. Authoritative per-entry
labels establish interior membership. Promotion removes direct parents from the
retained tips and inserts the child; forks retain multiple tips and a verified
main join replaces them. This operation does not scan accepted history. Store
frontiers are derived separately from explicit Store edges within that accepted
main cut; a main join alone does not consume an ordinary Store branch.

### Non-Failed storage frontier

`BackendImpl::non_failed_snapshot(tree)` supplies a separate retained frontier:
present `Unverified` or `Verified` vertices with no same-tree non-Failed direct
child. Rejecting a leaf restores surviving parents when their last non-Failed
child disappears. Children arriving before their parents are accounted for, and
foreign-tree references cannot consume another tree's tips.

This selection is not ancestor closure or a historical materialization filter:
a selected Unverified vertex can still refer to Failed or missing ancestry.
Raw structural tips and immutable Snapshot identity do not change. The storage
capability is separate from the Database read and notification selection below.

InMemory retains tips plus direct non-Failed child counts, including references
to missing parents. SQL retains tips and uses indexed direct edges. Put and
failure publication share the storage mutation lock/transaction; normal frontier
maintenance adds no history walk. InMemory's existing raw-tip recomputation is
unchanged, so this does not claim that its entire put path is scan-free.
Migration, explicit repair and offline reset can reconstruct this local index;
ordinary current-format reads and reopen never do.

### Default reads and `.allow_unverified()`

A local `Database::snapshot()` normally returns the retained Verified frontier.
When raw and Verified tips agree, it performs retained lookups without a history
walk or per-entry status probes. If a raw tip is unsettled, access can attempt
best-effort verification before selecting the read boundary. A read is therefore
not a promise that no validation work occurs; only the settled path is scan-free.

`.allow_unverified()` selects the retained non-Failed frontier instead.
If a tip fails, its surviving non-Failed parents can become selected tips;
rejection does not simply drop the raw tip and leave an empty view.
This is a diagnostic/partial-data view, not proof of an accepted prefix.
It does not recursively prune Failed or missing ancestry from immutable history. Low-level Entry retrieval also
retains rejected data. No status deletes immutable bytes.

A remote service handle's `snapshot()` returns the server-selected frontier
for that handle's scope; the client does not run local status machinery. Service operations
that carry a `ReadScope`, such as transaction context and Store-entry queries,
let the server select the requested scope. Calling `.allow_unverified()` is
not a wire-level status override. See [service read scope](../internal/service.md#read-scope).

This is the **disclosure model**: retain the DAG, project locally accepted
history by default. Freshly synced or bootstrapped data can be absent from
default reads until local verification succeeds. Retrying undecidable Entries
improves availability; it is not permission to expose them as Verified.

### Writes inherit the selected boundary, not weaker validation

Transaction parents come from the caller's selected snapshot (or an explicit
historical boundary). A default writer can extend the Verified frontier while
an unsettled raw branch exists, creating a fork around that branch rather than
silently incorporating it. Its settings pin is derived from those exact parents.

An opt-in transaction can **select** Unverified parents, but a signed local
commit rejects them before storage, even if a derived projection for them was
previously published. The backend parent guard also prevents promotion if a
parent loses Verified status before publication. Selecting a raw boundary does
not grant a successful commit against unsettled ancestry. Remote ingest can
retain such a child as `Unverified`; it cannot promote it until the proof settles.

## Atomic publication, demotion and repair

| Backend    | Serialization boundary for status and Verified tips                                                                                                  |
| ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| InMemory   | One write lock; compute a repair plan before mutating live maps.                                                                                     |
| SQLite     | One writer transaction acquired with `BEGIN IMMEDIATE`; failures roll back labels and tips together.                                                 |
| PostgreSQL | One transaction with a schema-and-tree-scoped advisory transaction lock, acquired before mutable eligibility checks; released on commit or rollback. |

These guarantees apply to each status mutation or tree repair, not to an entire
multi-entry verification pass. Readers can observe progress between promotions,
but not half-published label/tip state from one mutation. Raw ingest is separate
and may be visible before promotion.

Demotion of a Verified Entry recomputes closure for the affected tree and changes
its dependent Verified region to `Unverified`. Other accepted forks remain.
There is no cross-tree cascade through delegation references. Demotion and repair
may load the entire affected tree temporarily; the retained state still scales
with frontier width, not history size.

`BackendImpl::repair_verification(tree)` reconstructs closure from immutable main
ancestry and current labels, not stored heights or retained tips. Missing/foreign
parents exclude their dependent region. Malformed Entries, cycles or storage
errors abort without partial publication. Repair preserves `Failed`, never
promotes, and does not rerun cryptographic authorization. Repeating it is
idempotent. Entries and Store-state records are unchanged.

The default custom-backend `verified_snapshot` is a read-only history-based
reconstruction oracle, not the concrete backends' retained fast path or a label
repair. Custom backends must implement atomic repair explicitly; the default
repair method returns unsupported instead of attempting non-atomic mutation.

The offline [repair command](../user_guide/cli.md#db-repair-verification-offline-conservative-repair)
backs this local maintenance surface. It is different from both verification and
[trust reset](#explicit-trust-reset-on-verification-rule-upgrades).

### Existing snapshots and events

A previously acquired Snapshot, transaction boundary or resolved historical
Store view may keep its old boundary after demotion. This change does not revoke
already-acquired readers or retroactively invalidate cached historical state.
Acquire a new default boundary to observe the repaired frontier; offline trust
reset requires stopping all readers as well as writers.

`Database::on_write` delivers the initial selected Snapshot, then changes to
that handle's selected frontier. Default and opt-in registrations remain
distinct, even on one tree. Verification promotion can change the default
frontier without a raw-tip change; failure can change the opt-in frontier.
Unchanged selected frontiers produce no event. Pending updates coalesce
latest-wins, with initial delivery always ordered first.
Application work runs outside tree locks and is asynchronous to commits.
Callers own processing checkpoints; these are not previous/latest brackets,
removal streams or acknowledgments. Historical Snapshot identity is unchanged.

Sync does not use these application cursors. It owns per-peer/database queueing
checkpoints over the retained Verified frontier. Bootstrap, incremental responses
and periodic pulls select Verified tips; outgoing enumeration excludes other
statuses, and explicit sends and retries recheck local acceptance before transport
submission. The receiver still validates every received Entry independently.

## Worked examples

- **Fork and join.** Start with Verified `R`. Ingest siblings `A` and `B`, then
  verify only `A`. Raw tips are `{A, B}`, Verified tips `{A}`. A join `J` with
  parents `{A, B}` cannot promote while `B` is Unverified; rejection changes
  nothing. After `B` verifies, tips are `{A, B}`; promoting valid `J` yields
  `{J}`. Demoting `A` demotes Verified `J` to Unverified and leaves Verified
  tips `{B}`, not `{R, B}`: `R` still has the accepted child `B`. The retained
  frontier records maximal accepted entries, not every surviving ancestor.
- **Missing parent.** A received child `C` names an absent parent `P` in tree
  `R`. It stays Unverified. Receiving `P` alone is insufficient: verify `P`
  and its ancestry first, then retry `C`. Conservative repair would demote an
  old inconsistent Verified `C`, not guess its signature validity or fetch `P`.
- **Revocation.** Writer `K` is authorized at `R`. A valid sibling write from
  `R` remains historically valid even if another branch later removes `K`.
  A descendant whose parents include that removal cannot evade it by signing
  an older settings pin. This is causal enforcement, not retroactive revocation.

## Authority reduction (revocation) — the known gap

**Causal reductions are enforced; retroactive branch invalidation is not.** A
later grant cannot authorize an invalid historical Entry. Conversely, holding a
newer revocation elsewhere does not invalidate a valid pre-revocation sibling.
Delegated claims cannot regress below configured pointers or inherited per-root
floors. An Admin can intentionally rewind a pointer; retained observations still
constrain descendants until effective direct removal. The
[causal examples](authentication.md#causal-snapshot-validation) explain the joins
and removal rules.

A policy that rejects historical branches containing a now-revoked signer's
writes would be a separate predicate. It needs decisions about concurrency,
partial sync and orphaned legitimate history. It is not implemented or specified
here. Today's `Verified` is neither live-head freshness nor immediate revocation
across a partition. `Admin(priority)` authorizes settings changes; it does not
replace Doc's deterministic conflict resolution.

## Persistence, restart and forward migration

SQL `schema_version` and InMemory JSON `_v` are **independent internal integer
format revision counters**. SQL uses `10` and InMemory uses `5`; they are not release
versions, SemVer or a stability scale. A format change requiring migration
advances the relevant counter and supplies an explicit supported forward path.
Do not renumber existing data or infer a migration merely from integer ordering.
The current supported matrix is:

| Stored format                                             | Open/load behavior                                                                                                        |
| --------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| Fresh SQL database (no version row)                       | Initialize schema `10`. This does not repair populated unversioned databases.                                             |
| Mainline SQL `0`                                          | Conservatively repair Verified state and build the non-Failed frontier; rebuild raw tips.                                 |
| SQL `2`                                                   | Backfill cache accounting, add empty native account storage, build the non-Failed frontier and rebuild raw tips.          |
| SQL `3`                                                   | Add empty native account storage, build the non-Failed frontier and rebuild raw tips without cache backfill.              |
| Mainline SQL `4`                                          | Build the non-Failed frontier and rebuild raw tips; preserve local accounts, cache accounting and trust state.            |
| SQL `5`                                                   | Rebuild raw main and Store tips, then backfill verified index ancestry.                                                   |
| SQL `6`                                                   | Backfill verified index ancestry without changing trust decisions.                                                        |
| SQL `7`                                                   | Backfill Verified Store tips without changing trust decisions.                                                            |
| SQL `8`                                                   | Refuse the incompatible experimental scoped verification layout.                                                          |
| SQL `9`                                                   | Add empty scoped storage; preserve persisted frontiers and index ancestry without repair or backfill.                     |
| SQL `10`                                                  | Use persisted frontiers, index ancestry and scoped state without history repair or backfill.                              |
| SQL `1`, or any SQL database containing `verified_prefix` | Refuse the unsupported prefix-tracking candidate before schema initialization.                                            |
| SQL above `10`, or below `0`                              | Refuse: newer schema or unknown migration path.                                                                           |
| InMemory absent `_v` or explicit `_v: 0`                  | Reconstruct both frontiers, conservatively demoting inconsistent Verified regions. Next save writes `5`.                  |
| InMemory `_v: 2`                                          | Reconstruct only the non-Failed frontier and child counts; next save writes `5` with empty local-account storage.         |
| Mainline InMemory `_v: 3`                                 | Reconstruct only the non-Failed frontier and child counts; preserve local accounts and trust state. Next save writes `5`. |
| InMemory `_v: 4`                                          | Use persisted labels, frontiers, child counts and local accounts without history repair. Next save writes `5`.            |
| InMemory `_v: 5`                                          | Use persisted labels, frontiers, child counts, local accounts and scoped state without history repair.                    |
| InMemory other `_v`                                       | Refuse; includes experimental `1` and future versions. Invalid encodings also fail deserialization.                       |

All supported SQL upgrades advance to v10 and initialize empty scoped storage.
An upgrade from v9 does not rebuild Verified Store tips or the other retained
indexes. InMemory loads older supported files with empty scoped state.
SQL migration preserves immutable Entry bytes, parent/subtree records and instance
metadata/secrets. The v6 upgrade rebuilds raw tips from the existing relationships,
counting only children in the owning tree. This runs once at backend open, in the
schema transaction, not on the observation path. It adds no tables or indexes and
does not change trust decisions or Verified tips; only the v0 upgrade repairs those.
Native local-account records survive upgrades, cache clearing and trust reset.

SQL upgrades from supported formats before v7 derive `verified_index_parents` once from immutable
main edges. InMemory rebuilds this index on load. Each Verified Entry records the
first ancestor with an `_index` payload on each main path, not the Store parents.
Promotion maintains these links atomically with verification. A lookup checks the
owning tree and current status; the links contain no decoded Type or config data.
The divergent experimental SQL `4` and JSON `3` non-Failed formats are not
supported mainline upgrade sources.
Exclusive startup may reclaim disposable retired/abandoned cache rows. Failed decisions remain Failed. Failure rolls back
the migration; version refusal is not a wholly read-only open, since ownership
bookkeeping and SQLite WAL setup can precede the schema check.

InMemory reconstruction builds a new backend before exposing it and does not
rewrite the source file. Entries, metadata/secrets and raw tips survive; legacy
CRDT cache bytes are discarded and Store-state namespaces are not persisted by
this backend. A successful save writes a sibling temporary file and replaces the
snapshot by rename (atomic replacement on POSIX; see the
[backend guide](../user_guide/concepts/backends.md#inmemory) for limits). A failed
load cannot partially migrate the original file.

Current-format opens trust retained state; they do not silently repair a missing
frontier. Use explicit repair for inconsistent local ancestry, or reset for a
verification-rule upgrade. Neither command converts unsupported candidate formats.
Keep an offline backup and follow the
[unsupported-format recovery guidance](../user_guide/cli.md#storage-compatibility-and-older-candidate-data)
rather than editing markers or dropping tables to bypass refusal. Downgrading a
binary does not undo persisted migrations; restore a compatible backup instead.

The v9 upgrade enumerates the ancestor-closed Verified prefix and checks its
main frontier against persisted tips before publishing `verified_store_tips`.
A mismatch or incomplete Verified ancestry rolls back the upgrade. InMemory
reconstructs these disposable Store tips on load without a separate file-format
revision; if a retained cut cannot be certified, the shortcut is unavailable
rather than repairing existing labels or frontiers. Each participating Entry,
even one without a payload, consumes only its named Store parents. Demotion
rebuilds from surviving Verified Entries. The retained sets can grow as wide
as the history if writers never consume earlier tips.

A transaction can use these tips only when its entire nonempty main snapshot
matches the Verified frontier in the same backend view. Pending raw children
do not hide Verified Store tips. Historical cuts still use their own ancestry;
raw reads remain raw. This is not a proof of an arbitrary supplied snapshot,
and the observation API still requires matching raw and Verified frontiers.
See [scoped verification](#explicit-scoped-verification-of-local-history) for
additional conditions on indexed observations.

SQLite's history file uses schema v10 with native local accounts, the retained
non-Failed frontier, Verified Store tips and scoped state. Separating Derived
storage does not require an additional history schema revision. Old in-history
Derived rows may be reclaimed; all
Authoritative records and local credentials stay durable. The
unreleased history-identity candidate layout is refused, not treated as mainline
v4. For an offline reset, C is cleared before the H transaction resets labels and
retained frontiers. Failure may discard reconstructible cache state without
changing labels; successful reset cannot retain old C state. PostgreSQL keeps its
single-transaction behavior. No global freshness/lineage token is introduced.

## Explicit trust reset on verification-rule upgrades

Format migration is **not** authorization revalidation. When upgrading to new
verification rules, stop all users, back up the backend and run the offline
[`db reset-local-verification` command](../user_guide/cli.md#db-reset-local-verification-offline-trust-reset)
before trusting old decisions under the new rules. It clears old Verified and
Failed labels, Verified tips, derived and incomplete Store state, while keeping
immutable Entries and authoritative Store state. It rebuilds non-Failed tips with
every Entry now Unverified. It does not verify or fetch.

Then use the [dependency-first SDK procedure](../user_guide/cli.md#re-verification-after-reset-or-incomplete-proof),
inspect unresolved/rejected branches and acquire new read boundaries. There is
no automatic verification-rule version marker or startup reset. Clearing only
caches, repairing closure or advancing a format counter cannot substitute for
this operator-triggered trust reset.

## Deferred work

`Trusted` peer attestations remain an undesigned future possibility, not an
accepted fourth state or an alternate promotion route. Retroactive revocation,
automatic dependency acquisition/retry, incremental demotion and materialization
cache optimization are not implemented by this verification contract. None may
weaken local validation or silently reinterpret existing statuses.

## See also

- [Authentication](authentication.md) — signatures, causal settings and delegation.
- [Synchronization](synchronization.md#verification-on-receipt) — receipt and local verification.
- [Bootstrap & Access Control](bootstrap.md#verification-of-transferred-entries) — transferred Entries and genesis trust.
- [Internal authentication](../internal/authentication.md#invariant-to-regression-map) — implementation seams and regression filters.

## Explicit scoped verification of local history

`Database::verify_scoped` evaluates a supplied main-tree cut using whole Entries
already held by the local engine. The scoped result records shared historical
authority and Store contributions separately. Shared authority includes causal
Settings and System edges; an ordinary Store rejection does not erase a signed,
authorized Settings change or a valid sibling Store contribution. An ordinary
child that explicitly names a rejected Store parent is rejected in that Store;
no edge is substituted. Missing evidence is pending, not a rejection.

A `Named` selection checks the union of the named Store-parent closures. It
makes no discovery claim about independent Store branches at the same main
cut. `All` inventories the whole supplied main cut and reports rejected
contributions separately. Within either scope, only accepted children consume
Store tips. `snapshot_scoped` does not replace a rejected named endpoint with an
older tip. Typed reads use the same frozen cut and checked System registry, and
fold accepted Store history in the native Store order without reusing the legacy
materialization cache. A scoped transaction can author ordinary data at its
pinned Store endpoints and Settings cut; registry and Settings edits remain on
their separate transaction paths. Successful persistence of the Entry and its
scoped decisions is the commit boundary. A later subscriber frontier read error
is logged, not returned as a rejected scoped write. Legacy writes are unchanged.

A scoped watch delivers an initial report then coalesces changes, including
evidence transitions at a fixed main cut. Initial observation errors fail
registration. Later observation errors retry with bounded exponential backoff
even without another write. Callback failures are logged, not retried. Dropping
the handle cancels the worker and in-flight asynchronous callback work.
An accepted shared cut only needs publications from its own Tree and trust
generation changes. Unresolved or rejected contexts also listen for other
Trees because missing Entries and delegated evidence can change their reports.
Compare report revisions for equality to detect a changed observation, not to
infer order or freshness.

Legacy `verify`, default snapshots, `ReadScope::Verified`, and sync inventory
continue to describe the whole-Entry Verified prefix. They are not promotion
channels for scoped facts. Live authority can see locally accepted shared
Settings at each delegation hop. A mixed revocation excluded from the legacy
data prefix takes effect for live access once scoped verification accepts its
shared Settings change. It does not override a grant at an explicit historical
cut. A custom engine without scoped support uses legacy-only live permission
checks; explicit scoped calls on that engine return `Unsupported`, not a legacy
verdict. The connected service likewise does not expose scoped read or
verification operations.
No wire proof, evidence-only Entry, or sparse transport is added.

The scoped decisions and accepted shared tips persist locally (SQL schema v10,
InMemory file v5). Migration leaves that plane empty; the legacy labels are
preserved as legacy, not converted into scoped proof. A current SQL database
missing its trust-generation row is refused on open rather than reseeded.
Rebuild scoped decisions at the desired cut, checking any required source
authority before retry. A trust reset clears scoped proof state and invalidates
earlier scoped handles as well as legacy trust; immutable Entry bytes and
authoritative Store state are retained.
Previously checked shared tips become rebuild requirements, not proof: a live
check cannot fall back to an older grant while that newer evidence is unsettled.
A demotion or repair invalidates the affected Tree and Trees that transitively
used its scoped evidence, not independent Trees. The generation still fences
in-flight publications and old scoped handles across the engine. A full offline
reset invalidates all Trees and preserves outstanding requirements.

Shared acceptance is ancestor-closed. Publishing a rebuilt proof discharges
its exact requirement, including when rebuilding a descendant. Checking an
older prefix cannot discharge a later requirement. If a required revocation
is now provably invalid and can never be covered, live access can remain
unavailable indefinitely for that Tree and dependent authorization paths.

A scoped historical check never borrows legacy labels. Live permission checks
combine the accepted frontiers and use the strict Settings fold when shared
history is present. Shared acceptance counts even if a Store defect excluded
the Entry from the legacy prefix. A legacy Verified label can cover an Entry
with no scoped decision, but cannot override a pending or invalid shared proof.
This includes a checked genesis with no accepted shared tip. Conflicts deny
access rather than dropping a branch and reusing an older grant. Live checks
recheck both frontiers and any legacy-only proof after delegation, since a
pending decision need not change either frontier.

Indexed Store-tip observations require matching raw and Verified main tips
and no outstanding rebuild requirements on the target or any delegated source.
Once a Tree's genesis has a scoped decision, a successful observation also
requires its shared tips to match that cut. A newer legacy write can therefore
require another scoped pass before observation. The indexed path returns no
observation rather than walking ancestry to rule out a conflict. Trees without
a scoped genesis decision or rebuild requirements retain legacy live checks.
