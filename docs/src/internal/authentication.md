# Authentication

Entry signatures and causal settings determine whether an entry is authorized.
The [authentication design](../design/authentication.md#delegated-database-references)
is the canonical explanation of delegated floors, trust boundaries and examples.
The [verification model](../design/verification.md) owns status and visibility;
the [CLI guide](../user_guide/cli.md#db-reset-local-verification-offline-trust-reset)
owns the offline reset and dependency-first recovery procedure.

## Signing algorithms

Ed25519 is the default. Applications can [opt in to ML-DSA-44](../user_guide/account_credentials.md#choose-a-signing-algorithm).
The resolved, historically authorized public key selects the verifier. A malformed key, unsupported tag or invalid signature is not retried with another algorithm.
Both algorithms sign the same canonical DAG-CBOR preimage: the Entry with only its signature removed, including the original signer hint.
The v0 field layout is unchanged. `sig.sig` holds standard padded base64 of the raw signature.

ML-DSA-44 uses pure FIPS 204 with an empty context and fresh OS randomness for signing.
Its concrete public key is `ml-dsa-44:` followed by standard padded base64 of the 1312-byte FIPS public key.
The tagged private encoding contains seed-only PKCS#8 DER, not a bare seed or an expanded private key.
The raw signature is 2420 bytes. In a 602-byte Ed25519-signed example, switching the concrete signer to ML-DSA-44 added 1711 bytes to the hint and 3141 bytes to the encoded signature.

## Authentication States

| State                   | `_settings.auth`                       | Unsigned entry                      | Signed entry                                   |
| ----------------------- | -------------------------------------- | ----------------------------------- | ---------------------------------------------- |
| Unauthenticated history | Missing or empty                       | Accepted by the low-level validator | No authority, except genuine genesis bootstrap |
| Authenticated history   | Keys, delegations or global permission | Rejected                            | Signature and permission checks required       |
| Corrupt or deleted auth | Wrong type or tombstone                | Rejected                            | Rejected                                       |

The public `Database::create` and `Transaction::commit` paths require a signing key;
unauthenticated is a native validation state, not a public write mode.
Unsigned validation still checks signature shape and whether Auth is configured.
The surrounding verification path still checks DAG structure and settings pins.
A non-genesis write cannot use newly staged settings to authorize itself.
Transactions prevent auth corruption before storage; remote verification also
rejects corrupt historical auth.

## Explicit genesis flow

`Database::create` delegates to `create_with_init`; both accept an actual `DatabaseKey` (or a direct `PrivateKey`) and a settings `Doc`.
The constructor inserts default signer `Admin(0)` only when `auth` is absent, not when it is explicitly empty, malformed or tombstoned.
It otherwise stages the caller's Auth unchanged, pins name-only hints to the actual signer's public key without changing its path, and creates one ordinary genesis transaction.
Its initialization callback can populate application stores but cannot open system stores.

`Transaction::commit` recognizes genuine genesis and validates against that staged Auth.
Historical/remote verification reconstructs genesis Auth from its own settings, while every subsequent entry derives its pre-write settings frontier from its main parents.
The shared `AuthValidator` treats delegation-only settings as configured authentication, rejects unsigned entries, checks the selected signature/active Admin permission, and runs `DerivedFloors` proof validation.
All configured delegation pointers need complete locally Verified ancestry even when a direct key signs a mixed-Auth genesis.
Delegated claims additionally resolve through the explicit path, with the ordinary pointer/floor/bounds checks.

The initial Auth is not a mutation of an existing owner's authority: the Auth-delta comparison sees that same initial state, but still rejects malformed grants.
Consequently an authorized `Admin(20)` can establish a stronger owner `Admin(0)` grant at genesis without gaining it personally.
Later settings writes compare old and new grants against causal pre-write authority, so the same signer cannot remove or weaken that owner or self-promote.
No wrapper-specific exemption, post-genesis self-authorization path or changed `PermissionBounds` semantics is involved.

Connected clients sign the same entry and submit it for daemon-owned verification; a submission is acknowledged only when Verified.
After creation, possession registration and a per-database `RemoteBackend` retain the actual signer and selected identity for reads, rather than rebinding to the connection's login or a direct fallback.
The existing client-only delegated `current_permission` resolver still needs a local engine; connected historical-signature queries separately gate Read access to every proof database using their acting identity.
These query limitations do not replace or bypass the daemon's native commit validator.

Missing or Unverified proof leaves raw ingest Unverified and makes creation fail/unresolved; empty, foreign or Failed proof is invalid.
Creation does not fetch missing proof, enroll trust in an unseen root or change already-Verified history.
See the [user examples and failure outcomes](../user_guide/authentication_guide.md#creating-with-explicit-authority) and [design contract](../design/authentication.md#explicit-genesis-authority).

## Permission and Key Resolution

| Permission | Settings/keys | Write | Read | Priority                          |
| ---------- | ------------- | ----- | ---- | --------------------------------- |
| Admin      | Yes           | Yes   | Yes  | Lower number has higher privilege |
| Write      | No            | Yes   | Yes  | Lower number has higher privilege |
| Read       | No            | No    | Yes  | None                              |

`SettingsStore` writes direct grants under `_settings.auth.keys.<pubkey>` and the
separate wildcard grant under `_settings.auth.global`. A name is optional metadata;
a name-only hint can yield several candidates. The validator checks both signature
and permission against the same active candidate. A direct global hint selects the
global grant explicitly and supplies the actual verifying key.
Delegations live in `_settings.auth.delegations`, indexed by database root ID.
An Entry's `SigKey::Delegation` supplies an ordered list of roots and claimed tips;
its final hint resolves a concrete key, not the wildcard. The resolver combines the
path's bounds before clamping the member's permission. See the
[typed settings and signed path examples](../user_guide/authentication_guide.md#key-names-and-storage).
Priority authorizes administrative actions; it does not change Doc merge ordering.
A settings write is valid only if the signer's effective permission is at least the
old and new permission of every key, delegation (by bounds) or global grant whose
value the entry's `_settings` delta changes relative to the pre-write auth state;
malformed resulting grants are rejected regardless of signer privilege. A settings entry
must inherit its main-tree height for `_settings`, so its delta replays after that
pre-write state.

## Historical signatures versus live access

Entry validation resolves delegation at the signed snapshots, subject to the
configured and inherited causal floors. Later membership removal or downgrade
does not by itself change that historical signature predicate.

Live service access, `Database::current_permission`, and `Database::can_access`
instead use current accepted authority at every path step.
The target's current accepted declarations and bounds apply, even on a diagnostic
`allow_unverified` handle or while verification uses raw history internally.
Claimed tips remain bounded hints; they cannot select older authority or trigger
identity fetching. The
resolver reads the retained Verified frontier and proves its complete ancestry
before folding settings at that immutable boundary. It does not recursively
verify delegated databases while the caller holds a verification lock.

A public wildcard Read grant exposes identity metadata, not delegated membership.
An active Read member can still be promoted by `PermissionBounds.min`.
Independent direct target grants remain valid. A supplied identity may name a
bounded nested path. Peer sync's pubkey-only check remains single-hop and uses
the effective Identity frontier recorded by the delegating database at its
[Verified serving cut](sync.md#historical-read-bounds), rather than the
Identity's latest locally visible head.

This is observer-local authorization. A peer that has not accepted a removal can
still use older state. There is no globally latest-state guarantee, wall-clock
revocation bound during partitions, or new concurrent branch-validity policy.
The `live_delegation` tests cover retained local and service identities,
reductions, bounds, path tampering and unaccepted Identity state. Sync tests
cover adoption and disclosure at current and historical target cuts.

## Validation Seams

- `database/validation.rs` and `database/mod.rs`: prove named Store parents are
  in the same Store/database and main-only ancestry, check strict effective
  heights, derive and match the exact causal pre-write `_settings` pin and
  settings-write parents. Ordinary Store parents select consumption, not an
  exact frontier; omitted tips remain visible. Retain undecidable Entries.
- `transaction/mod.rs`: fixed main-parent settings/subtree reads and metadata;
  genuine-genesis-only staged-auth bootstrap; shared signature validator.
- `auth/validation/floors.rs`: join Verified parent projections, derive effective
  resulting settings, preserve separate direct/nested root observations, prove
  complete delegated ancestry, and rebuild cold derived state.
- `auth/validation/permissions.rs`: operation checks and the auth-change priority
  requirement (`required_auth_change_permission`) applied by the shared validator.
- `auth/validation/delegation.rs`: declaration lookup at historical snapshots,
  coverage of configured/inherited floors, bounds and key resolution.
- `service/server.rs`: store submitted entries Unverified and verify server-side;
  clients cannot assert a verification label. Historical signature queries also
  run the native validator server-side, gated by the handle's acting identity
  and Read permission on the target and claimed delegated trees.
- `backend/database/{in_memory/storage,sql/verified}.rs`: atomic same-tree parent
  guards, status/Verified-tip publication, cascading demotion and conservative
  ancestry repair. These do not rerun signature or delegation validation; see
  the [backend contract](../design/verification.md#backend-same-tree-ancestor-closure).
- `backend/database/{in_memory,sql}/traversal.rs`: anchored store boundaries;
  SQL reads both current tip sets in one statement, InMemory uses its lock.

A projection can be published after authentication succeeds but before the Entry
is stored/promoted. Consumers must still check the parent's local status before
using it. Unsupported derived-state storage rebuilds from Entries; cache I/O
failure is not an empty state. No recursive cross-tree verification belongs in
these seams while a per-tree verification lock is held.

## Invariant-to-Regression Map

Names below are runnable test filters, not a test-count target.
`floor_tests` refers to `crates/lib/src/auth/validation/floor_tests.rs`;
`validation::tests` to its sibling `tests.rs`. Integration paths are relative to
`crates/lib/tests/it/`.

| Invariant                                                                                                                                                        | Regressions                                                                                                                                                                                                                                                                                                                                                                                                                            |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Explicit direct/mixed/delegation-only genesis retains the actual signer and no creator bypass; lower-priority genesis cannot mutate its stronger owner afterward | `explicit_direct_genesis_preserves_stronger_owner`, `explicit_delegation_only_uses_actual_lower_priority_signer`, `explicit_mixed_genesis_has_no_direct_creator_bypass`, `raw_direct_and_mixed_genesis_protect_owner_after_bootstrap`, `raw_delegation_only_descendants_and_owner_mutations` (`auth/genesis.rs`, including connected instances)                                                                                        |
| Delegation-only Auth requires signatures; unavailable proof is not permission; explicit invalid Auth never falls back to default authority                       | `raw_delegation_only_genesis_requires_signature`, `raw_delegation_only_genesis_accepts_verified_signer`, `raw_genesis_missing_unverified_and_foreign_proof_is_not_authority`, `explicit_mixed_genesis_requires_verified_owner_pointer_even_for_direct_signer`, `explicit_auth_never_falls_back_on_unauthorized_or_invalid_configuration`, `explicit_delegation_rejects_wrong_key_path_revocation_and_write_bounds` (`auth/genesis.rs`) |
| Settings mutations cannot remove stronger authority or grant more than the signer holds, including raw replacement/deletion and malformed fragments              | `lower_priority_admin_cannot_revoke_higher_admin`, `admin_cannot_promote_itself_or_grant_stronger_authority`, `raw_settings_deltas_cannot_remove_higher_admin`, `malformed_auth_state_is_rejected_even_for_top_admin`, `permitted_admin_changes_still_commit`, `remote_verification_rejects_priority_violations` (`auth/priority_enforcement.rs`)                                                                                      |
| Settings replay follows causal height; delegated signers use clamped priority; unrelated live heads do not change historical verdicts                            | `remote_verification_rejects_settings_height_override`, `remote_delegated_admin_is_checked_at_its_clamped_priority`, `priority_uses_causal_parents_not_unrelated_live_heads` (`auth/priority_enforcement.rs`); `test_delegated_admin_respects_priority` (`auth/delegated_trees.rs`)                                                                                                                                                    |
| Equal/old causal snapshots remain valid; observed reductions cannot regress                                                                                      | `floor_allows_equal_snapshot`, `floor_allows_stale_snapshot_when_ancestry_is_older`, `floor_blocks_removed_member_below_acknowledged_removal` (`floor_tests`)                                                                                                                                                                                                                                                                          |
| Join every parent, including incomparable snapshots and observations carried through other signers                                                               | `floor_joins_all_parents_over_incomparable_frontiers`, `floor_carries_through_direct_key_intermediate`, `floor_carries_through_other_identity_intermediate`, `floor_is_keyed_by_tree_not_signer` (`floor_tests`)                                                                                                                                                                                                                       |
| Direct Admin rewind allowed; descendants retain floors; same-entry delegated pointer write covers new pointer                                                    | `pointer_add_delegated_tree_allows_admin_rewind`, `pointer_raw_settings_write_allows_admin_rewind`, `pointer_advance_raises_committed_floor_for_descendants`, `same_entry_delegated_pointer_write_must_cover_new_pointer` (`floor_tests`)                                                                                                                                                                                              |
| Effective removal resets direct floors, not a losing delta; merged absence clears active-parent observations                                                     | `pointer_effective_removal_resets_floor`, `losing_removal_does_not_clear_active_branch_floor`, `merged_absence_clears_even_an_active_branch_claim`, `delegated_removal_cannot_evade_inherited_revocation` (`floor_tests`)                                                                                                                                                                                                              |
| All path roots are tracked; overlapping direct removal cannot erase nested observations                                                                          | `floor_applies_to_every_step_of_a_nested_path`, `nested_floor_survives_first_hop_removal_and_readd`, `overlapping_direct_and_nested_root_removal_keeps_nested_floor` (`floor_tests`)                                                                                                                                                                                                                                                   |
| Empty/foreign tips invalid; Verified tip alone is not complete proof; unsettled ancestry can recover                                                             | `nested_empty_configured_pointer_is_invalid`, `floor_check_still_rejects_wrong_tree_tips`, `delegated_present_unverified_tip_is_retryable`, `delegated_verified_tip_requires_every_ancestor_verified` (`floor_tests`); missing-root/tip/intermediate rejection-and-retry tests in `database/tests.rs`                                                                                                                                  |
| Bounds apply before path/tip amplification                                                                                                                       | `test_delegation_path_length_capped`, `test_delegation_tips_count_capped` (`validation::tests`)                                                                                                                                                                                                                                                                                                                                        |
| Cache miss cannot erase a floor; published state is not a status promotion                                                                                       | `verified_parent_cache_miss_rebuilds_floor`, `published_projection_cannot_promote_unverified_parent` (`floor_tests`)                                                                                                                                                                                                                                                                                                                   |
| Main-parent frontier matches signed pre-write pin and settings subtree parents; revocation does not reject old siblings                                          | `settings_parent_frontier_omission_and_extraneous_edge_fail_remote`, `non_settings_pin_cannot_promote_unsigned_child`, `revoked_signer_cannot_pin_old_settings_below_revocation`, `missing_main_ancestor_defers_forged_pin_decision_until_retry` (`floor_tests`)                                                                                                                                                                       |
| Local historical pin agrees with later verification; bootstrap is genesis-only                                                                                   | `test_historical_transaction_pins_main_parent_settings` (`database/settings_metadata.rs`); `test_non_genesis_first_auth_cannot_authorize_its_signer_locally`, `test_genesis_first_auth_survives_reverification`, `test_local_historical_commit_rejects_unverified_parent_without_storage` (`database/tests.rs`)                                                                                                                        |
| Fixed boundary survives concurrent writes/grants                                                                                                                 | `fixed_parent_subtree_read_ignores_concurrent_live_write`, `fixed_parent_auth_settings_read_ignores_concurrent_grant` (`transaction/tests.rs`); `fixed_parent_store_snapshot_ignores_concurrent_live_write`, `current_tips_query_returns_its_own_snapshot_after_concurrent_write` (SQL traversal tests). These use forced interleavings, not timing sleeps                                                                             |
| Historical backend traversal rejects partial/foreign ancestry; empty store name denotes main tree                                                                | `historical_store_snapshot_rejects_missing_or_foreign_ancestry`, `historical_tree_tip_store_returns_boundary_tips` (`backend/subtree_operations.rs`); `test_backend_get_tree_from_tips_rejects_missing_intermediate`, `test_backend_get_tree_from_tips_rejects_foreign_ancestor` (`backend/tree_operations.rs`)                                                                                                                        |
| Service retains undecidable entries; proven regressions fail; nonempty NotFound is not EMPTY                                                                     | `test_submit_missing_delegated_history_stays_retryable_and_invisible`, `test_submit_delegated_snapshot_regression_is_failed`, `remote_snapshot_at_preserves_missing_boundary_error` (`service.rs`)                                                                                                                                                                                                                                     |
| Offline reset retains Entries, clears terminal labels/caches, and dependency-first retry rebuilds usable data                                                    | `explicit_reset_keeps_entries_and_forgets_both_terminal_statuses`, `sqlite_reset_failure_rolls_back_cache_and_status_then_retries` (`backend/verification.rs`); `test_delegated_entry_synced_unverified_then_verified` (`auth/delegated_trees.rs`, including reset/rebuild)                                                                                                                                                            |
| Signed wire/IDs unchanged, including nested paths; Snapshot remains Vec-compatible                                                                               | `test_dagcbor_wire_format_is_pinned`, `test_delegated_dagcbor_wire_format_is_pinned` (`entry/tests.rs`); `serializes_as_bare_id_array` (`snapshot.rs`)                                                                                                                                                                                                                                                                                 |

Floor unit tests use InMemory.
Backend conformance tests and the delegated reset/rebuild receiver run on the
local InMemory/SQLite/Postgres matrix; the latter uses InMemory when the service
matrix is selected because verification is server-local.
`service.rs` separately exercises the real Unix-socket boundary.
Do not interpret a service matrix count as every raw backend test running over RPC.

For iteration, select these filters with `cargo nextest run --all-features -E
'...'` inside the Nix dev shell.
The completion gate is `nix develop -c nix run .#fix` followed by
`nix develop -c just nix full`, including all backend matrices and integration VMs.
A green suite is evidence for these invariants, not a proof of arbitrary security
properties.

## Delegated database acquisition

Verification reports delegated roots whose complete ancestry is missing or not
locally Verified. Sync records durable parent-to-dependency edges, acquires required
historical snapshots from the same peer, verifies dependencies before retrying their parents,
and bounds the walk to ten delegation steps with per-run deduplication.
Empty exchanges also verify already-present Unverified dependencies. Waiting
parents retry as proofs advance, including finite historical proofs across replica
cycles; a no-progress cycle remains retryable, never implicitly authorized.
Dependencies inherit all parent policies unless explicitly tracked directly,
including an explicit disabled policy. Acquisition does not change causal floors,
removal/reset rules or local trust.
