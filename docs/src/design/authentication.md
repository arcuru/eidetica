> ✅ **Status: Mostly Implemented**
>
> Core authentication is fully implemented: direct keys, delegated databases, permission clamping, and bootstrap protocol all have comprehensive test coverage.
>
> **Planned enhancements:** Overlay databases, advanced key statuses (Ignore/Banned), performance optimizations.

# Authentication Design

This document outlines the authentication and authorization scheme for Eidetica, a decentralized database built on Merkle-CRDT principles. The design emphasizes flexibility, security, and integration with the core CRDT system while maintaining distributed consistency.

## Table of Contents

- [Authentication Design](#authentication-design)
  - [Table of Contents](#table-of-contents)
  - [Overview](#overview)
  - [Authentication Modes and Bootstrap Behavior](#authentication-modes-and-bootstrap-behavior)
    - [Explicit Genesis Authority](#explicit-genesis-authority)
    - [Unsigned Mode (No Authentication)](#unsigned-mode-no-authentication)
    - [Signed Mode (Mandatory Authentication)](#signed-mode-mandatory-authentication)
    - [Future: Overlay Databases](#future-overlay-databases)
  - [Design Goals and Principles](#design-goals-and-principles)
    - [Primary Goals](#primary-goals)
    - [Non-Goals](#non-goals)
  - [System Architecture](#system-architecture)
    - [Authentication Data Location](#authentication-data-location)
    - [Permission Hierarchy](#permission-hierarchy)
  - [Authentication Framework](#authentication-framework)
    - [Key Structure](#key-structure)
    - [Direct Key Example](#direct-key-example)
    - [Entry Signing Format](#entry-signing-format)
  - [Key Management](#key-management)
    - [Key Lifecycle](#key-lifecycle)
    - [Key Status Semantics](#key-status-semantics)
    - [Priority System](#priority-system)
    - [Key Naming and Aliasing](#key-naming-and-aliasing)
  - [Delegation (Delegated Authentication)](#delegation-delegated-authentication)
    - [Concept and Benefits](#concept-and-benefits)
    - [Structure](#structure)
    - [Permission Clamping](#permission-clamping)
    - [Multi-Level References](#multi-level-references)
    - [Delegated Database References](#delegated-database-references)
      - [Committed Delegation Pointers](#committed-delegation-pointers)
      - [Causal Snapshot Validation](#causal-snapshot-validation)
      - [Incomplete Delegated Proof](#incomplete-delegated-proof)
      - [Local State and Snapshot Boundaries](#local-state-and-snapshot-boundaries)
    - [Key Revocation](#key-revocation)
  - [Conflict Resolution and Merging](#conflict-resolution-and-merging)
    - [Key Status Changes in Delegated Databases: Examples](#key-status-changes-in-delegated-databases-examples)
      - [Example 1: Basic Delegated Database Key Status Change](#example-1-basic-delegated-database-key-status-change)
      - [Example 2: Last Write Wins Conflict Resolution](#example-2-last-write-wins-conflict-resolution)
  - [Authorization Scenarios](#authorization-scenarios)
    - [Network Partition Recovery](#network-partition-recovery)
  - [Security Considerations](#security-considerations)
    - [Threat Model](#threat-model)
      - [Protected Against](#protected-against)
      - [Requires Manual Recovery](#requires-manual-recovery)
    - [Cryptographic Assumptions](#cryptographic-assumptions)
    - [Attack Vectors](#attack-vectors)
      - [Mitigated](#mitigated)
      - [Partial Mitigation](#partial-mitigation)
      - [Not Addressed](#not-addressed)
  - [Implementation Details](#implementation-details)
    - [Authentication Validation Process](#authentication-validation-process)
    - [Sync Permissions](#sync-permissions)
    - [CRDT Metadata Considerations](#crdt-metadata-considerations)
    - [Implementation Architecture](#implementation-architecture)
      - [Core Components](#core-components)
      - [Storage Format](#storage-format)
  - [Future Considerations](#future-considerations)
    - [Current Implementation Status](#current-implementation-status)
    - [Future Enhancements](#future-enhancements)
  - [References](#references)

## Overview

Eidetica's authentication scheme is designed to leverage the same CRDT and Merkle-DAG principles that power the core database while providing robust access control for distributed environments. Unlike traditional authentication systems, this design must handle authorization conflicts that can arise from network partitions and concurrent modifications to access control rules.

The public database API signs new history. The native validator also recognizes unauthenticated histories; that distinction is not a database creation option.

The authentication system is **not** implemented as a pure consumer of the database API but is tightly integrated with the core system. This integration enables efficient validation and conflict resolution during entry creation and database merging operations.

## Authentication Modes and Bootstrap Behavior

The entry validator distinguishes unauthenticated histories from histories with configured authentication.
`Database::create` validates a signing key against the genuine genesis Auth; a later signed settings write cannot bootstrap its own authority.

### Explicit Genesis Authority

Database creation accepts explicit initial Auth and an actual signer, including an exact `DatabaseKey` delegation identity.
Only omission of `auth` selects the convenience default of direct signer `Admin(0)`.
Explicit direct-only, delegation-only and mixed Auth are used without adding a creator key or elevating its permission.
Explicit empty, malformed or deleted Auth cannot obtain that default.
Every configured delegation pointer requires complete locally Verified proof, including when a direct key signs.
Delegation-only Auth is signed mode: unsigned genesis and descendants fail, while signatures must resolve active authority at the claimed snapshots under the existing bounds and causal rules.

Genesis establishes a new authority state, rather than changing an existing owner's grants.
An effective `Admin(20)` signer may therefore initialize explicit owner `Admin(0)` authority, directly or through a pre-existing owner-bearing delegation.
It must still sign with an actual authorized Admin key and supply valid proof; a Write-only key cannot initialize settings.
The ceiling `max Admin(0), min none` preserves `Admin(20)` rather than promoting it.
Subsequent entries validate against causal pre-write Auth and must outrank every old and new grant they change.
This permits lower-priority app initialization without letting that app revoke, replace, demote or bypass the stronger owner later.
New staged Auth never authorizes a non-genesis entry, even the first Auth update in an otherwise unauthenticated history.

The constructor and raw remote ingest share the native validator; Account/Identity wrappers do not supply this protection.
Missing/unverified proof is unresolved, not permission; foreign, empty or Failed proof is rejected.
No globally latest revocation rule, unseen-root trust enrollment, historical rewrite or live migration follows from these primitives.
Older validators lacking delegation-only detection must be upgraded before consuming such new histories; existing verification labels are not reset automatically.
See [runnable creation examples](../user_guide/authentication_guide.md#creating-with-explicit-authority), [internal flow and regression map](../internal/authentication.md#explicit-genesis-flow), and [Account integration status](accounts.md#explicit-genesis-authority).

### Unsigned Mode (No Authentication)

At the native validation boundary, missing or empty Auth in an unauthenticated history allows an unsigned Entry.
An unsigned Entry has no signature and no signing-key hint. A hint without a signature, or a signature without a hint, is malformed.
The validator checks the Entry's authentication shape and whether Auth is configured before accepting it without a signature check.
The [DAG and settings-frontier checks](verification.md#store-parent-frontiers) still apply; this is not a no-validation mode.
A first non-genesis Settings write with empty pre-write Auth uses unsigned mode, but must prove its resulting delegation pointers just like a signed write.
The validator needs a local engine for unsigned Settings writes. Missing source history leaves verification pending; a proven foreign pointer fails the Entry.
There is no public unsigned `Database::create` or `Transaction::commit` workflow.

### Signed Mode (Mandatory Authentication)

Direct keys, delegations or an active global grant configure authentication.
An unsigned Entry then fails validation. A signed Entry needs an active signer whose effective permission covers the write.
The settings come from the Entry's causal boundary, not the verifier's latest view; genuine genesis is the exception described above.
Malformed or deleted Auth is rejected, not treated as an unauthenticated history.
Removing or corrupting Auth is not a supported way to switch an existing authenticated database to unsigned transactions.
See the [validation seams](../internal/authentication.md#validation-seams) for the distinction between authentication, DAG checks and backend promotion.

### Future: Overlay Databases

An overlay would represent data that can be computed again from other databases.
This is future work, not a way to create unsigned databases through the current API.

## Design Goals and Principles

### Primary Goals

1. **Causal Authorization**: Validate signed writes using the authorization available at the Entry's causal boundary
2. **Distributed Consistency**: Authentication rules must merge deterministically across network partitions
3. **Cryptographic Security**: Signatures are verified using the algorithm of the resolved public key
4. **Hierarchical Access Control**: Support admin, read/write, and read-only permission levels
5. **Delegation**: Support snapshot-pinned delegation to other databases without granting admin privileges; sync acquires and locally verifies required dependencies
6. **Auditability**: All authentication changes are tracked in the immutable DAG history

### Non-Goals

- **Perfect Security**: Admin key compromise requires manual intervention
- **Real-time Revocation**: Key revocation is eventually consistent, not immediate

## System Architecture

### Authentication Data Location

Authentication configuration is stored in the special `_settings` store under the `auth` key. This placement ensures that:

- Authentication rules are included in `_settings`, which contains all the data necessary to validate the database and add new Entries
- Access control changes are tracked in the immutable history
- Settings can be validated against the current entry being created

The `_settings` store uses the `crate::crdt::Doc` type, which is a hierarchical CRDT that resolves conflicts using Last-Write-Wins (LWW) semantics. The ordering for LWW is determined deterministically by the DAG design (see CRDT documentation for details).

**Clarification**: Throughout this document, when we refer to `Doc`, this is the hierarchical CRDT document type supporting nested structures. The `_settings` store specifically uses `Doc` to enable complex authentication configurations including nested policy documents and key management.

### Permission Hierarchy

Eidetica implements a three-tier permission model:

| Permission Level | Modify `_settings` | Add/Remove Keys | Change Permissions | Read Data | Write Data | Public Database Access |
| ---------------- | ------------------ | --------------- | ------------------ | --------- | ---------- | ---------------------- |
| **Admin**        | ✓                  | ✓               | ✓                  | ✓         | ✓          | ✓                      |
| **Write**        | ✗                  | ✗               | ✗                  | ✓         | ✓          | ✓                      |
| **Read**         | ✗                  | ✗               | ✗                  | ✓         | ✗          | ✓                      |

## Authentication Framework

### Key Structure

`AuthKey` contains optional `name` metadata, a `Permission`, and a `KeyStatus` (`Active` or `Revoked`).
The public key is the index of a direct record, not a field in `AuthKey`.

### Direct Key Example

`SettingsStore::set_auth_key` writes an `AuthKey` to `_settings.auth.keys.<pubkey>`.
`SettingsStore::set_global_auth_key` writes a separate `AuthKey` to `_settings.auth.global`.
The wildcard `*` labels that global grant in displays; it is not a key in `auth.keys`.
For a concrete settings Doc projection, see [Adding Users](../user_guide/authentication_guide.md#adding-users).

### Entry Signing Format

An Entry stores its `AuthInfo` under `sig` in the serialized form. Its signature is the nested `sig` string, and `key` is a `SigKey`.
`SigKey` uses Serde's external tags: `Direct` contains `hint`; `Delegation` contains `path` and `hint`.
The signing identity selects a grant and a concrete verifying key, not the private key itself.
The base64-encoded signature covers the canonical Entry with only the signature removed. See [signing algorithms](../internal/authentication.md#signing-algorithms) for encodings and verifier selection.
See the [key lookup rules](#key-naming-and-aliasing) and the [serialized delegation example](../user_guide/authentication_guide.md#multi-level-delegation).

## Key Management

### Key Lifecycle

The current implementation supports two key statuses:

```mermaid
stateDiagram-v2
    [*] --> Active: Key Added
    Active --> Revoked: Revoke Key
    Revoked --> Active: Reactivate Key

    note right of Active : Can create new entries
    note right of Revoked : Historical entries preserved, cannot create new entries
```

### Key Status Semantics

1. **Active**: Key can create new entries and all historical entries remain valid
2. **Revoked**: Key cannot create new entries. Historical entries remain valid and their content is preserved during merges

**Key Behavioral Details**:

- Entries created before revocation remain valid to preserve history integrity
- An Admin can transition a key back to Active state from Revoked status
- Revoked status prevents new entries but preserves existing content in merges

### Priority System

Priority is integrated into the permission levels for Admin and Write permissions:

- **Admin(priority)**: Can modify settings and manage keys with equal or lower priority
- **Write(priority)**: Can write data but not modify settings
- **Read**: No priority, read-only access

Priority values are u32 integers where lower values indicate higher priority:

- Priority `0`: Highest priority, typically the initial admin key
- Higher numbers = lower priority
- Keys can only modify other keys with equal or lower priority (equal or higher number)

Entry validation enforces this for every `_settings` write, on both local commit and remote verification.
The validator applies the entry's `_settings` delta to its causal pre-write auth state and compares the two.
Each grant whose stored value changes — added, removed, revoked, renamed, replaced, or dropped by a whole-map or tombstone write — requires the signer's effective permission to be at least both the grant's old and new permission.
Delegations count at their permission bounds and the global `*` grant at its permission.
Malformed resulting grants (for example a lone `permissions` field) and malformed auth containers are rejected, including writes signed by `Admin(0)`.
A settings entry must inherit its main-tree height for `_settings`; settings replay orders by that height, so a different explicit height is rejected rather than allowed to replay the delta outside its causal position.
So a signer can neither weaken or remove a stronger grant nor create one above its own level; delegated signers are judged at their clamped permission.
Genesis is unchanged: it validates against its own settings, so it has no prior grants to compare.
Regression coverage: `crates/lib/tests/it/auth/priority_enforcement.rs` (local raw/typed writes, positive controls, remote ingest) and `test_delegated_admin_respects_priority` in `crates/lib/tests/it/auth/delegated_trees.rs`.

**Important**: Priority **only** affects administrative operations (key management). It does **not** influence CRDT merge conflict resolution, which uses Last Write Wins semantics based on the DAG structure.

### Key Naming and Aliasing

Names are labels on key records, not independent grants. Several public keys may share a label.
`AuthSettings::find_keys_by_name` returns all matches sorted by public key; the order is not a signer choice.

- A direct `pubkey` hint selects that exact record in `auth.keys`.
- A name-only hint searches the record labels. Validation considers active candidates and checks the signature and permission against the same concrete key.
- A direct global hint (`is_global: true`) selects `auth.global` and carries the actual signer's `pubkey` for verification. This is an explicit identity, not the result of a failed direct hint lookup.
- A delegated hint is resolved in the final database in the path and cannot select the global grant.

Discovery is separate from hint resolution: `Database::find_sigkeys` can return both an active direct grant and an active global grant for the same public key, sorted with other usable candidates by permission.

## Delegation (Delegated Authentication)

**Status**: Mostly implemented and functional. Known gaps remain.

### Concept and Benefits

Delegation allows any database to be referenced as a source of authentication keys for another database. This enables flexible authentication patterns where databases can delegate authentication to other databases without granting administrative privileges on the delegating database. Key benefits include:

- **Flexible Delegation**: Any database can delegate authentication to any other database
- **Account Autonomy**: Users can manage their own personal databases with keys they control
- **Cross-Project Authentication**: Share authentication across multiple projects or databases
- **Granular Permissions**: Set both minimum and maximum permission bounds for delegated keys

Delegated databases are normal databases, and their authentication settings are used with permission clamping applied.

**Important**: Any database can be used as a delegated database - there's no special "authentication database" type. This means:

- A project's main database can delegate to a user's personal database
- Multiple projects can delegate to the same shared authentication database
- Databases can form delegation networks where databases delegate to each other
- The delegated database doesn't need to know it's being used for delegation

### Structure

Declarations are stored under `_settings.auth.delegations.<root-ID>`, not under a key name or email alias.
`SettingsStore::add_delegated_tree` writes a `DelegatedTreeRef` containing permission bounds and a `TreeReference` (`root`, `tips`).
The settings Doc represents the tips as numerically keyed fields; use the typed API rather than constructing raw Doc encodings.
The referenced database maintains its own `_settings.auth.keys`, indexed by public key, and may itself contain delegation declarations.
See the [user-guide example](../user_guide/authentication_guide.md#basic-delegation-setup).

### Permission Clamping

Permissions from delegated databases are clamped using `permission_bounds` on each `DelegatedTreeRef`:

- **max** (required): The maximum permission level that keys from the delegated database can have
  - Must be <= the permissions of the key adding the delegated database reference
- **min** (optional): The minimum permission level for keys from the delegated database
  - If not specified, there is no minimum bound
  - If specified, keys with lower permissions are raised to this level

The effective priority is derived from the **effective permission returned after clamping**. If the delegated key's permission already lies within the `min`/`max` bounds its original priority value is preserved; when a permission is clamped to a bound the bound's priority value becomes the effective priority:

For example, with `max: Write(10)` and no minimum, `Admin(5)` and `Write(8)` are capped at `Write(10)`; `Write(20)` and `Read` are unchanged.

**Clamping Rules**:

- Effective permission = clamp(delegated_tree_permission, min, max)
  - If delegated database permission > max, it's lowered to max
  - If min is specified and delegated database permission < min, it's raised to min
  - If min is not specified, no minimum bound is applied
- The max bound must be <= permissions of the key that added the delegated database reference
- Effective priority = priority embedded in the **effective permission** produced by clamping. This is either the delegated key's priority (when already inside the bounds) or the priority that comes from the `min`/`max` bound that performed the clamp.
- For a chain, combine the lowest `max` and the highest specified `min`, then clamp the final member's permission. If the combined `min` exceeds `max`, only the ceiling applies.
- Note: There is no "none" permission level - absence of permissions means no access

### Multi-Level References

The `SigKey::Delegation` path is a flat, ordered array of `(tree, tips)` steps.
Each step finds a declaration by root ID in the preceding database's historical Auth and selects a nonempty claimed snapshot in the next database.
Only the final hint looks up a concrete public key or name; a wildcard is not a delegated member.
The [two-hop signed write](../user_guide/authentication_guide.md#multi-level-delegation) serializes the actual Entry's `SigKey` after commit.

### Delegated Database References

This section is the canonical contract for causal delegated authorization.
The [implementation and regression map](../internal/authentication.md#invariant-to-regression-map) identifies the checks that enforce it.

#### Committed Delegation Pointers

A declaration in `_settings.auth.delegations` identifies a delegated database by its root Entry ID and configures a snapshot in `DelegatedTreeRef.tree.tips`.
A signature supplies a separate **claimed snapshot** at each step of its delegation path.
A snapshot is a canonical set of tip IDs, not a root identity, an authorization verdict, or evidence of the latest state.
A claim **covers** a floor when every floor tip is an ancestor of at least one claimed tip; equality is allowed.
Two incomparable branch tips must both be covered, not compared by height or selected by LWW.

The primary database incorporates only its own first-hop configured pointers into its derived state.
At deeper steps the resolver reads each declaration from the preceding delegated database's claimed historical settings and requires coverage of that declaration's pointer.
The delegated databases also enforce their own causal rules when their entries are verified.

#### Causal Snapshot Validation

For an entry `E`, validation follows these boundaries. The exact-frontier rules
below apply to `_settings`, not to ordinary Store consumption. An ordinary Store
may omit an observed tip or start an independent branch; its named parents still
require same-Store/database membership, main-only containment and strict effective
height growth. None of that permits omitting pre-write authority from a signed
settings pin. See [Store-parent frontiers](verification.md#store-parent-frontiers).

1. **Pre-write authority.** Derive the complete canonical `_settings` frontier from `E`'s main parents and require its signed `settings_tips` metadata to equal that frontier. A signer cannot choose an older settings pin to evade a revocation already in its parents. Only a genuine genesis entry may authorize itself with its own initial settings.
2. **Resulting settings.** A settings write must consume exactly its main parents' `_settings` frontier as its signed subtree parents. Fold the actual settings DAG, including `E`'s delta, to determine effective declarations after the entry. This post-entry state is not its pre-write signature pin and is never read from an unrelated live head.
3. **Parent join.** Load the authorization state of every locally `Verified` immediate main parent. Union their per-root frontiers, including observations carried through direct-key signatures or signatures through other identities.
4. **Pointer transition.** On a settings write, add each resulting configured pointer to the retained direct floor. A direct-key Admin may set any valid pointer, including an older one, without covering the inherited floor; this does not erase retained observations. Effective absence of a first-hop declaration clears that root's direct component in the resulting projection, but its inherited observations still constrain the removing entry's own signature.
5. **Claims and proof.** At every signature step, the claim must cover both its declaration's pointer and the primary entry's inherited floor for that root. Every configured pointer and claimed snapshot requires correct tree membership and complete locally `Verified` delegated ancestry, not merely a `Verified` tip. Empty snapshots are invalid.
6. **Signature and permissions.** Resolve keys at the claimed snapshots, apply permission bounds at each step, then check the signature and operation. A validated claim replaces the inherited component it covers; incomparable observations are retained when parents join.

The projection separates **direct** and **nested** observations even when both refer to the same root.
Removal resets only the direct component.
Nested observations survive first-hop removal and re-addition; clearing them would discard observations made through another still-active route.
A delegated settings signer must also cover a new first-hop pointer written on that same entry.
It cannot use its settings write to relax its own pre-write permissions or erase the inherited floor that authorizes that write.
In particular, removing a declaration cannot let a revoked delegated Admin sign against an older snapshot; an authorized removal resets the direct floor only for descendants.

**Merge example:** branches of a primary database claim identity snapshots `iA` and `iB`, both descending from `i0` but incomparable.
Each sibling is valid against its own parents.
A merge descendant must claim `{iA, iB}` or a later identity snapshot covering both.
Selecting the pointer that wins the settings merge does not discard the losing branch's observed floor.

**Rewind and removal example:** a primary entry has observed `i1`; a direct-key Admin rewinds its configured pointer to `i0`.
That Admin write is allowed, but a descendant delegated claim at `i0` still fails because `i1` remains inherited.
An effective removal followed by re-addition at `i0` starts a fresh direct floor.
If a removal delta loses to a concurrent active settings write, it is not a reset.
Conversely, if the merged resulting settings remove the declaration, the direct floor is cleared even when another parent had observed `i1`.
This is an explicit recovery exception to monotonic floors, not a change to Doc conflict resolution.

**Nested example:** primary database `P` signs through `M` to identity `I`, observing `m1` and `i1`.
A later direct-key signature still carries both observations.
Removing and re-adding `P -> M` resets the direct `M` component, but does not reset nested `I`.
A subsequent path through `M` cannot claim `i0` below `i1`.
If `P` also delegates directly to `I`, removing that direct declaration likewise cannot erase the nested `I` observation.
This limits recovery by removal: an Admin cannot use it to discard every nested floor.

#### Incomplete Delegated Proof

| Condition                                                                                                                                                              | Decision                                                                                  |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| Missing main/settings/delegated ancestry, or delegated ancestry present but `Unverified`                                                                               | Retryable; retain the remote entry as `Unverified`, outside default reads                 |
| Complete but forged causal pin, foreign-tree tip/parent, empty claim/pointer, proven regression, `Failed` delegated ancestor, bad signature or insufficient permission | Definitive rejection; remote verification marks `Failed`                                  |
| Backend I/O, database or cache failure                                                                                                                                 | Propagate the operational error; do not convert it to permission denial or an empty floor |

`DelegatedTreeUnsynced` names the delegated root and known dependency IDs.
Despite the field name `missing`, those IDs can be present locally but not yet `Verified`.
Local commits with undecidable proof return an error without storing a new entry.
Remote ingest retains the immutable entry for retry; receiving bytes is not proof of authorization.
Neither an immediate parent's label nor a published projection can independently promote a child.

Verification holds a per-tree lock and suppresses access-time verification during the pass.
The resolver must not recursively verify another database under that lock: nested dependencies could acquire locks in the opposite order or re-enter verification.
Sync performs dependency acquisition and dependency-first retries outside those locks, using the reported roots and local verification progress.
Validation itself neither fetches nor recursively verifies other databases.
Offline callers can explicitly verify dependencies first and then retry the dependent database.
See the supported [reset and re-verification procedure](../user_guide/cli.md#db-reset-local-verification-offline-trust-reset).

#### Local State and Snapshot Boundaries

Authorization frontiers are disposable, Entry-ID-keyed derived state, not signed fields.
A cache miss for a `Verified` parent rebuilds from its `Verified` ancestry, never an empty default for a non-root entry.
Partial builds are not published; a cached value is usable only after checking its source entry's local status.
The signed Entry/AuthInfo encoding and IDs are unchanged.

Local transaction settings reads, subtree-parent selection and the signed pre-write pin use the same fixed main-parent boundary, including historical transactions.
SQL's current-boundary optimization reads main and store tips in one statement snapshot; InMemory holds its inner lock.
Historical traversal rejects missing and foreign ancestors.
The service preserves a nonempty incomplete-boundary error rather than returning an empty snapshot; only the empty pre-genesis boundary has the empty result.
These rules prevent a concurrent grant from entering validation while the signature pins older settings.
A connected client's local build is not a verdict: the service verifies the submitted entry on its own node.

Raw current-tip caches are **not** completeness proofs: they index ingested entries, including unsettled ones.
Their correctness for authorized reads/writes assumes immutable DAG data and validator-owned, prefix-closed verification labels.
Complete main-ancestry and delegated-proof checks run independently before supported signed promotion.
Manually promoting entries through low-level backend APIs, changing stored DAG data out of band, or retaining legacy labels can violate this precondition.
Do not use a raw cached frontier to certify arbitrary incomplete or corrupt history.

**Upgrade risk:** before trusting data checked under older authorization rules, operators must reset all local verification labels, including `Failed`, and all derived caches, then reverify immutable Entries.
There is no automatic migration or verification-version marker.
Skipping the reset may trust old `Verified` labels; clearing only the cache is not a substitute.
The [CLI procedure](../user_guide/cli.md#db-reset-local-verification-offline-trust-reset) is operator-managed and offline.

#### Implementation Status: Snapshot Pinning and Causal Floors

The validation path implements these rules with at most 10 signature-path steps and 64 claimed tips per step; configured pointers checked during settings transitions have the same tip cap.
These limits bound signature fan-out, not total historical traversal cost.
Snapshot floors do not promise live-head freshness, immediate revocation across partitions, or retroactive invalidation of valid old siblings.
The [verification model](verification.md#authority-reduction-revocation--the-known-gap) distinguishes causal revocation from the unimplemented retroactive branch policy.

### Key Revocation

A key absent or revoked at the claimed delegated snapshot cannot authorize the signature.
Once a primary branch has observed that snapshot, its descendants cannot resurrect the key by claiming an older snapshot below the inherited floor.
Older siblings that never observed the reduction can still be valid; revocation does not retroactively reject their content or forbid using all entries they signed as parents.
This is causal revocation, not a latest-head branch-invalidation policy.

## Conflict Resolution and Merging

Conflicts in the `_settings` database are resolved by the `crate::crdt::Doc` type using Last Write Wins (LWW) semantics. When the database has diverged with both sides of the merge having written to the `_settings` database, the write with the higher logical timestamp (determined by the DAG structure) will win, regardless of the priority of the signing key.

Priority rules apply only to **administrative permissions** - determining which keys can modify other keys - but do **not** influence the conflict resolution during merges.

Delegated databases apply their own Doc merge rules. A primary write resolves their settings at its claimed snapshots; it does not recursively merge their unrelated live heads.

### Key Status Changes in Delegated Databases: Examples

The following examples demonstrate how key status changes in delegated databases affect entries in the main database.

#### Example 1: Basic Delegated Database Key Status Change

Suppose identity snapshots form `i0 -> i1 -> i2`, and `i2` revokes the laptop key.
A primary entry signed by the laptop at `i1` can remain valid on a sibling whose parents have only observed `i1`.
An entry that instead descends from a primary observation of `i2` must cover `i2`: claiming `i1` regresses, and claiming `i2` cannot authorize the revoked laptop.
An active mobile key can sign a descendant at `i2` and merge the older valid sibling without deleting its content.
See the [merge and nested examples](#causal-snapshot-validation) for inherited floors across multiple parents.

#### Example 2: Last Write Wins Conflict Resolution

**Scenario**: Two admins make conflicting authentication changes during a network partition. Priority determines who can make the changes, but Last Write Wins determines the final merged state.

**After Network Reconnection and Merge**:

```mermaid
graph TD
    subgraph "Merged Main Database"
        A["Entry A"]
        B["Entry B<br/>Alice (admin:10) bans user_bob<br/>Timestamp: T1"]
        C["Entry C<br/>Super admin (admin:0) promotes user_bob to admin:5<br/>Timestamp: T2"]
        M["Entry M<br/>Merge entry<br/>user_bob = admin<br/>Last write (T2) wins via LWW"]
        N["Entry N<br/>Alice attempts to ban user_bob<br/>Rejected: Alice can't modify admin-level user with higher priority"]
    end

    A --> B
    A --> C
    B --> M
    C --> M
    M --> N
```

**Key Points**:

- All administrative actions are preserved in history
- Last Write Wins resolves the merge conflict: the most recent change (T2) takes precedence
- Permission-based authorization still prevents unauthorized modifications: Alice (admin:10) cannot ban a higher-priority user (admin:5) due to insufficient priority level
- The merged state reflects the most recent write, not the permission priority
- Permission priority rules prevent Alice from making the change in Entry N, as she lacks authority to modify higher-priority admin users

## Authorization Scenarios

### Network Partition Recovery

When network partitions occur, the authentication system must handle concurrent changes gracefully:

**Scenario**: Two branches of the database independently modify the auth settings, requiring CRDT-based conflict resolution using Last Write Wins.

Both branches share the same root, but a network partition has caused them to diverge before merging back together.

```mermaid
graph TD
    subgraph "Merged Main Database"
        ROOT["Entry ROOT"]
        A1["Entry A1<br/>admin adds new_developer<br/>Timestamp: T1"]
        A2["Entry A2<br/>dev_team revokes contractor_alice<br/>Timestamp: T3"]
        B1["Entry B1<br/>contractor_alice data change<br/>Valid at time of creation"]
        B2["Entry B2<br/>admin adds emergency_key<br/>Timestamp: T2"]
        M["Entry M<br/>Merge entry<br/>Final state based on LWW:<br/>- new_developer: added (T1)<br/>- emergency_key: added (T2)<br/>- contractor_alice: revoked (T3, latest)"]
    end

    ROOT --> A1
    ROOT --> B1
    A1 --> A2
    B1 --> B2
    A2 --> M
    B2 --> M
```

**Conflict Resolution Rules Applied**:

- **Settings Merge**: All authentication changes are merged using Doc CRDT semantics with Last Write Wins
- **Timestamp Ordering**: Changes are resolved based on logical timestamps, with the most recent change taking precedence
- **Historical Validity**: Entry B1 remains valid because it was created before the status change
- **Content Preservation**: Previously valid content remains mergeable and may still be a parent
- **Future Restrictions**: Descendants whose causal settings include the revocation reject contractor_alice; pre-revocation siblings are not retroactively invalidated

## Security Considerations

### Threat Model

#### Protected Against

- **Unauthorized Entry Creation**: All entries must be signed by valid keys
- **Permission Escalation**: Users cannot grant themselves higher privileges than their main database reference
- **Historical Tampering**: Immutable DAG prevents retroactive modifications
- **Replay Attacks**: Content-addressable IDs prevent entry duplication
- **Administrative Hierarchy Violations**: Lower priority keys cannot modify higher priority keys (but can modify equal priority keys)
- **Permission Boundary Violations**: Delegated database permissions are constrained within their specified min/max bounds
- **Cross-Tree Tip Forgery**: Claimed delegation tips are validated as members of the referenced delegated database, not merely as entries existing somewhere in the backend
- **Delegated-Tree Snapshot Regression (bounded)**: Auth resolution is pinned to the snapshot the signer claimed, which must cover both the configured first-hop pointer and per-root derived floors inherited through every parent. This does not establish live-head freshness or retroactive authority reduction (see §Implementation Status)
- **Snapshot Boundary Drift**: Fixed main-parent reads and atomic current-tip queries prevent concurrent settings writes from changing the authorization context of an already-built entry

#### Requires Manual Recovery

- **Admin Key Compromise**: When no higher-priority key exists
- **Conflicting Administrative Changes**: LWW may result in unintended administrative state during network partitions

### Cryptographic Assumptions

- **Ed25519 Security**: Default to ed25519 signatures with explicit key type storage
- **Hash Function Security**: BLAKE3 for content addressing
- **Key Storage**: Private keys must be securely stored by clients
- **Network Security**: Assumption of eventually consistent but potentially unreliable network

### Attack Vectors

#### Mitigated

- **Key Replay**: Content-addressable entry IDs prevent signature replay
- **Downgrade Attacks**: Explicit key type storage prevents algorithm confusion
- **Partition Attacks**: CRDT merging handles network partition scenarios
- **Privilege Escalation**: Permission clamping prevents users from exceeding granted permissions

#### Partial Mitigation

- **DoS via Large Histories**: Priority system limits damage from compromised lower-priority keys
- **DoS via Delegation Amplification**: Path length and per-step tip count bound fan-out, not total ancestry traversal cost; a permitted snapshot can still have a large history
- **Delegated-Tree Snapshot Regression**: Claimed snapshots must cover the configured first-hop pointer and per-root derived floors inherited through every parent; this does not assert live-head freshness or make later authority reduction retroactive (see §Implementation Status)
- **Social Engineering**: Administrative hierarchy limits scope of individual key compromise
- **Timestamp Manipulation**: LWW conflict resolution is deterministic but may be influenced by the chosen timestamp resolution algorithm
- **Administrative Confusion**: Network partitions may result in unexpected administrative states due to LWW resolution

#### Not Addressed

- **Side-Channel Attacks**: Client-side key storage security is out of scope
- **Physical Key Extraction**: Assumed to be handled by client security measures
- **Long-term Cryptographic Breaks**: Future crypto-agility may be needed

## Implementation Details

### Authentication Validation Process

`AuthValidator::validate_entry` rejects malformed signature states and distinguishes the native modes above.
For a signed Entry, the validator resolves the supplied `SigKey` at the applicable Auth boundary, including delegated proof when needed.
It checks each active candidate's signature and then its permission for the operation. A settings write also checks the old and resulting grants it changes.
A candidate with sufficient permission cannot authorize a signature made by another key with the same name.

### Verification Status vs. Signature Validity

Signature/permission validity (the process above) is **orthogonal** to an
entry's stored **verification status**. The validation process answers "is
this entry correctly signed by an authorized key, given some auth settings?".
The verification status records whether _this node_ has actually run that
check and what the outcome was: `Unverified` (not yet checked), `Verified`
(checked and accepted), or `Failed` (checked and definitively rejected).

Two rules connect them:

1. **Local validation is the only path to `Verified`.** The storage layer
   stores every new entry as `Unverified` on `put` (duplicate receipt preserves
   its existing local status) and exposes no way for a
   service client or sync peer to assert a status. Privileged local backend
   promotion is validator-owned. Only a local
   validation pass (`Transaction` commit, or `Database::verify()`) may
   promote an entry to `Verified`. Validation is always performed against the
   `_settings` the entry _pins_ in its signed metadata, not the current
   settings, after independently matching that pin to the causal main-parent
   frontier. An unrelated later revocation cannot retroactively invalidate
   valid historical siblings.

2. **Verification is prefix-closed.** An entry is promoted to `Verified` only
   if every ancestor is already `Verified`; a `Failed` ancestor taints its
   descendants to `Failed`; an ancestor that is still `Unverified` or not yet
   held locally leaves the entry `Unverified` for a later pass. Consequently
   the set of `Verified` entries is always ancestor-closed, and a `Database`
   read exposes only the "Verified frontier" unless `.allow_unverified()` is
   set. See the synchronization design doc for how this interacts with peers.

The full status model — the three-state enum, why pinned-settings validation
binds validation to causal parents, the disclosure posture, and the boundary
between causal revocation and unbuilt retroactive branch invalidation — is documented in the
[Verification Model](verification.md) design doc.

### Sync Permissions

For private databases, sync requests include a fresh, signed proof of key possession. The server checks Read at the Verified database cut it will serve. Delegated sync authority comes from the effective Identity frontier recorded by that cut, not the latest Identity state available to the server. See [historical read bounds](../internal/sync.md#historical-read-bounds) for bounded pulls and recursive proof serving.

### Authenticated Bootstrap Protocol

A signed request proves possession of the requested key. A sufficient current grant can allow transfer without adding a key.
Otherwise a valid request on an eligible protected database can return Pending; an authorized decision may approve or reject it.
The caller retries explicitly after approval. Pending and rejection do not return an authorized database handle.
See the [bootstrap design](bootstrap.md) for protocol details and the [client workflow](../user_guide/bootstrap.md#client-workflow) for caller-visible outcomes.

### CRDT Metadata Considerations

The current system uses entry metadata to reference settings tips. With authentication:

- Metadata pins the canonical pre-write `_settings` frontier of the fixed main parents
- Validation derives that frontier independently before trusting the signed pin
- Post-entry settings decide delegation removal; they cannot authorize the same non-genesis write

### Implementation Architecture

#### Core Components

1. **AuthValidator** (`auth/validation.rs`): Validates entries and resolves authentication
   - Direct key resolution and validation
   - Signature verification
   - Permission checking
   - Caching for performance

2. **Crypto Module** (`auth/crypto.rs`): Cryptographic operations
   - Ed25519 key generation and parsing
   - Entry signing and verification
   - Key format: `ed25519:<base64-encoded-public-key>`

3. **AuthSettings** (`auth/settings.rs`): Settings management interface
   - Add/update/get authentication keys
   - Convert between settings storage and auth types
   - Validate authentication operations
   - Resolve keys and permissions for access decisions (direct and wildcard); delegation-aware access resolves through `Database::find_sigkeys`/`Database::can_access`

4. **Permission Module** (`auth/permission.rs`): Permission logic
   - Permission checking for operations
   - Permission clamping for delegated databases

#### Storage Format

Auth settings are a Doc CRDT, not Serde's direct representation of the Rust structs.
For example, `Permission::Write(10)` in a settings record is a nested Doc with `type: "Write"` and `priority: 10`, not Serde's `{"Write": 10}` or the string `write:10`.
An `AuthKey` in the Doc has `status: "Active"` or `"Revoked"` and an optional `name`.
Use typed settings setters rather than building a raw settings delta from JSON.

## Future Considerations

### Current Implementation Status

1. **Direct Keys**: ✅ Fully implemented and tested
2. **Delegated Databases**: ✅ Fully implemented with comprehensive test coverage
3. **Permission Clamping**: ✅ Functional for delegation chains
4. **Delegation Depth Limits**: ✅ Implemented with MAX_DELEGATION_STEPS=10 — a delegation path is a flat list, so its length is the chain depth, and it is bounded before any delegated database is loaded
5. **Admin Priority Enforcement**: ✅ Checked per entry against its causal pre-write auth state (see §Priority System). This judges each write in isolation: concurrent branches still merge by Last Write Wins, so a permitted lower-priority write can win a merge over a concurrent higher-priority one (see §Conflict Resolution and Merging)

### Future Enhancements

1. **Advanced Key Status**: Add Ignore and Banned statuses for more nuanced key management
2. **Performance Optimizations**: Further caching and validation improvements
3. User experience improvements for key management

## References

1. [Eidetica Core Concepts](../user_guide/core_concepts.md)
2. [CRDT Merging](../internal/crdt.md)
3. [DAG Structure](../internal/dag.md)
