# Local credential and signer ownership

Login records and encrypted private keys remain installation-local. Native mode keeps signer mappings and preferences in per-login records; [managed mode](#reserved-working-database) keeps shared bookkeeping in an installation-local working database.
Fresh Account histories contain portable references and public Auth, not key or unlock records.
Existing histories are not rewritten or scrubbed.
Persisted convenience logins and caller-sealed bundles use the same authenticated `CredentialBundle` format. A caller-held signer needs neither a bundle nor a daemon login.
For setup, see [Linked Accounts and app login](../user_guide/linked_accounts.md); for authority and design tradeoffs, see [Accounts and Account Sessions](../design/accounts.md).

## Storage boundaries

| Data                                                           | Location and behavior                                                                                                                                                                    |
| -------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Portable application references                                | Ordinary Account `refs:<namespace>` stores; references grant no authority and trigger no activation                                                                                      |
| Portable authority                                             | `_settings.auth` on each Account, Identity, and application database independently. Delegations live here, not in reference stores.                                                      |
| Explicit encrypted bundle                                      | `CredentialBundle` bytes; authenticated Account locator and supplied keys; no Entry or CRDT semantics                                                                                    |
| Native local account record                                    | InMemory `local_accounts` map or SQL `local_accounts(name, data)`; mutable observed-value compare/exchange; not in any Entry DAG, tree enumeration, Store-state namespace or sync stream |
| Native convenience-login credentials, mappings and preferences | `login:<name>` and `account-state:<login UUID>` records; no replicated credential/preference tables                                                                                      |
| Managed convenience-login credentials and bookkeeping          | `login:<name>` and `account-credentials:<login UUID>` keep custody per login; the reserved working database holds shared local mappings and preferences                                  |
| Acting authority                                               | An immutable `AccountSigner` containing an Account ID and existing `DatabaseKey`; normal database Auth determines permission                                                             |

```text
A: local login + state (key A) -- bundle locator --+
                                                  +--> shared Account root
B: local login + state (key B) -- bundle locator --+      | Auth: separate grants for A and B
                                                         | refs:identities / team
                                                         v
                                                       Identity root (its own Auth)
```

Both logins name the same root in their bundles. Their UUIDs, key sets and tracking state remain installation-local. In managed mode, those logins can share tracking state on the same installation. In the portable DAG, the app Account's Auth grants each key separately. If an Account delegates to an owner Identity, that is a separate `_settings.auth.delegations` edge with a snapshot pointer and permission bounds. The Identity has its own Auth and can be public without giving either key membership. There is no reverse edge from the Identity to the Account unless the application explicitly publishes one.

`BackendImpl::local_account_record` returns the exact stored bytes.
`compare_exchange_local_account_record(name, expected, replacement)` inserts only when absent (`expected = None`) or replaces only the exact previously observed bytes.
A conflicting write returns `false`; callers must reread/reconcile rather than overwrite a concurrent update.
Keep the original observed bytes, not a newly serialized approximation of the expected value.
This is installation-local atomicity, not distributed compare-and-set or a second request engine.
There is no deletion or live credential migration in this substrate.
Custom backends that do not implement it fail with `LocalAccountStorageUnsupported`, never fall back to a replicated store.

InMemory JSON revision `3` persists the map; it reads supported older revisions without inventing local records.
SQL revision `4` adds an empty native table when opening supported earlier formats, retaining existing Entries, metadata/secrets, verification and Store-state data.
The JSON `3` → `4` and SQL `4` → `5` upgrades preserve existing local-account records without verification repair or cache backfill.
Missing credential storage under a v4 marker is corruption and refuses open rather than silently recreating an empty directory.
Older binaries refuse the new format counters instead of silently dropping credentials.
These are tested synthetic storage transitions, not permission to open/migrate live installations.
A binary rollback does not roll back data; see the [format matrix](../design/verification.md#persistence-restart-and-forward-migration).

## Device signing key trial

The separate credential store is an opt-in Unix trial for fresh, disposable
instances. It moves only `InstanceSecrets` (the device signing key); public
`InstanceMetadata`, encrypted login bundles, and Iroh transport settings keep
their existing storage. No key moves across the service socket. Embedded callers
pass the configured directory to `Instance::create_backend_with_device_key_dir`
and `Instance::open_backend_with_device_key_dir`. The CLI exposes the same mode
for SQLite. Without it, valid legacy instances still use their existing
`instance_secrets` row or snapshot field. A local open with metadata but no key
now fails, rather than returning a partially usable instance. Remote clients
continue to open without a local device key.

The configured directory must already be owned by the effective user with mode
`0700`, under a path the operator trusts. All key file operations use the opened
directory handle rather than resolving the path again. The plaintext key is in
`instance-secrets.json`, an owner-only `0600` file. This does not encrypt the key
at rest or protect it from other processes running as that user. The database and
snapshot permissions do not change. Keep the key directory outside cache paths;
cache clear, eviction, and trust reset do not touch the store.

Creation refuses legacy credentials and existing instance metadata or history
roots. It durably publishes the key without replacing a file before writing
instance roots or metadata. Opening reads the key and checks it against the public
identity in metadata; it cannot create a file or fall back to the database.
The ordinary backend opens before the credential check and may run its usual schema
and cache setup. Do not point the trial at production data. The trial never migrates
legacy keys.

The two stores do not share a transaction. Interrupted bootstrap can leave an
orphaned key or partial history; even matching metadata does not prove the initial
account was created. Preserve both stores for inspection. Do not retry by removing
the key or pointing startup at a new directory.

A production change would need a coordinated transfer and identity check, a plan for
legacy copies in snapshots, WAL and backups, tested recovery of the matching
history and key, and a rollback procedure with compatible readers. This trial
implements none of those operations. Removing the option is not a way to roll back
an initialized trial; use a fresh disposable pair to return to legacy mode.

## Convenience-login records

`login:<name>` contains a JSON `LoginRecord` with `login_id` (a UUID string) and `info` (`AccountInfo`). `AccountInfo` contains `username`, `account_id` (serialized as `user_database_id`), `credentials`, `created_at` and `status`. The credential contains `root_key_id` and its initial `KeyStorage::Encrypted` bundle.
Names are inserted atomically when absent; a duplicate registration is refused.
`account-state:<UUID>` contains `credentials` (the optional complete current bundle), `keys` (public-key-indexed metadata), `databases` (ID-indexed `TrackedDatabase` values), `identities` (name-indexed `TrackedIdentity` values), and `last_login`.
A key metadata record includes its public ID, display label and per-database SigKey hints, never a private key or per-key ciphertext.
A `TrackedDatabase` holds `database_id`, `key_id` and `sync_settings`. A `TrackedIdentity` holds `root_id`, `status`, selected `key_id`, original `requested_key_id`, `requested_permission` and the enrollment `sync_settings`. Active sync preferences are read from the database tracking row, not the Identity's enrollment settings.
The directory's initial bundle supplies the login root proof; after authentication, the scoped local-state read supplies the current complete bundle when present.
Its authenticated Account locator must match the directory hint, and the login key must be present.
Both bundles use the same wrapping key/salt and one password; they are not two different wrapping schemes.
References remain ordinary Account Entries, never inputs to key import or activation.
A fresh installation does not learn another installation's keys or activation choices by replicating AccountDB.

All local edits reread and compare/exchange the observed native bytes.
Mapping and preference edits are one atomic replacement, so concurrent sessions retain unrelated changes.
After a lost acknowledgement, mapping caches are refreshed from persisted local state before the original error is reported.
This is not a transaction with peer approval, database creation or login registration; those earlier effects can survive later bookkeeping failure.

For all convenience logins, `KeyStorage::Encrypted` contains a `CredentialBundle` as described below.
Adding a key unlocks the observed complete bundle with the session wrapping key, explicitly adds the generated key and reseals with a fresh nonce in the same native compare/exchange as the metadata update.
A stale session therefore preserves independent key additions rather than writing its old list over them.
A changed salt/password, tampered ciphertext or foreign Account locator fails closed.
There is no separate password hash.
Password is a required string, with no length/complexity restrictions or insecure-use acknowledgement.
`NewAccount::passwordless(name)` delegates to `with_password(name, "")`; there is no plaintext credential variant or optional-password login path.
Empty and nonempty passwords use the same authenticated envelope and KDF parameters.
Empty-string wrapping provides no meaningful confidentiality against a bundle holder, who already knows the password.
It does not protect against a malicious bundle holder resealing altered data.
No old plaintext credential record or historical key is imported or converted.

`_users` remains the public Auth boundary for instance-admin capabilities, not a credential directory.
`_sync` retains the daemon's installation-local bootstrap request lifecycle and derived combined settings; it is not the shared Account inventory.
Sync reads native login/activation records at startup, and supported local/RPC preference writes request recomputation.
The stored preference change token hashes only sorted activation data, not private keys or encrypted key bytes.
Failure to recompute can follow successful local persistence and remains an error; retry explicitly.

Embedded convenience path:

```text
native login anchor + client password -> authenticated root-bundle unlock
native complete bundle + metadata -> client AccountKeyManager -> immutable DatabaseKey
native activation preferences -> this instance's sync coordinator
AccountDB refs/Auth <-> ordinary replicated Entries (no keys/unlock/preferences)
```

Connected convenience path:

```text
trusted client                           daemon
local label ---------------------------> native login record -> wrapped root credential
password -> unlock -> challenge proof --> public session keyset + exact login UUID
read/CAS complete encrypted bundle -----> only that login's native record
client wrapping key -> reseal update --> atomic bundle + public-metadata replacement
private signer -> signed Entry --------> normal per-tree/proof verification
```

`LocalAccountState` and `ExchangeLocalAccountState` require the authenticated login UUID to match exactly.
Proof-only signer connections have no login-record scope.
`RegisterLocalAccount` and `ListLocalAccounts` require instance-admin on the daemon's `_users` Auth.
The challenge exposes the initial wrapped credential and local login metadata before authentication, not the exact-login-scoped state. This is a filesystem-trusted interface, not protection of hosted login records from other socket callers. The [service security model](service.md#security-model) describes the boundary.
The unchanged frame-size limit bounds each request/response; oversize state is refused rather than split into partially applied writes.
Updated clients require matching support for these operations; older peers may return Unsupported, with no replicated-store fallback.

## Linked Account provisioning

An Account holds a descriptive `name` and ordinary Auth in `_settings`. Named references use the existing `refs:<namespace>` stores; each alias maps to a serialized root ID. `refs:accounts` is the convention for other Accounts, `refs:identities` holds Identity references, and applications choose their own namespaces for data. Unlink writes a tombstone in the same store. There is no link graph to traverse on login, no back pointer, and no activation or Auth state in these stores.

Provisioning reads the selected Identity member and proof tips at the same snapshot. The selected private key and explicit `SigKey::Delegation` sign the app genesis; its initial Auth gives the Identity stronger administration and the fresh app key lower direct administration. The embedded backend or service verifies the signed Entry using the same explicit-genesis path as other databases. Local registration then wraps only the app Account ID and its fresh key, using the native directory directly or `RegisterLocalAccount` on a service connection. The parent reference is the final ordinary Account transaction. A later error is not rollback: a created root, login, or both can remain.

On another installation, [join the existing Account root](../user_guide/linked_accounts.md#reuse-the-root-on-another-installation) with a new local key. The sharing peer's sync store tracks the request and decision, while the signed Auth grant lives in the Account DAG. A successful ticket transfer verifies that Auth and records routing and tracking for the requesting session. `InstanceAdmin::register_account_login` then checks an active direct grant and wraps the root and the same key in a **new local login record**. Tracking under the requesting login is not copied into the new login. Connected clients use daemon networking for the transfer but keep wrapping, unlock and signing client-side. Identity registration under the new login independently verifies explicit membership and records the selected key and sync preferences locally.

The app logs in over a separate connection with its own password. Its `AccountSession` starts with the app key, not keys from the parent or from any referenced Identity. Local activation and key mappings are scoped to that login in native mode or to the exact app Account on that managed Instance. A new `AccountSigner` freezes the actual key and optional delegation path for its own operations. Reference discovery reads only the ID. A caller must use the target's real authorization or see a denial; no alternative path is tried by an explicit acting handle. The linked-account tests exercise these boundaries on embedded instances and Unix sockets, including first login, returning login, direct and delegated writes, and an existing-root login on a second instance.

## Bundle format and key lifetimes

The v1 encrypted bundle's logical JSON payload has only `account_id` and an explicit ordered, nonempty, unique list of private keys.
The external storage envelope contains `version`, `salt`, `nonce` and `ciphertext`.
Version 1 fixes AES-256-GCM, a random 96-bit nonce per sealing operation, and the existing Account Argon2id version 0x13 parameters: 19456 KiB, two iterations, parallelism one, 32-byte output.
It retains the Account crypto helper's base64-text salt convention: the generated 22-character salt text, not the decoded 16 bytes, enters Argon2.
The fixed format accepts no caller-supplied work-factor parameters.
PasswordStore's KDF envelopes/upgrades remain independent; this API does not migrate them or claim their upgrade policy.

The complete locator and key list are inside the authenticated ciphertext.
The AEAD associated data is the fixed domain/version `eidetica:local-credential-bundle:v1`.
`unlock_for` additionally compares the authenticated locator to the expected Account ID, so copying a directory hint or encrypted blob cannot rebind it to another Account.
Unknown versions/fields, malformed salts/nonces, wrong passwords, tampering and invalid key lists fail closed.
Decrypted parser errors use fixed text instead of echoing keys.

Serialization measures the payload before writing into a guarded, preallocated plaintext buffer.
The Account key manager calls its existing zeroizing cleanup on drop, including constructor errors after allocation.
The completed bundle plaintext buffer and wrapping key use zeroizing owners on success/error/unwind; decrypted JSON is guarded immediately after decryption and released after parsing.
The borrowed password remains caller-owned and is not retained.
`UnlockedCredentials` retains private keys and the wrapping key for explicit resealing, not the password.
Its `signer` method returns an independently owned private-key clone.
There is no plaintext `Debug`, `Clone` or serialization interface on `UnlockedCredentials`.

Dropping an unlock/session does not destroy independent clones, invalidate existing database handles or revoke Auth.
Connected keyed handles retain only their own signer and renew its possession proof after a successful re-login replaces the connection's public keyset.
Login handshakes, key registration and database requests are serialized on the connection so a retained handle cannot race a half-completed authentication exchange.
Signing keys use their existing zeroizing owner, but parser/serde/allocator/crypto internal copies, caller-owned passwords, swap, core dumps and a compromised process are outside this cleanup claim.
Password rewrap reseals the same keys; older bundles/backups remain usable under their old password.
Recovery/export, live revocation and background-device authority are separate work.

## Embedded execution

```text
caller-owned keys + Account ID -> CredentialBundle::seal -> encrypted local bytes
                                        |
client password + encrypted bytes -> unlock -> AccountSigner (actual key + SigKey)
                                        |                |
                  AccountSession::from_credentials / from_signer
                                        |
                  session-only key hints and activation (no daemon records)
                                        |
                  open_database -> normal Auth/verified proof -> signed Entry
```

A direct-key handle needs no Identity.
A delegated handle carries the exact supplied path, not a reference-derived guess or an automatic direct-key fallback.
A newly selected handle is a new value; old handles are never rebound.
A missing public-key hint is bound to the actual signer so name-based service reads cannot fall back to the connection login key; a mismatched supplied public-key hint fails open-time validation.
An Identity handle uses this seam to bind one actual signer, then builds a path through its own root from a verified snapshot when opening a delegated target. An explicit `AccountSigner` holds the supplied path; neither handle automatically switches key or root. Local selection and activation are not part of portable metadata.
See [Identity membership](bootstrap.md#identity-membership) for peer approval and [Accounts design](../design/accounts.md#identity-references-and-activation) for tracking.

## Service execution

```text
client: encrypted bytes -> unlock -> private signer (remains in client)
                                      |
                           SignerChallenge { pubkey }
                                      v
                     daemon: fresh proof challenge only
                                      |
                         TrustedLoginProve { signature }
                                      v
                     session public-key set + cache scope
                                      |
               per-tree Auth gate / signed-entry verification -> storage
```

`AccountSigner::connect` creates a fresh connection, proves possession and receives no login credentials.
The proof-only path uses the existing challenge verifier, single-use challenges and per-tree authorization; it creates no daemon login record.
Its generated `signer:<UUID>` cache scope is distinct from registered-login UUIDs and is not a credential-storage identity.
A failed proof consumes its challenge and does not authenticate.
Both peers must pass the [service handshake](service.md#wire-protocol). A matching daemon without the optional signer operation can return `Unsupported`; there is no credential-login fallback.
Additional actual keys still require existing session-key possession proofs.
Reauthentication replaces the client's proof cache to match the daemon's reset keyset.

Connected delegated transactions sign on the client, then rely on the daemon's local proof resolver.
Submit stores untrusted input for verification, but a successful commit acknowledgment requires that exact Entry to become Verified.
An incomplete proof or rejection is an error, not rollback: stored unverified content can remain for later verification.
The resolver checks the proof against target Auth, including the declared snapshot and inherited causal floors; possession proof alone cannot establish that path. It uses locally verified histories on the verifier, not snapshots supplied without their history. The owned-app walkthrough explicitly fetches the public owner Identity on the receiving sync host before verifying the Account's delegated genesis. Ticket bootstrap can also request bounded proof from the same peer, using the daemon's device key for follow-up pulls when the requester is a socket client. It cannot recover a held database the joining key cannot read. See [transfer acceptance](bootstrap.md#transfer-acceptance) and [causal snapshot validation](../design/authentication.md#causal-snapshot-validation).

The socket remains a filesystem-trusted local API. The combined dashboard unlocks signing keys in daemon memory; the standalone dashboard unlocks them in its own process as a socket client. Neither mode supplies hostile-client isolation, background-device enrollment, or private-key recovery. See the [service security model](service.md#security-model).

## Reserved working database

Native logins still use per-login `account-state:<UUID>` records. On a backend
[explicitly activated before Instance creation](../user_guide/concepts/backends.md#opt-in-to-managed-local-account-state),
registered logins use managed working state instead. Neither embedded nor Unix
login reads or writes native `account-state:` records in managed mode; a missing
record is not an empty-state fallback. Supplying a working marker or locator
cannot enable the format. Caller-held sessions still use their own in-memory
bookkeeping and do not participate in managed storage.

To provision a binding, an authorized login signs an empty genesis with `_local_account_state` identifying the Instance key and exact Account root. Its only grant delegates to that Account. Two logins for the same Account compete for one private `account-db:<Account ID>` record, not two login slots or one slot shared with a sibling. Publication checks the genesis signer's current Admin again and inserts only if absent. A loser or interrupted attempt leaves an empty, unsyncable root that cannot be edited. A present but unreadable, missing or foreign target is an error, not an invitation to provision a replacement.

Each read selects the Verified working frontier, then checks live Read along the signer's complete Account path. A commit must consume that same frontier with fresh proof. The Instance holds the root and proof locks through publication. A busy proof or a changed cut is a conflict: start a fresh transaction. Ordinary databases still accept causal branches. Historical signatures remain checkable after revocation, but neither raw import nor generic verification can promote a pending working write.

For admitted working writes, InMemory and SQL publish the Entry, Verified status and frontiers together. An error before commit leaves the previous rows readable. If the caller stops waiting during commit, reopen and read the current state before retrying: the entire write may have committed. A pre-existing pending branch still blocks access. Engines without atomic publication cannot accept working writes.

The only data Stores are Tables: key descriptions by public key, signer hints by `(target, public key)`, tracking by target and Identity enrollment by local name. A mapping is not target authority. Defaults, passwords, bundles, private keys and arbitrary preference maps are not row fields. Consumers that need strict deletion must propagate point-read errors before staging a tombstone. The fixture exercises that sequence; row validation alone cannot prove a read took place. Deletion does not erase history.

### Two embedded logins in managed mode

Suppose two logins for the same Account already hold an app key. The first creates a target with that key and adds a reference. With native per-login records the second login can discover the target but still needs its own mapping. In managed mode it can open the reference with the shared mapping. The target still checks its own Auth. A sibling Account holding the same key sees neither the reference nor the mapping.

The directory still wraps the login anchor. The private `account-credentials:<UUID>` record holds only the encrypted bundle and login time. The default comes from that login's root key, not the oldest shared description. Import compares and exchanges the complete observed bundle before inserting a missing description. A conflict retries only the description against fresh parents. `KeyMetadataIncomplete` identifies a saved key whose description write failed. Do not generate a replacement: a writable login repairs missing descriptions without replacing another login's name or mapping. A read-only login retains custody. Descriptions and mappings do not unlock keys.

A new open probes mappings for held keys at one Verified cut. It does not wait for a watch. Inventory reads, including `tracked_database`, publish the entire mapping view before successful return. Store-tip observation selects tracking and the signer together; the Account lookup is not a bounded read. Existing handles keep their original target signer. Their separate sharing capability borrows the originating login and ends on logout.

Embedded sessions register on both the working root and Account through the Instance's existing callback registry. Publication fences earlier reads under the tree lock. An Account change immediately retires the old view; a working edit can retain the previous view until refresh. After unlocking, the writer waits for each login to refresh, not for application callbacks. Inventory reads (including publication) and mapping probes retry conflicts up to three times from fresh Verified cuts. This covers a busy proof or a write that supersedes an inventory sample. Exhausted reads return a conflict. A failed inventory retires the view rather than acknowledging a write with stale mappings. Transient publication failures schedule bounded retries with weak references; an inventory read can retry after that. Dropping the session unregisters both callbacks even if an earlier sharing operation is still pending. That operation can finish but cannot authorize another one.

Once a working SQL commit is dispatched or an observed authority write or verification pass takes ownership, cancelling the waiter does not cancel publication. A sync refresh can still fail after a preference commits. Read back the direct preference; the next login retries the derived sync projection. The backend owner chooses the mode, not the login.

### Two Unix logins in managed mode

The same two logins can use separate sockets. After hosted login proof the daemon reports its backend's mode and, in managed mode, the exact Account's local root if bound. A socket client cannot opt the daemon in; a caller-held signer proof has no hosted login scope. A missing operation is an error, not a reason to use native state. If no binding exists, a client can submit a signed empty candidate. Publication checks both the current publisher's Admin permission and the genesis signer's authority. A writer without Admin can use an existing binding but cannot create one. The existing login-scoped compare/exchange accepts only the custody record in managed mode.

The client watches the Account and working database before reading inventory. Verified writes invalidate the local mapping view asynchronously; a synchronous getter can still see the preceding view before the notification arrives. Each delivered hint fences any earlier sample. A single pending refresh is enough because the next read takes a new cut. After a failed refresh the view stays unavailable until a retry succeeds. Opening a reference reads current mapping rows directly and checks the target's Auth independently of the watch.

Dropping the login unregisters both watches without cancelling a frame in progress. A new proof attempt on the same connection retires the old working view even for the same login. Keep separate connections for simultaneous logins. The daemon recomputes sync policy from committed rows on request; a failed reconciliation does not undo the edit. Login retries that projection without rewriting the preference.

## Regression map

- `credential_bundle_tests`: explicit scope, wrong/missing signer, cross-Account locator mismatch, password/tamper/format refusal, rewrap and retained signers.
- `signer_tests`: actual direct and delegated signatures, retained/new handles, wrong-path no-fallback, unauthorized access and real Unix-socket proof-only use without bundle login.
- `local_accounts`: compare/exchange conflicts, racing inserts, separate records, persistence/reopen and absence from Entry history/tree enumeration; cache clearing/trust reset preserve records.
- SQL schema tests: synthetic v3→v4 retention without backfill and fail-closed missing v4 storage.
- Service signer proof and signed-submit tests: wrong proof, consumed challenges, valid fresh proof and propagation of actual verification refusal.

- `local_state_tests`: ordinary protected login/key addition/logout/re-login, fresh Account and system histories without key/unlock tables, and portable reference writes as a positive control.
- `local_state::tests`: distinct independently authorized keys on one shared Account, different activation choices and returning login; these fixtures preload proof and registration.
- [`linked_accounts_tests`](https://github.com/arcuru/eidetica/blob/main/crates/lib/tests/it/account/linked_accounts_tests.rs): real ticket and separate Identity approval, different keys on one Account, fresh login and returning signatures, in embedded and two-socket fixtures. Includes a denied direct-key-only data target and a write through existing delegation after public Read acquisition.
- Service native-state test: pre-auth/foreign-login reads and writes denied, non-admin registration/listing denied, own-state reads and compare/exchange conflicts exercised.

`AccountSession::from_credentials` consumes an unlocked bundle and a selected key ID; `AccountSession::from_signer(&instance, signer)` accepts an already bound `AccountSigner`.
Caller-held bookkeeping contains public metadata only; actual keys stay in the in-memory key manager, not a plaintext storage variant.
Both validate Account access, retain independent immutable acting handles and use a session-owned local-state map rather than native daemon records.
Their local-login getters are empty and `account_info()` is `None`.
They do not configure background sync, and a returned Database has no registered-login sharing preference binding.
Added keys and mappings disappear at logout unless the caller explicitly persists the keys in its own store; the original encrypted bundle is unchanged.
`credential_bundle_tests` exercises the complete ordinary bundle, stale-session key additions, returning login and foreign/tampered active bundles.
`signer_tests` also exercises full caller-held sessions, scoped app inputs without personal keys, retained direct/delegated Account handles and exact absence of daemon credential-record writes on actual Unix services.
