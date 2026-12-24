# Local credential and signer ownership

Login records, encrypted bundles and login timestamps use native per-login records. Unlocked private keys stay in the process that unlocks them.
Working state uses the selected native or managed format described below.
Fresh Account histories contain portable references and public Auth, not key or unlock records.
Existing histories are not rewritten or scrubbed.
Persisted convenience logins and caller-sealed bundles use the same authenticated `CredentialBundle` format. A caller-held signer needs neither a bundle nor a daemon login.
For setup, see [Linked Accounts and app login](../user_guide/linked_accounts.md); for authority and design tradeoffs, see [Accounts and Account Sessions](../design/accounts.md).

## Storage boundaries

| Data                                              | Location and behavior                                                                                                                                                                    |
| ------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Portable application references                   | Ordinary Account `refs:<namespace>` stores; references grant no authority and trigger no activation                                                                                      |
| Portable authority                                | `_settings.auth` on each Account, Identity, and application database independently. Delegations live here, not in reference stores.                                                      |
| Explicit encrypted bundle                         | `CredentialBundle` bytes; authenticated Account locator and supplied keys; no Entry or CRDT semantics                                                                                    |
| Native local account record                       | InMemory `local_accounts` map or SQL `local_accounts(name, data)`; mutable observed-value compare/exchange; not in any Entry DAG, tree enumeration, Store-state namespace or sync stream |
| Convenience-login anchor and private bundle       | Native `login:<name>` and either `account-state:<UUID>` (native) or `account-credentials:<UUID>` (managed); each login keeps its own bundle and timestamp                                |
| Key descriptions, signer mappings and preferences | Per-login `account-state:<UUID>` on native storage; on opt-in managed storage, signed Instance-local Account state database shared for the exact (Instance, Account) pair, never synced  |
| Acting authority                                  | An immutable `AccountSigner` containing an Account ID and existing `DatabaseKey`; normal database Auth determines permission                                                             |

```text
A: local login bundle (key A) -- bundle locator --+
                                                  +--> shared Account root
B: local login bundle (key B) -- bundle locator --+      | Auth: separate grants for A and B
                                                         | refs:identities / team
                                                         v
                                                       Identity root (its own Auth)
```

Both logins name the same root in their bundles. Their UUIDs and private key sets stay separate. Tracking is per login on native storage and shared by authorized logins for the same Account on the same managed Instance. In the portable DAG, the app Account's Auth grants each key separately. If an Account delegates to an owner Identity, that is a separate `_settings.auth.delegations` edge with a snapshot pointer and permission bounds. The Identity has its own Auth and can be public without giving either key membership. There is no reverse edge from the Identity to the Account unless the application explicitly publishes one.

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
Older SQL constructors and InMemory decoders reject unsupported format counters; this is not a rollback guarantee for the CLI.
These are tested synthetic storage transitions, not permission to open/migrate live installations.
A binary rollback does not roll back data; see the [format matrix](../design/verification.md#persistence-restart-and-forward-migration).

## Instance-local Account state database

Applications can call `BackendImpl::activate_managed_local_account_state` before initializing a fresh primary.
Managed storage (SQL `8`, InMemory `5`) then uses a signed Instance-local Account state database for each exact Account and a versioned native `account-credentials:<UUID>` record for each login.
The login directory, encrypted bundle, wrapping data and login timestamp remain outside all Entries.
Managed clients do not interpret `account-state:<UUID>` as a second authority; the daemon rejects the native state shape on managed storage.
The exact service revision must match before any login (currently v0.3).

Each exact (Instance, Account) pair gets one signed database.
Its genesis Auth is a single delegation to the Account (permission ceiling `Admin(0)`, no floor), with no direct key or global grant, and its genesis carries the `_local_account_state` marker binding the Account and Instance IDs; that marker excludes the tree from network sync from its first Entry.
Only an Account admin can author the genesis; publishing its locator also checks the genesis signature against current Account Admin authority.
The install-private native record `account-db:<Account ID>` binds the Account to that root, published once with an absent → present compare/exchange.
Every login for the Account resolves the same root; another Account or Instance gets a different one, and an Account's delegation path cannot open a sibling's root.
A losing concurrent provision opens the winner and leaves its empty, unpublished candidate; it never overwrites the binding or appends working rows to the orphan.
A present binding naming a missing, foreign or unmarked database is an error, never treated as first use.
The connected service exposes only the proved login's format and locator, or an absent-to-ready publication of its validated candidate.
It does not send a mapping snapshot or subscription over a separate Account metadata protocol.

The working set stores public key descriptions, `(target, key)` signer choices, tracked databases and Identity activation as typed rows.
Managed edits refuse nonempty extension `properties` rather than copying opaque native values into immutable shared history.
Managed reads of a verified working cut require Read through the current Account grants, as in the Unix tree gate, not membership pinned at genesis. Ordinary explicit State reads still use the cuts they adopt for authorization.
New target opens probe only the login's held keys at a newly captured verified cut; a stored direct mapping is different from an absent mapping.
Target Auth still decides access, and an existing keyed handle is not rebound by a remap.
A managed target handle retains its own signer, not a second login key; its separate sharing capability ends when the originating login goes away.
Synchronous lookups use the session's public compatibility view.
Existing database watches refresh it when the working state or its Account authority changes; an observed read denial retires it.
`AccountSession::databases()` and `tracked_database()` read tracking and install mappings from the same verified cut before returning.
On Unix, passive delivery may lag a writer's reply; managed opens read the selected mappings directly without waiting for callbacks or refreshing the whole compatibility view.
Before an embedded write or verification pass can commit, an Instance task takes ownership of the mutation and its publication. Cancelling the caller does not cancel that work or imply rollback. The task releases the tree lock before refreshing mappings. A working-set write leaves the previous authorized mappings visible until the new sample arrives; publishing an Account authority change clears them immediately. A failed sample clears the view, with delayed retries for transient failures. Writers wait for the first refresh outcome, not for retries or application callbacks. Successful inventory reads do not restart the writer's refresh; a newer write or loss of authority fences stale samples.

An edit captures its verified working-set parents before obtaining a fresh Account signer proof, so the proof is not older than a floor inherited from those parents.
The owning engine compares those parents to the current verified and non-failed cuts and verifies the signed edit before inserting it.
Admission also resolves the signing path against current Account authority under the proof trees' write locks. Historical verification still uses the original signed pins: a later revocation refuses new edits but does not invalidate earlier ones.
Conflict rejects the submission without allocating a stale branch; ordinary application databases retain their normal CRDT behavior.
If a login or key import already saved its private state and the public write conflicts, it retries only insertion of the missing key description at a fresh verified cut.
It does not replay the private write or replace a description or mapping added by another login.
If private custody persisted but a later description write failed, the key remains in its original login's bundle; a missing description does not select the key for a target.

### Native compatibility and offline boundary

Opening an existing native primary retains its native version and per-login authority; first login is not a conversion trigger.
No live conversion or automatic downgrade is provided.
A protected restoration of the same installation must keep the device identity, exact locators, verified state and proof dependencies, and each separate native login bundle together, offline and outside peer sync.
Portable Account history alone neither reconstructs local preferences nor unlocks a login.
`InMemory::prepare_managed_account_restore` prepares a separate managed JSON image from a trusted, protected native JSON backup (revision 3 or 4).
It takes immutable bytes, not an Instance, service URL, SQL pool or destination path.
Each active alias unlocks its own frozen directory anchor and current bundle; the login UUID, directory bytes, encrypted envelope and timestamp stay private to that alias.
The restore groups public rows by exact Account, deduplicates identical rows and retains disjoint rows, including mappings for different keys to one target.
A disagreement on the same row, an unclassified property, a disabled or unavailable alias, an orphan native record or missing Account admin stops preparation.
Nothing from a held Account is published: the format version covers the whole image, so no output is returned until all Accounts have verified their signed rows.
A failed or interrupted preparation leaves the original backup authoritative.

The result is a private installation backup containing the device secret and login envelopes, **not** a nonsecret Entry export.
Keep the old backup; verify and select the complete replacement offline, with the original writer and peer sync stopped.
Do not overwrite an active store or start two copies of one device identity.
Preparation replaces derived login-UUID activation with verified Account-scoped settings without starting sync.
If the device cannot read an Account's imported preferences, its direct policies remain disabled rather than inheriting settings from a parent dependency.
Peer configuration and the existing sync history stay intact.
After later writes, rollback requires a matched backup and an explicit decision about those writes.
There is no SQL dump converter, live promotion or automatic installation of a prepared image.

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
On native storage, `account-state:<UUID>` contains `credentials` (the optional complete current bundle), `keys` (public-key-indexed metadata), `databases` (ID-indexed `TrackedDatabase` values), `identities` (name-indexed `TrackedIdentity` values), and `last_login`.
On managed storage, `account-credentials:<UUID>` holds that login's current bundle and timestamp, while the Instance-local Account state database holds the nonsecret working rows.
A key metadata record includes its public ID, display label and per-database SigKey hints, never a private key or per-key ciphertext.
A `TrackedDatabase` holds `database_id`, `key_id` and `sync_settings`. A `TrackedIdentity` holds `root_id`, `status`, selected `key_id`, original `requested_key_id`, `requested_permission` and the enrollment `sync_settings`. Active sync preferences are read from the database tracking row, not the Identity's enrollment settings.
The directory's initial bundle supplies the login root proof; after authentication, the scoped local-state read supplies the current complete bundle when present.
Its authenticated Account locator must match the directory hint, and the login key must be present.
Both bundles use the same wrapping key/salt and one password; they are not two different wrapping schemes.
References remain ordinary Account Entries, never inputs to key import or activation.
A fresh installation does not learn another installation's keys or activation choices by replicating AccountDB.

On native (unmanaged) storage, local edits reread and compare/exchange the observed bytes.
Mapping and preference edits there are one atomic replacement, so concurrent sessions retain unrelated changes.
After a lost acknowledgement, mapping caches are refreshed from persisted local state before the original error is reported.

Native sessions sharing a login see each other's mappings without logging in again. Managed sessions share mappings across authorized logins for the exact (Instance, Account) pair.
`open_database`, `open_database_with_key` and `open_reference` read current mappings before selecting a signer. On native storage this read also refreshes the synchronous view; on managed storage a successful targeted open is not a refresh barrier for `find_key` or `key_mapping`.
The synchronous `find_key` and `key_mapping` answer from the latest published view. Successful full-state reads through `databases()` or `tracked_database()` and successful session-local mapping edits publish before returning. A managed watch can also publish, and an observed failure to read can invalidate the view.
A read publishes only if no other publication happened since it began, so an older read never replaces a newer view; under sustained contention a barrier fails with a retryable error rather than returning stale mappings.
On native storage the next such read picks up another session's edit; managed sessions also refresh through database watches.
Mappings select only keys this session holds and never change an existing handle.
This is not a transaction with peer approval, database creation or login registration; those earlier effects can survive later bookkeeping failure.

For all convenience logins, `KeyStorage::Encrypted` contains a `CredentialBundle` as described below.
Adding a key unlocks the observed complete bundle with the session wrapping key and reseals it with a fresh nonce.
On native storage one compare/exchange saves the bundle and key metadata together.
On managed storage it saves only private custody; an existing shared key description and its mappings are left intact, and a missing description is written separately.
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
At startup, sync reads per-login activation from native records on native storage or Account-scoped activation from the managed working database when the device has Read. Supported preference writes request recomputation.
The stored preference change token hashes only sorted activation data, not private keys or encrypted key bytes.
A denied device Read leaves that Account's contribution disabled; a tracking read failure still leaves the affected writer's reconciliation pending even if the direct policy keys are known.
An unreadable managed Account does not prevent startup or confirmed edits by other Accounts.
If even its policy keys are unknown, dependency inheritance stays blocked until reconciliation succeeds.
A missing derived policy alone never permits inheritance: sync checks current verified working keys for direct policies, including writes still awaiting projection.
Retry a pending preference edit with the same inputs; for a key import that reports `LocalStateSyncPending`, the key and its description are already durable, so log in again rather than re-importing it.
Concurrent `enable_sync` calls install one coordinator. Managed writes that finish during its initial scan trigger reconciliation before installation, without requiring a later edit.
Preference writes reject an explicit zero interval. The periodic timer ignores persisted zeros and takes the shortest confirmed positive interval, including intervals on disabled rows. Each refresh rechecks device Read for managed contributions and falls back to 300 seconds when none remain.

Embedded convenience path:

```text
native login anchor + client password -> authenticated root-bundle unlock
current native bundle + metadata (per-login native or Account-scoped managed rows)
    -> session AccountKeyManager -> immutable DatabaseKey
activation preferences (per-login native or Account-scoped managed rows)
    -> this Instance's sync coordinator
AccountDB refs/Auth <-> ordinary replicated Entries (no keys/unlock/preferences)
```

Connected convenience path:

```text
trusted client                           daemon
local label ---------------------------> native login record -> wrapped root credential
password -> unlock -> challenge proof --> public session keyset + exact login UUID
read/CAS complete encrypted bundle -----> only that login's native record
client wrapping key -> reseal update --> atomic bundle replacement (also metadata on native)
managed working-row read/edit ---------> authorized access to the Instance-local database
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

On another installation, [join the existing Account root](../user_guide/linked_accounts.md#reuse-the-root-on-another-installation) with a new local key. The sharing peer's sync store tracks the request and decision, while the signed Auth grant lives in the Account DAG. A successful ticket transfer verifies that Auth and records routing and tracking for the requesting session. `InstanceAdmin::register_account_login` then checks an active direct grant and wraps the root and the same key in a **new local login record**. Tracking is not copied into the new login. On native storage it is per login; on managed storage the new login uses the working state for its own exact (Instance, Account) pair. Connected clients use daemon networking for the transfer but keep wrapping, unlock and signing client-side. Identity registration under the new login independently verifies explicit membership and records the selected key and sync preferences locally.

The app logs in over a separate connection with its own password. Its `AccountSession` starts with the app key, not keys from the parent or from any referenced Identity. Activation and key mappings are per login on native storage and Account-scoped on that Instance on managed storage; mappings never supply missing private keys. A new `AccountSigner` freezes the actual key and optional delegation path for its own operations. Reference discovery reads only the ID. A caller must use the target's real authorization or see a denial; no alternative path is tried by an explicit acting handle. The linked-account tests exercise these boundaries on embedded instances and Unix sockets, including first login, returning login, direct and delegated writes, and an existing-root login on a second instance.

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
Legacy v0 peers fail the [service handshake](service.md#wire-protocol). A v0.1 daemon without the optional signer operation can return `Unsupported`; there is no credential-login fallback.
Additional actual keys still require existing session-key possession proofs.
Reauthentication replaces the client's proof cache to match the daemon's reset keyset.

Connected delegated transactions sign on the client, then rely on the daemon's local proof resolver.
Submit stores untrusted input for verification, but a successful commit acknowledgment requires that exact Entry to become Verified.
An incomplete proof or rejection is an error, not rollback: stored unverified content can remain for later verification.
The resolver checks the proof against target Auth, including the declared snapshot and inherited causal floors; possession proof alone cannot establish that path. It uses locally verified histories on the verifier, not snapshots supplied without their history. The owned-app walkthrough explicitly fetches the public owner Identity on the receiving sync host before verifying the Account's delegated genesis. Ticket bootstrap can also request bounded proof from the same peer, using the daemon's device key for follow-up pulls when the requester is a socket client. It cannot recover a held database the joining key cannot read. See [transfer acceptance](bootstrap.md#transfer-acceptance) and [causal snapshot validation](../design/authentication.md#causal-snapshot-validation).

The socket remains a filesystem-trusted local API. The combined dashboard unlocks signing keys in daemon memory; the standalone dashboard unlocks them in its own process as a socket client. Neither mode supplies hostile-client isolation, background-device enrollment, or private-key recovery. See the [service security model](service.md#security-model).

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
