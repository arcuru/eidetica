# Key Management

Private credentials, local key selection and database Auth have separate owners.
Account references organize databases; they do not supply private keys, enroll Identity members or grant authority.
See [Accounts](accounts.md) for the portable organization and [local record formats](../internal/account_credentials.md) for the concrete storage layout.

## Stored credentials

Login registration and encrypted bundles use native per-login records, outside the Entry DAG and Store-state caches.
On native storage, key metadata and preferences are also per login. Opt-in managed storage instead puts that nonsecret working state in a signed Instance-local Account state database shared by authorized logins for the same exact (Instance, Account) pair.
A login identifies an Account root and unlocks only that login's explicitly configured keys.
A second installation must obtain independently authorized keys; syncing AccountDB does not transfer private credentials or activation choices.
App credentials must be scoped separately from the owner's personal credentials.
The library does not infer key custody from an Identity reference.

Persisted convenience logins and caller-sealed bundles share the `CredentialBundle` format. A caller can also open a session directly with an `AccountSigner`, without a bundle, salt or wrapping key.
The bundle authenticates the Account locator and the complete explicit key list together under AES-GCM.
`AccountCredentials` holds the login key ID and the initial bundle. The current complete bundle stays in the login's native `account-state:<UUID>` record on native storage or `account-credentials:<UUID>` on managed storage.
Additional-key updates merge into the observed bundle. Native storage saves the bundle and key metadata atomically; managed storage saves private custody first and writes any missing shared key description separately.
One password unlocks all of its keys; no per-key encryption format is used.
`NewAccount::passwordless(name)` is sugar for `with_password(name, "")`.
Every string, including empty, uses the same encrypted format and KDF without length/complexity restrictions or an insecure-use acknowledgement.
Empty-string wrapping provides no meaningful confidentiality against a bundle holder.
`AccountSession::from_credentials` and `from_signer` support full sessions without a daemon registration, keeping their bookkeeping in session memory rather than the convenience store.

The format reuses the existing Account Argon2id derivation: version 0x13, 19456 KiB, two iterations, parallelism one and a 32-byte output.
The generated base64 salt text is passed to Argon2, not decoded first.
AES-256-GCM uses fresh 96-bit nonces.
The authenticated bundle uses fixed domain/version AAD in both convenience and caller-held paths.
PasswordStore's separately owned KDF/AAD formats and upgrades are not changed here.
There is no separate password-verification hash: decryption verifies the password.

No live records are converted, and no historical Entries are scrubbed. The [detached offline restore](../internal/account_credentials.md#native-compatibility-and-offline-boundary) can merge only nonsecret working rows into a separate managed image; it preserves each login's separate bundle.
An old Account history can still contain credentials even if current fields are removed.
A binary rollback does not restore an earlier storage format.
Old plaintext credential records are refused, not converted.

## Signer lookup and authority

`AccountKeyManager` owns decrypted keys and metadata during a login.
Per-database `database_sigkeys` mappings are installation-local lookup hints.
`track_database` discovers an applicable SigKey for the explicitly supplied key; explicit `map_key` records the caller's choice.
`find_key` searches those mappings; it is not a precomputed reverse access index.
Neither stored hints nor Account access confer permission: target Auth and the actual signature remain the boundary.

`AccountSigner` binds one Account locator, actual private signer and explicit `DatabaseKey` identity immutably.
Direct-key access needs no Identity database.
Delegation uses an explicit SigKey path and verified proof history, with no silent direct-key fallback.
Selecting another handle leaves existing handles unchanged.
Service clients prove possession before the daemon accepts an acting key; they still sign Entries on the client.
The socket remains filesystem-trusted: the login challenge carries the initial encrypted credential before proof, whereas current native state requires the exact authenticated login. The combined dashboard is a [daemon-process signing exception](../internal/service.md#security-model); the standalone dashboard signs in its own process.

## Updates, lifetime and loss

Native observed-byte compare/exchange prevents unrelated concurrent local mapping/preference changes from being overwritten.
It is not a transaction with peer grants, database creation or a distributed enrollment protocol.
A later bookkeeping failure may leave earlier durable effects; callers must retain the error and retry explicitly.
A lost acknowledgement is not rollback, and caches are refreshed from persisted local metadata.

Session keys and wrapping-key owners are zeroized when dropped.
Independent signer and database handles retain their own key clones: logout is not Auth revocation.
This does not promise erasure of serde/parser/allocator copies, swap, core dumps or memory held by a compromised process.
The concrete buffer ownership and limits are described in the [local credential chapter](../internal/account_credentials.md#bundle-format-and-key-lifetimes).

`UnlockedCredentials::rewrap` changes a bundle password without rotating or revoking signing keys.
Old copies can remain decryptable under their old password, and retained signers still work.
There is no ordinary convenience-login password-change API, recovery/export guarantee, automatic key backup, or stronger live revocation in this change.
Loss of every usable key or unlock credential can make an Account inaccessible.

## Verification

Bundle regressions check tampering, formats, wrong passwords, locator substitution, scoped key lists and retained signers.
Local-state regressions inspect fresh Account/system histories, preserve concurrent choices and lost-ack outcomes, and test ordinary logout/returning login.
Distinct-key fixtures use the same Account on two installations, with different activation choices and actual embedded/socket signatures.
The local-state fixtures preload public history and independently authorized logins. The [linked-account fixtures](https://github.com/arcuru/eidetica/blob/main/crates/lib/tests/it/account/linked_accounts_tests.rs) separately exercise the foreground ticket, grant and local-login flow without pre-registering the joining key.
