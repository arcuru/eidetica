# Authentication Guide

How to use Eidetica's authentication system for securing your data.

## Quick Start

The ordinary database API creates signed histories. The example uses the [SQLite setup](getting_started.md#installation) with an in-memory database and a passwordless `admin` login. Expand the hidden lines for initialization. The [key lookup example](#adding-users) also needs `serde_json = "1"` to inspect the Auth document.

```rust
# extern crate eidetica;
# extern crate tokio;
# use eidetica::{Instance, backend::database::Sqlite};
# use eidetica::crdt::Doc;
#
# #[tokio::main]
# async fn main() -> eidetica::Result<()> {
# let backend = Sqlite::in_memory().await?;
# let (instance, _) = Instance::connect_or_create_backend(
#     Box::new(backend),
#     eidetica::NewAccount::passwordless("admin"),
# ).await?;
#
// Create and login a passwordless user via the bootstrapped admin
// (the new user gets an Ed25519 keypair automatically)
let admin = instance.login_account("admin", "").await?;
admin.admin().await?.create_account(eidetica::NewAccount::passwordless("alice")).await?;
let mut user = instance.login_account("alice", "").await?;

// Create a database using the user's default key
let mut settings = Doc::new();
settings.set("name", "my_database");
let default_key = user.get_default_key()?;
let database = user.create_database(settings, &default_key).await?;

// The database handle has a signing key
let txn = database.new_transaction().await?;
// ... make changes ...
txn.commit().await?;  // Automatically signed
# Ok(())
# }
```

## Creating with explicit authority

`Database::create` and `Database::create_with_init` accept initial `auth` settings and an actual unlocked signer.
Supplying Auth preserves exactly those grants: there is no additional creator key or creator `Admin(0)` privilege.
Without an `auth` field, the convenience default grants the supplied key `Admin(0)`.
Explicit empty, deleted, malformed or unauthorized Auth is an error, not a request for that default.

### Direct keys: no Identity required

An app `Admin(20)` can sign genesis while preserving a stronger owner `Admin(0)`.
That does not let the app revoke, replace or demote the owner afterward.
The signer must have Admin permission for genesis, even when the initial application data needs only Write permission later.

```rust
use eidetica::{Database, Instance, backend::database::InMemory, crdt::Doc};
use eidetica::auth::{AuthSettings, AuthKey, Permission, crypto::PrivateKey};
# #[tokio::main]
# async fn main() -> eidetica::Result<()> {
let (instance, _) = Instance::create_backend(
    Box::new(InMemory::new()), eidetica::NewAccount::passwordless("example"),
).await?;
let owner = PrivateKey::generate();
let app = PrivateKey::generate();
let mut auth = AuthSettings::new();
auth.add_key(&owner.public_key(), AuthKey::active(None, Permission::Admin(0)))?;
auth.add_key(&app.public_key(), AuthKey::active(None, Permission::Admin(20)))?;
let mut initial = Doc::new();
initial.set("name", "app data");
initial.set("auth", auth.as_doc().clone());
let db = Database::create(&instance, app, initial).await?;
assert_eq!(db.current_permission().await?, Permission::Admin(20));
let txn = db.new_transaction().await?;
txn.get_settings()?.revoke_auth_key(&owner.public_key()).await?;
assert!(txn.commit().await.is_err());
# Ok(())
# }
```

### Delegation-only and mixed Auth

A delegation source is an existing database declaring membership; it can be an Identity database.
Creating that Identity is separate, and a reference to one is not itself an Auth grant.
Both its configured pointer and the signer's claimed snapshot need complete locally Verified history.
In this self-contained example, normal creation/commits establish that history first.
On another instance, acquire and verify the proof before creating the target; creation does not fetch it for you.

```rust
use eidetica::{Database, Instance, backend::database::InMemory, crdt::Doc, database::DatabaseKey};
use eidetica::auth::{AuthSettings, AuthKey, Permission, crypto::PrivateKey};
use eidetica::auth::types::{DelegatedTreeRef, DelegationStep, KeyHint, PermissionBounds, SigKey, TreeReference};
# #[tokio::main]
# async fn main() -> eidetica::Result<()> {
let (instance, _) = Instance::create_backend(
    Box::new(InMemory::new()), eidetica::NewAccount::passwordless("example"),
).await?;
let owner = PrivateKey::generate();
let app = PrivateKey::generate();
let identity = Database::create(&instance, owner, Doc::new()).await?;
let txn = identity.new_transaction().await?;
txn.get_settings()?.set_auth_key(&app.public_key(), AuthKey::active(None, Permission::Admin(20))).await?;
txn.commit().await?;
let tips = identity.snapshot().await?.into_tips();
let delegation = DelegatedTreeRef {
    tree: TreeReference { root: identity.root_id().clone(), tips: tips.clone() },
    permission_bounds: PermissionBounds { max: Permission::Admin(0), min: None },
};
let mut auth = AuthSettings::new();
auth.add_delegated_tree(delegation)?;
let mut initial = Doc::new();
initial.set("auth", auth.as_doc().clone());
let identity_path = SigKey::Delegation {
    path: vec![DelegationStep { tree: identity.root_id().clone(), tips }],
    hint: KeyHint::from_pubkey(&app.public_key()),
};
let delegated = Database::create(&instance,
    DatabaseKey::with_identity(app.clone(), identity_path), initial).await?;
assert!(delegated.get_settings().await?.auth_snapshot().await?.get_all_keys()?.is_empty());
let txn = delegated.new_transaction().await?;
txn.get_store::<eidetica::store::DocStore>("data").await?.set("message", "signed by app").await?;
txn.commit().await?;

// Mixed Auth: owner administration through the same Identity, app directly.
auth.add_key(&app.public_key(), AuthKey::active(None, Permission::Admin(20)))?;
let mut initial = Doc::new();
initial.set("auth", auth.as_doc().clone());
let mixed = Database::create(&instance, app, initial).await?;
assert_eq!(mixed.current_permission().await?, Permission::Admin(20));
# Ok(())
# }
```

`max: Admin(0), min: None` is a ceiling, not a promotion: the delegated app remains `Admin(20)` while the owner retains `Admin(0)`.
The app can create permitted equal/lower-priority grants afterward but cannot alter the stronger owner-bearing delegation.
`max: Write(20)` would instead clamp Admin to Write and cannot authorize genesis.
No new minimum-bound or public-wildcard semantics are introduced.

Pass a `DatabaseKey` for an exact name/global/delegation identity, or a `PrivateKey` for its direct identity.
A name-only hint is pinned to that signer's public key; an invalid path never falls back to a separate direct grant or connection login key.
The returned handle retains the signer and path for later reads and writes.
`create_with_init` uses the same Auth rules and keeps ordinary store initialization in the single genesis entry; its callback cannot open system stores.

Connected instances use the same API: the client signs and the daemon verifies before acknowledging a successful commit.
The new handle proves possession of its signer and uses its selected identity rather than the connection's login identity.
The existing delegated `current_permission` client-side introspection is not supported on connected instances; exercise actual operations instead.
A connected historical `verify_entry_signature` query also needs its acting identity to pass Read gates on each proof database, independently of successful commit validation.
See [credential and service boundaries](account_credentials.md#embedded-and-service-use).

### Failure and compatibility limits

- Unknown, revoked or wrong signing keys, insufficient permissions and invalid paths cannot create an authorized root.
- Missing or present-but-Unverified delegated history is unresolved: local creation returns an error; raw ingest retains the target as Unverified for a later retry.
  An empty snapshot, foreign-tree proof, failed proof or invalid signature is rejected.
  A connected submission that is not Verified returns an error, never a successful creation acknowledgement.
- A later entry cannot use newly staged Auth to authorize itself, even if it is the first Auth write in that history.
- This is causal authorization, not globally latest revocation or unseen-root trust enrollment.
  Existing live data and verification labels are not migrated, rewritten or deleted.
  Older validators that do not recognize delegation-only Auth must be upgraded before receiving new delegation-only histories.
- These are native database primitives, not a new Account provisioning, enrollment or recovery workflow.
  See [Account design](../design/accounts.md#explicit-genesis-authority) for the integration boundary.

The native/raw and connected regressions are in `crates/lib/tests/it/auth/genesis.rs`; subsequent priority cases remain in `auth/priority_enforcement.rs`.
The [internal flow](../internal/authentication.md#explicit-genesis-flow) and [design invariants](../design/authentication.md#explicit-genesis-authority) explain the shared enforcement.

## Key Concepts

**Signing**: The ordinary database API creates and commits Entries using an actual signing key.
A global grant changes which key can act, not whether a write has to be signed.
Low-level verification also recognizes [unauthenticated histories](../internal/authentication.md#authentication-states); there is no unsigned transaction mode in the public API.

**First Account Becomes Admin**: Whoever is named in the [`NewAccount`] passed to `Instance::connect_or_create` (URL-based) or [`Instance::create_backend`] (pre-built backend) is the instance's first user **and** is automatically granted `Admin(0)` on the system databases (`_users`, `_databases`). There is no hidden default account: production deployments run `eidetica daemon init --username <NAME> [--password PASS | --passwordless]` with explicit credentials. Subsequent users are created by an existing admin via `admin.admin().await?.create_account(NewAccount::…)` and land as non-admins until promoted.

[`Instance::create_backend`]: ../rustdoc/eidetica/instance/struct.Instance.html#method.create_backend
[`NewAccount`]: ../rustdoc/eidetica/instance/new_account/struct.NewAccount.html

**Permission Levels**:

- **Admin**: Can modify settings and manage keys
- **Write**: Can read and write data
- **Read**: Can only read data

**Key Storage**: Public keys belong in database Auth settings; private-key custody is separate.
The login convenience path stores authenticated encrypted credential bundles in native installation-local records, not replicated Account Entries.
Passwords are required string values; every string is accepted, including empty, without length/complexity restrictions or an insecure-use acknowledgement.
`NewAccount::passwordless(name)` is sugar for `NewAccount::with_password(name, "")`; login uses `login_account(name, "")`.
Empty-string wrapping uses the same Argon2id/AES-256-GCM format, but provides no meaningful confidentiality against a bundle holder.
Unlocked signers remain usable without re-entering the password; rewrapping a password is not signing-key revocation.
There is no automatic migration or old plaintext-format import.
For explicit caller-held keys and daemon-independent signing, see [credential bundles and signers](account_credentials.md).

## Common Tasks

### Adding Users

Use an Admin handle to set a public key's grant and commit the settings transaction.
This example gives two different public keys the same display name but different permissions.
Only the Write key can commit a data change.

```rust
use eidetica::{Database, Instance, backend::database::InMemory, crdt::Doc, database::DatabaseKey, store::DocStore};
use eidetica::auth::{AuthKey, Permission, crypto::PrivateKey};
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
let (instance, _) = Instance::create_backend(
    Box::new(InMemory::new()), eidetica::NewAccount::passwordless("example"),
).await?;
let db = Database::create(&instance, PrivateKey::generate(), Doc::new()).await?;
let writer = PrivateKey::generate();
let reader = PrivateKey::generate();
let writer_key = writer.public_key();
let reader_key = reader.public_key();
let tx = db.new_transaction().await?;
let settings = tx.get_settings()?;
settings.set_auth_key(&writer_key, AuthKey::active(Some("device"), Permission::Write(10))).await?;
settings.set_auth_key(&reader_key, AuthKey::active(Some("device"), Permission::Read)).await?;
tx.commit().await?;

let settings = db.get_settings().await?;
let auth = settings.auth_snapshot().await?;
assert_eq!(auth.find_keys_by_name("device").len(), 2);
assert_eq!(settings.get_auth_key(&writer_key).await?.permissions(), &Permission::Write(10));
assert_eq!(settings.get_auth_key(&reader_key).await?.permissions(), &Permission::Read);

// This is a JSON view of the Auth Doc, not the serde encoding of AuthKey.
let json: serde_json::Value = serde_json::from_str(&auth.as_doc().to_json_string())?;
assert_eq!(json["keys"][writer_key.to_string()], serde_json::json!({
    "name": "device", "permissions": { "type": "Write", "priority": 10 }, "status": "Active"
}));

// Use a name hint to exercise lookup when two records share a label.
let tx = db.clone().with_key(DatabaseKey::with_name(writer, "device")).new_transaction().await?;
tx.get_store::<DocStore>("notes").await?.set("message", "signed by writer").await?;
let entry = db.get_entry(&tx.commit().await?).await?;
assert!(entry.auth().key.has_name_hint("device"));
eidetica::auth::crypto::verify_entry_signature(&entry, &writer_key)?;

let tx = db.with_key(DatabaseKey::with_name(reader, "device")).new_transaction().await?;
tx.get_store::<DocStore>("notes").await?.set("message", "not authorized").await?;
assert!(matches!(
    tx.commit().await,
    Err(eidetica::Error::Transaction(error))
        if matches!(*error, eidetica::transaction::TransactionError::EntryValidationFailed)
));
# Ok(())
# }
```

### Making Data Public (Read-Only)

Allow anyone to read your database:

```rust
# extern crate eidetica;
# extern crate tokio;
# use eidetica::{Instance, backend::database::Sqlite};
# use eidetica::store::SettingsStore;
# use eidetica::auth::{AuthKey, Permission};
# use eidetica::crdt::Doc;
#
# #[tokio::main]
# async fn main() -> eidetica::Result<()> {
# let (instance, mut user) = eidetica::Instance::create_backend(
#     Box::new(Sqlite::in_memory().await?),
#     eidetica::NewAccount::passwordless("alice"),
# ).await?;
# let mut settings = Doc::new();
# settings.set("name", "test_db");
# let default_key = user.get_default_key()?;
# let database = user.create_database(settings, &default_key).await?;
# let transaction = database.new_transaction().await?;
let settings_store = transaction.get_settings()?;

// This global permission allows reads, not writes.
let public_key = AuthKey::active(None, Permission::Read);
settings_store.set_global_auth_key(public_key).await?;

transaction.commit().await?;
# Ok(())
# }
```

### Collaborative Databases (Read-Write)

Create a collaborative database where anyone can read and write without individual key management:

```rust
# extern crate eidetica;
# extern crate tokio;
# use eidetica::{Instance, backend::database::Sqlite, database::DatabaseKey, store::DocStore};
# use eidetica::auth::crypto::PrivateKey;
# use eidetica::store::SettingsStore;
# use eidetica::auth::{AuthKey, Permission};
# use eidetica::crdt::Doc;
#
# #[tokio::main]
# async fn main() -> eidetica::Result<()> {
# let (instance, mut user) = eidetica::Instance::create_backend(
#     Box::new(Sqlite::in_memory().await?),
#     eidetica::NewAccount::passwordless("alice"),
# ).await?;
# let mut settings = Doc::new();
# settings.set("name", "collaborative_notes");
# let default_key = user.get_default_key()?;
let database = user.create_database(settings, &default_key).await?;

// Set up global write permissions
let transaction = database.new_transaction().await?;
let settings_store = transaction.get_settings()?;

// Global permission allows any device to read and write
let collaborative_key = AuthKey::active(None, Permission::Write(10));
settings_store.set_global_auth_key(collaborative_key).await?;

transaction.commit().await?;

# let auth = database.get_settings().await?.auth_snapshot().await?;
# let json: serde_json::Value = serde_json::from_str(&auth.as_doc().to_json_string()).unwrap();
# assert_eq!(json["global"]["permissions"]["type"], "Write");
# assert!(json["keys"].get("*").is_none());
// An unlisted signer selects the top-level global grant explicitly.
let signer = PrivateKey::generate();
let pubkey = signer.public_key();
let database = database.with_key(DatabaseKey::global(signer));
let txn = database.new_transaction().await?;
txn.get_store::<DocStore>("notes").await?.set("message", "public contribution").await?;
let entry = database.get_entry(&txn.commit().await?).await?;
assert!(entry.auth().key.is_global());
eidetica::auth::crypto::verify_entry_signature(&entry, &pubkey)?;
# Ok(())
# }
```

Use a global Write grant only if any holder of a signing key should be able to change the data.
It grants no authority to change settings or manage keys.
For opening the database on another device, see [global permission bootstrap](bootstrap.md#global-permission-bootstrap).

### Revoking Access

Remove a user's access:

```rust
# extern crate eidetica;
# extern crate tokio;
# use eidetica::{Instance, backend::database::Sqlite};
# use eidetica::store::SettingsStore;
# use eidetica::auth::{AuthKey, Permission};
# use eidetica::auth::crypto::generate_keypair;
# use eidetica::crdt::Doc;
#
# #[tokio::main]
# async fn main() -> eidetica::Result<()> {
# let (instance, mut user) = eidetica::Instance::create_backend(
#     Box::new(Sqlite::in_memory().await?),
#     eidetica::NewAccount::passwordless("alice"),
# ).await?;
# let mut settings = Doc::new();
# settings.set("name", "test_db");
# let default_key = user.get_default_key()?;
# let database = user.create_database(settings, &default_key).await?;
# // Generate a keypair for alice
# let (_alice_signing_key, alice_verifying_key) = generate_keypair();
// First add alice key so we can revoke it
let transaction_setup = database.new_transaction().await?;
let settings_setup = transaction_setup.get_settings()?;
settings_setup.set_auth_key(&alice_verifying_key, AuthKey::active(Some("alice"), Permission::Write(10))).await?;
transaction_setup.commit().await?;
let transaction = database.new_transaction().await?;

let settings_store = transaction.get_settings()?;

// Revoke the key by its pubkey identifier
settings_store.revoke_auth_key(&alice_verifying_key).await?;

transaction.commit().await?;
# Ok(())
# }
```

Historical entries created by revoked keys remain valid.

### Removing a key from a delegated identity

1. Call `Identity::revoke_key` with an authorized identity handle. Once a replica verifies that commit, live membership checks no longer accept that grant. This differs from [Snapshot-bound capture](identity_guide.md#when-delegated-read-changes), which checks the target's delegation pointer, and from peer sync, which checks the delegating database's own Verified cut. The Identity change alone does not revoke sync access.
2. In each database that delegates to the identity, use a signer authorized to update its Settings. In a transaction, read the existing delegation, keep its permission bounds, and use `Identity::as_delegation` with those bounds to build the updated reference. Check that the new identity Snapshot includes the revocation and advances the existing pin, then call `SettingsStore::add_delegated_tree` and commit. Syncing the identity alone does not write this commit for the delegating database.
3. To confirm the sync cutoff on a replica, check that the Verified target has recorded Identity history containing the revocation. A cut that still records the old grant remains eligible for a bounded pull, even if it contains writes made after the Identity revoked the key. Advancing the frontier does not change those earlier cuts or authorize disclosure beyond them.

This cutoff is per database and causal, not a timestamp or a guarantee about offline replicas. It does not withdraw an independent grant or erase data already disclosed.

### Historical Signatures and Operating Keys

`Database::verify_entry_signature(id)` checks historical authorization and the signature, not current authority or application identity.
Service clients run the same check on the daemon; the handle's acting identity needs current Read on the target and every claimed delegated database, not Write or Admin.
Missing evidence or an unsupported query is not success.

To identify an operating key, fetch the Entry through an authorized handle, require historical verification to succeed, then call `auth::crypto::verify_entry_signature(&entry, &public_key)` with concrete authorized keys.
Read the identity database through its own authorized handle, and test each candidate if key names collide; names, hints and record labels do not identify a signer.
Check current membership and application policy separately: later revocation does not invalidate historical signatures.

## Multi-Account Setup Example

```rust
# extern crate eidetica;
# extern crate tokio;
# use eidetica::{Instance, backend::database::Sqlite, crdt::Doc, store::SettingsStore};
# use eidetica::auth::{AuthKey, Permission};
# use eidetica::auth::crypto::generate_keypair;
#
# #[tokio::main]
# async fn main() -> eidetica::Result<()> {
# // Setup database for testing
# let (instance, mut user) = eidetica::Instance::create_backend(
#     Box::new(Sqlite::in_memory().await?),
#     eidetica::NewAccount::passwordless("alice"),
# ).await?;
# let mut settings = Doc::new();
# settings.set("name", "multi_user_example");
# let default_key = user.get_default_key()?;
# let database = user.create_database(settings, &default_key).await?;
# let transaction = database.new_transaction().await?;
# let settings_store = transaction.get_settings()?;
#
// Generate keypairs for different users
let (_super_admin_signing_key, super_admin_verifying_key) = generate_keypair();
let (_dept_admin_signing_key, dept_admin_verifying_key) = generate_keypair();
let (_user1_signing_key, user1_verifying_key) = generate_keypair();

// Set auth keys directly
// Super admin (priority 0 - highest)
settings_store.set_auth_key(&super_admin_verifying_key, AuthKey::active(
    Some("super_admin"),
    Permission::Admin(0),
)).await?;

// Department admin (priority 10)
settings_store.set_auth_key(&dept_admin_verifying_key, AuthKey::active(
    Some("dept_admin"),
    Permission::Admin(10),
)).await?;

// Regular users (priority 100)
settings_store.set_auth_key(&user1_verifying_key, AuthKey::active(
    Some("user1"),
    Permission::Write(100),
)).await?;

transaction.commit().await?;
# Ok(())
# }
```

## Advanced: Cross-Database Authentication (Delegation)

Delegation allows databases to reference other databases as sources of authentication keys. This enables powerful patterns like:

- Users manage their own keys in personal databases
- Multiple projects share authentication across databases
- Hierarchical access control without granting admin privileges

### How Delegation Works

When you delegate to another database:

1. **The delegating database** references another database in its `_settings.auth`
2. **The delegated database** maintains its own keys in its `_settings.auth`
3. **Permission clamping** ensures delegated keys can't exceed specified bounds
4. **Delegation paths** reference databases by their **root entry ID** and resolve the final key in the delegated database

### Basic Delegation Setup

```rust
# extern crate eidetica;
# extern crate tokio;
# use eidetica::{Instance, backend::database::Sqlite, crdt::Doc};
# use eidetica::auth::{DelegatedTreeRef, Permission, PermissionBounds, TreeReference};
# use eidetica::store::SettingsStore;
#
# #[tokio::main]
# async fn main() -> eidetica::Result<()> {
# let (instance, mut user) = eidetica::Instance::create_backend(
#     Box::new(Sqlite::in_memory().await?),
#     eidetica::NewAccount::passwordless("alice"),
# ).await?;
# let default_key = user.get_default_key()?;
#
# // Create user's personal database
# let alice_database = user.create_database(Doc::new(), &default_key).await?;
#
# // Create main project database
# let project_database = user.create_database(Doc::new(), &default_key).await?;
// Get the user's database root and current tips
let user_root = alice_database.root_id().clone();
let user_tips = alice_database.snapshot().await?.into_tips();

// Add delegation reference to project database
let transaction = project_database.new_transaction().await?;
let settings = transaction.get_settings()?;

settings.add_delegated_tree(DelegatedTreeRef {
    permission_bounds: PermissionBounds {
        max: Permission::Write(15),
        min: Some(Permission::Read),
    },
    tree: TreeReference {
        root: user_root,
        tips: user_tips,
    },
}).await?;

transaction.commit().await?;
# Ok(())
# }
```

An active member key in Alice's database can act through this declaration by signing with the matching path and a valid snapshot.
The project clamps that key's effective permission to the declared bounds.

When a peer first receives a project entry signed through this delegation, it may not yet hold Alice's database. Sync fetches the required historical snapshots from the same peer, including nested delegated proofs, before retrying the project entry. These dependency replicas are durable and may be served onward within authenticated snapshot bounds and the project's sync policy. Tracking Alice's database directly later reuses the same local replica and applies the direct tracking settings.

### Understanding Delegation Paths

A declaration is stored in the delegating database at `_settings.auth.delegations.<root-ID>`.
Each `DelegationStep` has the next database's root Entry ID (`tree`) and that database's claimed snapshot (`tips`).
Use a final `KeyHint` to select the concrete member in the last database. A key name never selects a database, and a global grant is not membership.

### Using Delegated Keys

A delegation path names each delegated root and the snapshot the signer observed.
Claims must cover the configured pointer and observations inherited from all parents;
complete locally `Verified` dependency history is required.
Admins may rewind a configured pointer, but that alone does not erase inherited
floors. Effective removal resets only the direct component, not nested observations.
See the canonical [causal rules and examples](../design/authentication.md#causal-snapshot-validation).
Sync acquires and locally verifies required dependencies before retrying parents.
For offline recovery or unavailable peers, [verify dependencies first and retry](cli.md#re-verification-after-reset-or-incomplete-proof).

Bind the path to the private key using `DatabaseKey::with_identity`.
For a database already present on an embedded instance, use that key with `Database::with_key`, then create and commit the transaction normally.
`Database::find_sigkeys` can discover single-hop delegation candidates for a public key; for a nested chain, supply the full path.

### Permission Clamping

A reference's `max` caps the member's permission. An optional `min` can raise an active member's permission.
For a chain, the resolver combines the bounds before clamping the final member's permission.
For example, with `max: Write(15)` and `min: Some(Read)`, both `Admin(5)` and `Write(10)` become `Write(15)`; `Write(20)` and `Read` are unchanged.
Compare permission kind first (`Admin` > `Write` > `Read`), then priority within a kind (lower number is stronger).

### Multi-Level Delegation

Here Project delegates to Team, and Team delegates to Members.
Use an Admin of each delegating database to commit its declaration. The member holds a private key registered in Members, not in Project.
All three databases and both proof snapshots are already Verified on this instance before the member signs.

```rust
use eidetica::{Database, Instance, backend::database::InMemory, crdt::Doc, database::DatabaseKey, store::DocStore};
use eidetica::auth::{AuthKey, DelegatedTreeRef, DelegationStep, KeyHint, Permission, PermissionBounds, SigKey, TreeReference};
use eidetica::auth::crypto::PrivateKey;
# #[tokio::main]
# async fn main() -> Result<(), Box<dyn std::error::Error>> {
# let (instance, _) = Instance::create_backend(
#     Box::new(InMemory::new()), eidetica::NewAccount::passwordless("example"),
# ).await?;
# let members = Database::create(&instance, PrivateKey::generate(), Doc::new()).await?;
# let team = Database::create(&instance, PrivateKey::generate(), Doc::new()).await?;
# let project = Database::create(&instance, PrivateKey::generate(), Doc::new()).await?;
let member = PrivateKey::generate();
let member_key = member.public_key();
let tx = members.new_transaction().await?;
tx.get_settings()?.set_auth_key(&member_key, AuthKey::active(Some("laptop"), Permission::Write(10))).await?;
tx.commit().await?;

let mut path = Vec::new();
for (parent, child) in [(&team, &members), (&project, &team)] {
    let tree = TreeReference {
        root: child.root_id().clone(),
        tips: child.snapshot().await?.into_tips(),
    };
    path.push(DelegationStep { tree: tree.root.clone(), tips: tree.tips.clone() });
    let tx = parent.new_transaction().await?;
    tx.get_settings()?.add_delegated_tree(DelegatedTreeRef {
        tree,
        permission_bounds: PermissionBounds { max: Permission::Write(15), min: None },
    }).await?;
    tx.commit().await?;
}
path.reverse(); // From Project's first hop (Team) to the final database (Members).
let identity = SigKey::Delegation { path, hint: KeyHint::from_pubkey(&member_key) };
let project = project.with_key(DatabaseKey::with_identity(member, identity.clone()));
assert_eq!(project.current_permission().await?, Permission::Write(15));
let tx = project.new_transaction().await?;
tx.get_store::<DocStore>("notes").await?.set("message", "signed through Team").await?;
let id = tx.commit().await?;
assert!(project.verify_entry_signature(&id).await?);

// Serialize the SigKey from the committed Entry, not the declaration in settings.
let entry = project.get_entry(&id).await?;
let json = serde_json::to_value(&entry.auth().key)?;
assert_eq!(json["Delegation"]["path"][0]["tree"], team.root_id().to_string());
assert_eq!(json["Delegation"]["path"][1]["tree"], members.root_id().to_string());
assert_eq!(json["Delegation"]["hint"]["pubkey"], member_key.to_string());
println!("{}", serde_json::to_string_pretty(&json)?);
assert_eq!(serde_json::from_value::<SigKey>(json)?, identity);
# Ok(())
# }
```

Example output (IDs and key vary each run):

```json
{
  "Delegation": {
    "hint": {
      "pubkey": "ed25519:ttMQG/A2xpeFQ0UIybA9ZNKeh0eLeiDxg5aSV8UyMSQ="
    },
    "path": [
      {
        "tips": ["bafyr4iahotn6gzqzehmcbajjt4se4tbfpin64m6ixzvkyb3qpjufasu4lu"],
        "tree": "bafyr4ig5hmwhhgpxuvu7kibtbno7k3xf62qzt62m4cqfjgm2h473caas2y"
      },
      {
        "tips": ["bafyr4iegnme5xvwheha2zoagaxeiodx6mhn4b65dtqg5cievhuu3f6hicy"],
        "tree": "bafyr4iaxcnbd6g54ctqclxxsyjfck6p2c6vpaak66mapfuibhfmzbqjiqq"
      }
    ]
  }
}
```

The first step names Team and the second names Members. Every `tree` and element of `tips` is an Entry ID; `hint.pubkey` is the signer's concrete public key (Ed25519 in this example).
This JSON is the Entry's `sig.key`, not the settings Doc or the full Entry, which is stored as DAG-CBOR.

### Common Delegation Patterns

**Account-Managed Access**:

```text
Project DB → delegates to → Alice's Personal DB
                              ↓
                         Alice manages her own keys
```

**Team Hierarchy**:

```text
Main DB → delegates to → Team DB → delegates to → Account DB
          (max: Admin)            (max: Write)
```

**Cross-Project Authentication**:

```text
Project A ───┐
             ├→ delegates to → Shared Auth DB
Project B ───┘
```

### Key Names and Storage

In the `_settings` Store, Auth records have three locations:

| Path                         | What it stores                                                                           |
| ---------------------------- | ---------------------------------------------------------------------------------------- |
| `auth.keys.<pubkey>`         | One `AuthKey` per public key. The optional `name` is part of the value.                  |
| `auth.global`                | A separate global `AuthKey`; `*` is a display label, not a key stored under `auth.keys`. |
| `auth.delegations.<root-ID>` | A `DelegatedTreeRef` for another database, with bounds and a configured snapshot.        |

`set_auth_key` adds or replaces the record for the supplied public key.
Two different keys can share a name, as in [Adding Users](#adding-users), but one key does not get separate grants under multiple names.
A name-only signature hint can return several candidates; the signature and that candidate's active grant determine whether the operation is allowed.
Use the public key for exact lookup, renaming and revocation.

### Causal settings pins and ordinary Store branches

Every Entry's signed `settings_tips` identifies its complete causal pre-write
`_settings` frontier. Validation derives that frontier independently; a signed
stale, omitted or forged pin is not authority. Settings writes must also consume
that exact frontier, with a genesis-only bootstrap exception. This is stricter
than ordinary Stores, whose omitted observed tips remain readable as independent
branches. Both still require named parents in the same Store/database and main
ancestry, and strictly increasing effective Store heights. The status is for
the whole Entry, not separate contributions or sparse verification. See the
[verification contract](../design/verification.md#store-parent-frontiers).

### Upgrade prerequisite

Before trusting an existing database under these rules, follow the
[offline trust-reset and re-verification procedure](cli.md#db-reset-local-verification-offline-trust-reset).
There is no automatic migration: skipping it may trust legacy `Verified` labels.
Clearing only the derived cache is not a substitute.

### Best Practices

1. **Use descriptive key names**: `"alice_laptop"`, `"deploy_bot"` for keys that will be looked up by name
2. **Set appropriate permission bounds**: Don't grant more access than needed
3. **Manage delegation tips deliberately**: A pointer rewind alone does not reset inherited floors. See the [rewind, effective-removal and nested examples](../design/authentication.md#causal-snapshot-validation) before using removal as a recovery tool
4. **Track delegated database root IDs**: Delegation paths use root IDs, so document which IDs correspond to which databases
5. **Document delegation chains**: Complex hierarchies can be hard to debug

### See Also

- [Delegation Design](../design/authentication.md#delegation-delegated-authentication) - Technical details
- [Permission System](../design/authentication.md#permission-hierarchy) - How permissions work

## Troubleshooting

**"Authentication failed"**: Check that:

- The key exists in database settings
- The key status is Active (not Revoked)
- The key has sufficient permissions for the operation

**Several keys share a name**: `auth_snapshot().await?.find_keys_by_name(name)` lists the matching records.
Do not take the first match as the signer's identity. Use `get_auth_key(&public_key)` when you know the key, or [verify the signature against the candidates](#historical-signatures-and-operating-keys) to identify the actual signer.

**Settings commit rejected with `EntryValidationFailed`**: Changing a key, delegation or global permission requires:

- Admin-level permissions
- Equal or higher priority than the grant being changed, both before and after the change (you cannot grant more than you hold)

These checks run on signed entries at commit and remote verification, including raw settings writes.
They use the entry's causal pre-write settings, not unrelated newer grants or revocations on another branch.
Delegated signers use their clamped permission; changing a delegation is checked at its old and new bounds.
Raw fragments that leave malformed grants or auth containers are rejected, even for `Admin(0)`.
Partial updates remain allowed when the resulting grant is complete and valid.
See the [priority rules and regression coverage](../design/authentication.md#priority-system).

## Bootstrap Security Policy

### Default Security Behavior

For `AccountSession::join`, use a ticket for a sync-enabled database, a local signing key and the desired permission.
A ticket locates the database; it does not grant access.
An existing sufficient grant, including an active global grant, can authorize the request without manual approval.

On a protected database, a valid signed request without sufficient permission can return `SyncError::BootstrapPending`.
Pending means the peer queued the request for review, not that it rejected the request or opened a database for you.
A Pending call does not record a new local key mapping or sync preference.
After an authorized Admin approves it, explicitly retry `join` with the same key, requested permission and sync settings.
On success use the returned `Database`; for example, a `Write(5)` grant permits a signed data transaction but not an Auth settings change.
Approval alone does not finish the join, and a user-key grant does not enroll the daemon's device key for later private background replication.

`SyncError::BootstrapRejected` is terminal for that request. Do not keep retrying it as though it were Pending.
Transport, proof and other errors are separate from these two outcomes.
Follow the [Bootstrap Guide's client workflow](bootstrap.md#client-workflow) for the calls and retry limits, and its [manual approval workflow](bootstrap.md#manual-approval-workflow) for the authorized decision.
The connected regressions `connected_join_pending_then_approved_retry_opens_database` and `connected_join_reports_rejection` in `crates/lib/tests/it/service_ticket_join.rs` exercise these outcomes, including the accepted write after retry.

## See Also

- [Core Concepts](core_concepts.md) - Understanding Databases and Entries
- [Getting Started](getting_started.md) - Basic database setup
- [Authentication Reference](../internal/authentication.md) - Technical reference
