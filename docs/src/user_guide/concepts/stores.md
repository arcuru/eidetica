# Stores

Stores provide structured, type-safe access to different kinds of data within a Database.

## The Store Concept

In Eidetica, Stores extend the Merkle-CRDT concept by explicitly partitioning data within each Entry. A Store:

- Represents a specific type of data structure (like a key-value store or a collection of records)
- Has a unique name within its parent Database
- Maintains its own history tracking
- Is strongly typed (via Rust generics)

Stores are what make Eidetica practical for real applications, as they provide high-level, data-structure-aware interfaces on top of the core Entry and Database concepts.

## Why Stores?

Stores offer several advantages:

- **Type Safety**: Each store implementation provides appropriate methods for its data type
- **Isolation**: Changes to different stores can be tracked separately
- **Composition**: Multiple data structures can exist within a single Database
- **Efficiency**: Applications can read individual Store state; sync still [transfers whole Entries](../../design/synchronization.md#selective-sync-design-direction)
- **Atomic Operations**: Changes across multiple stores can be committed atomically

## Store History and Tips

Main Entry links define causal ancestry; ordinary Store links independently
select consumed contributions. In main `A(X) -> B(X) -> C(X)` with B.X and C.X
both parenting A.X, X's frontier is `{B.X, C.X}`, not just C.X. Reads merge both
contributions under X's CRDT rules. A later write parenting both tips explicitly
joins them. Ordinary empty, nonmaximal or redundant parents are allowed, provided
named parents have the same Store/database, lie in main ancestry, and have lower
effective Store heights.

Transactions normally discover all unconsumed Store tips at their fixed main
snapshot. `_settings` is stricter: both its write parents and every Entry's
signed pre-write settings pin must match the complete causal settings frontier.
The status remains whole-Entry; independent Store branches do not implement
sparse verification or hide other payloads in that Entry. See the
[verification contract](../../design/verification.md#store-parent-frontiers).

## Available Store Types

Eidetica provides several store types, each optimized for different data patterns:

| Type                  | Purpose               | Key Features                               | Best For                                     |
| --------------------- | --------------------- | ------------------------------------------ | -------------------------------------------- |
| **DocStore**          | Document storage      | Path-based operations, nested structures   | Configuration, metadata, structured docs     |
| **ListStore**         | One native list       | Whole-list replacement and position edits  | Ordered settings and shared lists            |
| **Table\<T>**         | Record collections    | Auto-generated UUIDs, type safety, search  | User lists, products, any structured records |
| **SettingsStore**     | Database settings     | Type-safe settings API, auth management    | Database configuration, authentication       |
| **YDoc**              | Collaborative editing | Y-CRDT integration, real-time sync         | Shared documents, collaborative text editing |
| **PasswordStore\<S>** | Encrypted wrapper     | Password-based encryption, wraps any store | Sensitive data, secrets, credentials         |

See [Replacing and editing a list](../structured_stores.md#replacing-and-editing-a-list) for the difference between a `ListStore` and a list inside a `DocStore`.

### DocStore (Document-Oriented Storage)

The `DocStore` store provides a document-oriented interface for storing and retrieving structured data. It wraps the `crdt::Doc` type to provide ergonomic access patterns with both simple key-value operations and path-based operations for nested data structures.

#### Basic Usage

```rust
# extern crate eidetica;
# extern crate tokio;
# use eidetica::{Instance, backend::database::Sqlite, crdt::Doc, store::DocStore, path};
#
# #[tokio::main]
# async fn main() -> eidetica::Result<()> {
# let backend = Box::new(Sqlite::in_memory().await?);
# let (instance, mut user) = eidetica::Instance::create_backend(
#     backend,
#     eidetica::NewAccount::passwordless("alice"),
# ).await?;
# let mut settings = Doc::new();
# settings.set("name", "test_db");
# let default_key = user.get_default_key()?;
# let database = user.create_database(settings, &default_key).await?;
// Get a DocStore store
let txn = database.new_transaction().await?;
let store = txn.get_store::<DocStore>("app_data").await?;

// Set simple values
store.set("version", "1.0.0").await?;
store.set("author", "Alice").await?;

// Path-based operations for nested structures
// This creates nested maps: {"database": {"host": "localhost", "port": "5432"}}
store.set_path(path!("database.host"), "localhost").await?;
store.set_path(path!("database.port"), "5432").await?;

// Retrieve values
let version = store.get("version").await?; // Returns a Value
let host = store.get_path(path!("database.host")).await?; // Returns Value

// External names can be single literal keys, even when they contain dots.
store.set_literal("database.host", "literal name").await?;
assert_eq!(store.get_literal("database.host").await?, "literal name");
assert_eq!(store.get("database.host").await?, "localhost"); // Still a nested path
assert!(store.delete_literal("database.host").await?); // Leaves the nested path intact

txn.commit().await?;
# Ok(())
# }
```

`set`, `get` and `delete` interpret dotted strings as paths, just like the
explicit path methods. Use `set_literal`, `get_literal` and `delete_literal`
for one exact top-level key, including empty strings, leading/trailing dots and
Unicode names. These methods do not escape or normalize names. Missing/deleted
literal keys return `KeyNotFound` on get; deleting one returns `false` if it is
already absent. Writes use the same transaction and authentication checks.

For an in-memory `Doc`, use `set_literal`, `get_literal` and `remove_literal`.
Build it with repeated `set_literal` calls; collecting key/value pairs into a
`Doc` retains the existing path behavior. `initialize_doc` copies its top-level
keys literally. No historical paths or stored bytes are automatically converted.

#### Optional reads and safe fallback

Use `try_get` or `try_get_path` when a missing/deleted value permits a default,
but an unreadable Store must stop the operation:

```rust,no_run
# use eidetica::{Result, crdt::doc::{Value, path}, store::DocStore};
# async fn example(store: &DocStore) -> Result<()> {
let theme = store.try_get("theme").await?
    .unwrap_or_else(|| Value::Text("system".into()));
let language = store.try_get_path(path!("user.language")).await?
    .unwrap_or_else(|| Value::Text("en".into()));
# let _ = (theme, language);
# Ok(())
# }
```

`Ok(None)` means the requested key/path is absent or deleted, not that its
history failed to load.
Backend failures (including missing historical Entries), permission, decoding,
and transaction errors remain errors; propagate or handle them explicitly.
These strict reads use the merged document from `get_all`, so staged deletions
and ancestor replacements hide older values.
They read history even when a value is staged locally; a history failure is not
hidden by a local default or tombstone.
These methods do not change path syntax, persisted Doc payloads, DAG-CBOR Entry
encoding, IDs, or signatures.
The compatibility methods `get_option` and `get_path_option` discard **all**
errors, not just absence; do not use them for error-sensitive fallback.
Likewise, `get_or_insert` is not a strict optional-read replacement: it may write
a default after a read or type error.

#### Important: Path Operations Create Nested Structures

When using `set_path("a.b.c", value)`, DocStore creates **nested maps**, not flat keys with dots:

```rust
# extern crate eidetica;
# extern crate tokio;
# use eidetica::{Instance, backend::database::Sqlite, crdt::Doc, store::DocStore, path};
#
# #[tokio::main]
# async fn main() -> eidetica::Result<()> {
# let backend = Box::new(Sqlite::in_memory().await?);
# let (instance, mut user) = eidetica::Instance::create_backend(
#     backend,
#     eidetica::NewAccount::passwordless("alice"),
# ).await?;
# let mut settings = Doc::new();
# settings.set("name", "test_db");
# let default_key = user.get_default_key()?;
# let database = user.create_database(settings, &default_key).await?;
# let txn = database.new_transaction().await?;
# let store = txn.get_store::<DocStore>("app_data").await?;
// This code:
store.set_path(path!("user.profile.name"), "Bob").await?;

// Creates this structure:
// {
//   "user": {
//     "profile": {
//       "name": "Bob"
//     }
//   }
// }

// NOT: { "user.profile.name": "Bob" } ❌
# txn.commit().await?;
# Ok(())
# }
```

Use cases for `DocStore`:

- Application configuration
- Metadata storage
- Structured documents
- Settings management
- Any data requiring path-based access

### Table

`Table<T>` stores collections of rows by string ID. Follow the [persistent CRUD walkthrough](../getting_started.md#working-with-data) for a complete create, read, update, delete and reopen sequence. All Rust row types used by `Table<T>` share the registration ID `table:v0`; that ID does not identify the row schema. Use a consistent row type for each named Table.

| Operation                 | Result                                                                                                                                                                        |
| ------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `insert(row).await`       | Stages a new row and returns its generated UUID as a `String`.                                                                                                                |
| `get(id).await`           | Reads a row, including staged changes. An absent or deleted row returns `StoreError::KeyNotFound` inside `Error::Store`; decoding and backend failures are not absence.       |
| `set(id, row).await`      | Stages a whole-row replacement or creates a row at that ID.                                                                                                                   |
| `delete(id).await`        | Stages a tombstone and returns `true` when a deletion was staged. `false` means no tombstone was staged; the existence check can also return `false` after a failed row read. |
| `search(predicate).await` | Returns matching `(id, row)` pairs.                                                                                                                                           |

Commit the transaction to persist staged writes. Deletion changes the visible state but not earlier immutable Entries. It is not historical erasure.

Use cases for `Table`:

- Collections of structured objects
- Record storage (users, products, todos, etc.)
- Any data where individual items need unique IDs
- When you need to search across records with custom predicates

### SettingsStore (Database Settings Management)

The `SettingsStore` provides a specialized, type-safe interface for managing database settings and authentication configuration. It wraps the internal `_settings` subtree to provide convenient methods for common settings operations.

#### Basic Usage

```rust
# extern crate eidetica;
# extern crate tokio;
# use eidetica::{Instance, backend::database::Sqlite, crdt::Doc, store::SettingsStore};
#
# #[tokio::main]
# async fn main() -> eidetica::Result<()> {
# let backend = Box::new(Sqlite::in_memory().await?);
# let (instance, mut user) = eidetica::Instance::create_backend(
#     backend,
#     eidetica::NewAccount::passwordless("alice"),
# ).await?;
# let mut settings = Doc::new();
# settings.set("name", "test_db");
# let default_key = user.get_default_key()?;
# let database = user.create_database(settings, &default_key).await?;
// Get a SettingsStore for the current transaction
let transaction = database.new_transaction().await?;
let settings_store = transaction.get_settings()?;

// Set database name
settings_store.set_name("My Application Database").await?;

// Get database name
let name = settings_store.get_name().await?;
println!("Database name: {}", name);

transaction.commit().await?;
# Ok(())
# }
```

#### Authentication Management

`SettingsStore` provides convenient methods for managing authentication keys:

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
# settings.set("name", "stores_auth_example");
# let default_key = user.get_default_key()?;
# let database = user.create_database(settings, &default_key).await?;
# // Generate a keypair for the new user
# let (_alice_signing_key, alice_public_key) = generate_keypair();
let transaction = database.new_transaction().await?;
let settings_store = transaction.get_settings()?;

// Add a new authentication key (name is optional metadata)
let auth_key = AuthKey::active(Some("alice_laptop"), Permission::Write(10));
// The pubkey is used as the key identifier when storing
settings_store.set_auth_key(&alice_public_key, auth_key).await?;

// Get an authentication key by pubkey
let key = settings_store.get_auth_key(&alice_public_key).await?;
println!("Alice's key name: {:?}", key.name());

// Revoke a key
settings_store.revoke_auth_key(&alice_public_key).await?;

transaction.commit().await?;
# Ok(())
# }
```

#### Multiple Key Operations

Multiple auth operations within a transaction are accumulated in a single entry:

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
# settings.set("name", "complex_auth_example");
# let default_key = user.get_default_key()?;
# let database = user.create_database(settings, &default_key).await?;
# // Generate keypairs for multiple users
# let (_bob_signing_key, bob_public_key) = generate_keypair();
# let bob_key = AuthKey::active(Some("bob_device"), Permission::Write(20));
# let (_charlie_signing_key, charlie_public_key) = generate_keypair();
# let charlie_key = AuthKey::active(Some("charlie_device"), Permission::Admin(15));
# let (_old_user_signing_key, old_user_public_key) = generate_keypair();
# let old_user_key = AuthKey::active(Some("old_device"), Permission::Write(30));
# // Add old_user first so we can revoke it
# let setup_txn = database.new_transaction().await?;
# let setup_store = setup_txn.get_settings()?;
# setup_store.set_auth_key(&old_user_public_key, old_user_key).await?;
# setup_txn.commit().await?;
let transaction = database.new_transaction().await?;
let settings_store = transaction.get_settings()?;

// Set multiple keys directly (each write is incremental)
settings_store.set_auth_key(&bob_public_key, bob_key).await?;
settings_store.set_auth_key(&charlie_public_key, charlie_key).await?;

// Revoke an old key
settings_store.revoke_auth_key(&old_user_public_key).await?;

transaction.commit().await?;
# Ok(())
# }
```

#### Advanced Usage

<!-- Code block ignored: Demonstrates advanced API patterns rather than compilable code -->

For operations not covered by the convenience methods, access the underlying DocStore:

<!-- Code block ignored: Demonstrates advanced API patterns rather than compilable code -->

```rust,ignore
let transaction = database.new_transaction().await?;
let settings_store = transaction.get_settings()?;

// Access underlying DocStore for advanced operations
let doc_store = settings_store.as_doc_store();
doc_store.set_path(path!("custom.config.option"), "value").await?;

transaction.commit().await?;
```

Use cases for `SettingsStore`:

- Database configuration and metadata
- Authentication key management
- User permission management
- Bootstrap and sync policies
- Any settings that need type-safe, validated access

### YDoc (Y-CRDT Integration)

The `YDoc` store provides integration with Y-CRDT (Yjs) for real-time collaborative editing. This requires the "y-crdt" feature:

```rust
# extern crate eidetica;
# extern crate tokio;
# use eidetica::{Instance, backend::database::Sqlite, crdt::Doc, store::YDoc};
# use eidetica::y_crdt::{Map, Text, Transact};
#
# #[tokio::main]
# async fn main() -> eidetica::Result<()> {
# // Setup database for testing
# let backend = Sqlite::in_memory().await?;
# let (instance, mut user) = eidetica::Instance::create_backend(
#     Box::new(backend),
#     eidetica::NewAccount::passwordless("alice"),
# ).await?;
# let mut settings = Doc::new();
# settings.set("name", "y_crdt_stores");
# let default_key = user.get_default_key()?;
# let database = user.create_database(settings, &default_key).await?;
#
// Get a YDoc store
let txn = database.new_transaction().await?;
let doc_store = txn.get_store::<YDoc>("document").await?;

// Work with Y-CRDT structures
doc_store.with_doc_mut(|doc| {
    let text = doc.get_or_insert_text("content");
    let metadata = doc.get_or_insert_map("meta");

    let mut txn = doc.transact_mut();

    // Collaborative text editing
    text.insert(&mut txn, 0, "Hello, collaborative world!");

    // Set metadata
    metadata.insert(&mut txn, "title", "My Document");
    metadata.insert(&mut txn, "author", "Alice");

    Ok(())
}).await?;

txn.commit().await?;
# Ok(())
# }
```

Use cases for `YDoc`:

- Real-time collaborative text editing
- Shared documents with multiple editors
- Conflict-free data synchronization
- Applications requiring sophisticated merge algorithms

### PasswordStore\<S> (Encrypted Wrapper)

`PasswordStore<S>` wraps any store type `S` with transparent password-based encryption. Entry payloads and derived cached state are encrypted with AES-256-GCM using keys derived from a Store password with Argon2id. The type parameter `S` specifies the wrapped store (e.g., `PasswordStore<DocStore>`, `PasswordStore<Table<T>>`). Table caches hide logical row keys behind stable keyed hashes and order scans by those physical keys; other Store types use an encrypted opaque state cache.

For usage, recovery limits, and observable metadata, see the [Encryption Guide](../encryption_guide.md).

## Subtree Index

Eidetica automatically maintains an index of all user-created subtrees in a special `_index` subtree. This index stores metadata about each subtree, including its Store type and configuration.

### What is the Subtree Index?

The `_index` subtree tracks:

- **Subtree names**: Which subtrees exist in the database
- **Store types**: What type of Store manages each subtree (e.g., "docstore:v0", "table:v0")
- **Configuration**: Store-specific settings for each subtree
- **Subtree settings**: Common settings like height strategy overrides

The index is maintained automatically when you access stores via `get_store()` and is useful for:

- **Discovery**: Finding what subtrees exist in a database
- **Type information**: Understanding what Store type manages each subtree
- **Tooling**: Building generic database browsers and inspectors

Access the index with `Transaction::get_index().await?`, which returns a `Registry` - a general-purpose type for managing `name → {type, config}` mappings.

### Automatic Registration

When you first access a Store using `Transaction::get_store()`, it's automatically registered in the `_index` with its Store type and default configuration:

```rust
# extern crate eidetica;
# extern crate tokio;
# use eidetica::{Instance, backend::database::Sqlite, crdt::Doc, store::DocStore};
#
# #[tokio::main]
# async fn main() -> eidetica::Result<()> {
# let backend = Box::new(Sqlite::in_memory().await?);
# let (instance, mut user) = eidetica::Instance::create_backend(
#     backend,
#     eidetica::NewAccount::passwordless("alice"),
# ).await?;
# let mut settings = Doc::new();
# settings.set("name", "test_db");
# let default_key = user.get_default_key()?;
# let database = user.create_database(settings, &default_key).await?;
// First access to "app_config" - automatically registered in _index
let txn = database.new_transaction().await?;
let config: DocStore = txn.get_store("app_config").await?;
config.set("version", "1.0.0").await?;
txn.commit().await?;

// The 'app_config' Store is now registered with type "docstore:v0"
# Ok(())
# }
```

Registration is staged when `get_store().await` finds a missing named registration. It is persisted only when the transaction commits. Malformed metadata, an incompatible type ID or a registry read error does not trigger replacement registration.

**System Subtrees**: The special system subtrees (`_settings`, `_index`, `_root`) are excluded from the index to avoid circular dependencies.

### Querying the Index

Use `get_index()` to query information about registered subtrees:

```rust
# extern crate eidetica;
# extern crate tokio;
# extern crate serde;
# use eidetica::{Instance, backend::database::Sqlite, crdt::Doc, store::{DocStore, Table}};
# use serde::{Serialize, Deserialize};
#
# #[tokio::main]
# async fn main() -> eidetica::Result<()> {
# let backend = Box::new(Sqlite::in_memory().await?);
# let (instance, mut user) = eidetica::Instance::create_backend(
#     backend,
#     eidetica::NewAccount::passwordless("alice"),
# ).await?;
# let mut settings = Doc::new();
# settings.set("name", "test_db");
# let default_key = user.get_default_key()?;
# let database = user.create_database(settings, &default_key).await?;
# // Create some subtrees first
# #[derive(Serialize, Deserialize, Clone)]
# struct User { name: String }
# let setup_txn = database.new_transaction().await?;
# let _config: DocStore = setup_txn.get_store("config").await?;
# let _users: Table<User> = setup_txn.get_store("users").await?;
# setup_txn.commit().await?;
// Query the index to discover subtrees
let txn = database.new_transaction().await?;
let index = txn.get_index().await?;

// List all registered subtrees
let subtrees = index.list().await?;
for name in subtrees {
    println!("Found subtree: {}", name);
}

// Read metadata without treating malformed or unreadable entries as absent.
let info = index.get_entry("config").await?;
assert_eq!(info.type_id, "docstore:v0");
println!("Config: {}", info.config);
# Ok(())
# }
```

### Manual Registration

Use the Registry directly to pre-register a Store with a non-default `Doc` configuration. Use a single-segment name such as `documents`: dots are parsed as paths, but subtree discovery uses top-level keys. The following stores an application label as metadata; `DocStore` itself does not interpret `label`.

```rust
# use eidetica::{Instance, NewAccount, Registered, Store, crdt::Doc, store::DocStore};
# #[tokio::main]
# async fn main() -> eidetica::Result<()> {
# let (_instance, user) = Instance::connect_or_create(
#     "memory://", NewAccount::passwordless("alice"),
# ).await?;
# let mut user = user.expect("fresh in-memory instance");
# let key = user.get_default_key()?;
# let database = user.create_database(Doc::new(), &key).await?;
let txn = database.new_transaction().await?;
let index = txn.get_index().await?;
let mut config = Doc::new();
config.set("label", "Project notes");
index.set_entry("documents", DocStore::type_id(), config).await?;
txn.commit().await?;

let txn = database.new_transaction().await?;
let documents = txn.get_store::<DocStore>("documents").await?;
let config = documents.get_config().await?;
assert_eq!(config.get("label").and_then(|value| value.as_text()), Some("Project notes"));
# Ok(())
# }
```

`set_entry` stages metadata, not document content. It is not a migration tool: changing the type ID does not rewrite existing payloads, and only the Store or application decides what its configuration means. Use `get_entry`, not the boolean `contains`, when you need to distinguish missing metadata from a read or decode error.

### When to Use the Subtree Index

Many applications don't need to interact with the subtree index directly and can let auto-registration handle everything automatically. Use `get_index()` when you need to:

- **List subtrees**: Build a database browser or inspector
- **Query metadata**: Check Store types or configurations
- **Pre-configure**: Set custom configuration before first use
- **Build tooling**: Create generic tools that work with any database structure

For more information on how the index system works internally, see the [Subtree Index Design Document](../../design/subtree_index.md).

## Store Implementation Details

Implement [`Registered`](../../rustdoc/eidetica/store/trait.Registered.html) with a stable, versioned type ID and [`Store`](../../rustdoc/eidetica/store/trait.Store.html) with your application-facing methods. The `Store` implementation uses `#[async_trait::async_trait]` (add `async-trait` to your application dependencies) and supplies:

- `type Data: CRDT + Codec + Default + 'static`: the data type for Entry deltas and reconstructed state. For example, a Store can reuse `Doc` rather than invent a merge rule or codec. See [Encoding and the Rust API](../../internal/crdt.md#encoding-and-the-rust-api).
- `async fn load(txn: &Transaction, subtree_name: String) -> Result<Self>`: attach a handle to an existing transaction, usually by keeping a clone of that handle. `name(&self) -> &str` and `transaction(&self) -> &Transaction` expose that context to the default methods.
- Optional `default_config()` or `register(...)` overrides when the default registration does not suffice. The default calls `load`, then stages the type ID and config in the index. Don't call `get_store::<Self>` from `load`; that would re-enter registration. You can leave the default whole-state projection in place.

Open ordinary Stores with `txn.get_store::<YourStore>("name").await?`. This is where the registry is checked: a missing registration invokes `register`, and a compatible existing type invokes `load`. An incompatible type is an error, not a conversion. `Registered::supports_type_id` can accept an older ID only if the implementation can actually read that format; it does not migrate bytes. `Database::get_store_viewer` calls `load` directly, so use the transaction path when you need the registration check.

For a small working custom implementation, see [`ProbeStore` in the registration integration test](https://github.com/arcuru/eidetica/blob/257a3202389ec9a552c959cf41914da28bd4fc7a/crates/lib/tests/it/store/registration_boundary.rs). It wraps `DocStore`, reuses `Doc` as `Data`, and accounts for `load` and `register` calls so the test can distinguish the successful paths from invalid registration metadata. Its alternate type ID and instrumentation are test fixtures, not a recipe for migration.

## Store Height Strategies

Each store can configure its own height calculation strategy, independent of the database-level strategy. When branches diverge and later merge (e.g., after a network split), heights determine the order entries are processed. Lower heights come first; ties are broken by entry hash.

### Available Methods

All Store types have these height strategy methods available:

- `get_height_strategy()`: Get the current strategy (`None` = inherit from database)
- `set_height_strategy(Option<HeightStrategy>)`: Set or clear an override

### Use Cases

| Scenario                             | Recommended Setup                      |
| ------------------------------------ | -------------------------------------- |
| Global timestamp ordering            | Database: `Timestamp`, stores inherit  |
| Simple sequential ordering           | Database: `Incremental` (default)      |
| Audit logs with independent ordering | Specific store: `Incremental` override |

For detailed usage examples, see [Height Strategies](../transactions.md#height-strategies) in the Transactions guide.

## Store History and Merging (CRDT Aspects)

Custom Store data implements both `Codec` (persistence encoding) and `CRDT`
(merging), plus `Default` for history reconstruction. Neither trait requires
Serde or cloning. See [Encoding and the Rust API](../../internal/crdt.md#encoding-and-the-rust-api)
for the migration from the old `Data` marker and the unchanged built-in formats.

While Eidetica uses Merkle-DAGs for overall history, the way data _within_ a Store is combined when branches merge relies on Conflict-free Replicated Data Type (CRDT) principles. This ensures that even if different replicas of the database have diverged and made concurrent changes, they can be merged back together automatically without conflicts (though the merge _result_ depends on the CRDT strategy).

Each Store type implements its own merge logic, typically triggered implicitly when an `Transaction` reads the current state of the store (which involves finding and merging the tips of that store's history):

- **`DocStore`**: Uses the internal `Doc` type with **structural merge** by default. When merging concurrent writes to the _same key_ or path, the write associated with the later `Entry` "wins" (LWW), and its value is kept. Writes to different keys are simply combined. Deleted keys (via `delete()`) are tracked with tombstones to ensure deletions propagate properly. Docs marked as **atomic** (via `Doc::atomic()`) use full **Last-Writer-Wins** replacement — the entire Doc replaces its predecessor rather than merging field-by-field. This is used for data that should be treated as a complete unit.

- **`Table<T>`**: Also uses **LWW for updates to the _same row ID_**. If two concurrent operations modify the same row, the later write wins. Inserts of _different_ rows are combined (all inserted rows are kept). A deletion contributes a tombstone to that same row history; do not treat it as permanent removal.

**Note:** The CRDT merge logic happens internally when a `Transaction` loads the initial state of a Store or when a store viewer is created. You typically don't invoke merge logic directly.

<!-- TODO: Add links to specific CRDT literature or more detailed internal docs on merge logic if needed -->

## Future Store Types

Eidetica's architecture allows for adding new Store implementations. Potential future types include:

- **ObjectStore**: For storing large binary blobs.

These are **not yet implemented**. Development is currently focused on the core API and the existing `DocStore` and `Table` types.

<!-- TODO: Update this list if/when new store types become available or development starts -->
