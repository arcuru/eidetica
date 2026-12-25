# Structured Stores

`StructuredStore<T>` is an opt-in whole-state Store for applications that supply a Serde value, its CRDT merge, and one exact persisted Type through `StructuredType`.
The persisted formats of `DocStore` and `Table` are unchanged.

```rust,no_run
use eidetica::{Database, Result, Store, crdt::{Doc, Lww}};
use eidetica::store::{StructuredStore, schema::StructuredType};
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
struct Message {
    body: String,
}

struct Messages;
impl StructuredType for Messages {
    const TYPE_ID: &'static str = "example/messages:v0.1";
    type Data = Lww<Message>;
    fn grammar(_configs: &[Doc]) -> Result<Doc> {
        Ok(Doc::new()) // this Type does not use its config
    }
}

# async fn example(db: Database) -> Result<()> {
let tx = db.new_transaction().await?;
let messages = StructuredStore::<Messages>::open(&tx, "messages").await?;
messages.apply(Lww::Set(Message { body: "Hello".into() })).await?;
let id = tx.commit().await?;

let tx = db.new_transaction().await?;
let found = tx.inspect_contribution("messages", &id).await?.unwrap();
assert_eq!(found.type_id, "example/messages:v0.1");
# Ok(())
# }
```

## Choosing row semantics

`LwwTable<T>` is shorthand for `CrdtTable<Lww<T>>`. Both use `table:v0.1`, not the existing `Table<T>` format (`table:v0`). Use a fresh Store name: changing a declaration does not migrate old rows.

```rust,no_run
use eidetica::{Database, Result, Store, crdt::{Doc, Lww}};
use eidetica::store::{CrdtTable, LwwTable};

# async fn example(db: Database) -> Result<()> {
let tx = db.new_transaction().await?;
let rows = LwwTable::<Doc>::open(&tx, "profiles").await?;
let mut profile = Doc::new();
profile.set("name", "Ada");
rows.set("team.1", profile.clone()).await?; // whole Doc, even for nested fields
assert!(rows.delete("team.1").await?);
assert_eq!(rows.get("team.1").await?, None);
assert_eq!(rows.get_value("team.1").await?, Some(Lww::Delete));
rows.set("team.1", profile.clone()).await?; // visible again
let patches = CrdtTable::<Doc>::open(&tx, "patches").await?;
patches.apply("team.1", profile).await?; // Doc merge, not replacement
let mut patch = Doc::new();
patch.set("city", "London");
patches.apply("team.1", patch).await?;
tx.commit().await?;
# Ok(()) }
```

`LwwTable` uses replay order, not wall-clock time. `delete` always writes a tombstone, even when it returns `false`. `insert` generates a UUID. `get` and `scan` hide markers; `get_value` and `scan_values` retain them, including explicit `NoOp`. Scans sort by literal key, including the empty key. Dots never denote paths.

For application payloads implement `store::schema::RowSchema` with a stable `SCHEMA_ID`, plus Clone and structural Serde. For a custom operation implement `CRDT` and `RowOperation` with `type Schema = Self` and an `OPERATION_ID` naming the complete merge contract. Supply deletion through `apply` if the operation supports it. Composition must be associative: concatenating event lists in order works, but replacing the list on every update loses earlier events. `Doc` supports simple structural patches; its delete/scalar/descendant replacement sequences can lose boundaries under batching. Use `LwwTable<Doc>` for full replacements.

The Type checks these two IDs in each contribution's historical config before decoding. Change the corresponding ID for an incompatible change. When initializing a `PasswordStore`, pass the inner table's `default_config()` as the wrapped config. The native contribution is a canonical DAG-CBOR map, not a collection of individually encoded rows. Even a single lookup or update can cost **O(total state)** plus history validation. The existing Table's bounded reads and DocStore's JSON codec are unchanged.

## Replacing and editing a list

Use `ListStore` for one native `List` under a new Store name. It is a built-in `StructuredStore<ListDelta>` and needs no wrapper Doc or application merge code.
`replace` assigns the entire list, even when it is shorter or empty. `edit` applies a sparse patch: send only the positions you want to change, using `Value::Deleted` to remove an element. Sending a full snapshot as an edit also writes every unchanged position.

```rust,no_run
use eidetica::{Database, Result, Store, crdt::doc::List, store::ListStore};

# async fn example(db: Database) -> Result<()> {
let tx = db.new_transaction().await?;
let items = ListStore::open(&tx, "items").await?;
let mut initial = List::new();
initial.push("a");
initial.push("b");
let second = initial.iter_with_positions().nth(1).unwrap().0.clone();
items.replace(initial).await?;

let mut patch = List::new();
patch.insert_at_position(second, "B");
items.edit(patch).await?;
assert_eq!(items.list().await?.unwrap().get(1).unwrap().as_text(), Some("B"));
tx.commit().await?;
# Ok(()) }
```

`list()` returns `None` before the first contribution. After `replace(List::new())` it returns `Some` with an empty list. An empty edit does not clear anything.

Concurrent operations follow Store height, then Entry ID, not arrival order. If one peer clears `[a, b]` and another edits just `b` to `B`, the result is `[B]` when the edit sorts last and `[]` when the clear sorts last.

The Type `liststore:v0.1` ignores config. Its canonical DAG-CBOR values are `{"Replace": list}` or `{"Edit": [patch, ...]}` with native position/value pairs, including tombstones. Edits before the first replacement retain their sequence because regrouping nested values can change their meaning. A replacement discards that prefix and absorbs following edits in order.

This Type does not add a replacement flag to `DocStore` or convert existing values. Lists inside `docstore:v0` still merge positionally. Use a separate name and ensure readers support the new Type before writing it.

## A contribution keeps the Type its writer saw

The Type string is the only version discriminator. A contribution is the Type's native value, with no tag, schema name, or other common framing.
Its Type is the `type` in the Store's `_index` row in **that Entry's own verified main history, including a declaration in the Entry itself**.
Changing a declaration later does not change an earlier contribution, so use a different string for an incompatible grammar or merge.

A writer emits a value of the Type it observes, or the commit fails without publishing anything else it staged.
The check uses the transaction's actual parents and final staged row, so the order of API calls does not matter:

- An offline writer that has only seen `contacts:v0.1` can keep writing it on its own branch. Those values stay `v0.1` after a concurrent change to `v0.2`.
- A `v0.1` writer that has seen `v0.2` is refused. It cannot store its value under the new declaration.

`StructuredStore::declare` states a Type and its complete config from the current Entry on. It adds no value and converts nothing.
Use it to change a Type, or to settle conflicting declarations. Values staged under the previous Type in the same transaction make the commit fail.

If concurrent declarations disagree, or a removal races a declaration, there is no Type. Nothing picks a winner by height, ID, or arrival.
A new contribution there needs an explicit declaration in the same Entry or an earlier one that descends from the conflict. That choice does not repair a contribution already made at the conflict.
Ordinary open checks the verified history before creating a registration. A removal requires an explicit declaration. `Registry::set_subtree_settings` refuses conflicting rows and writes only settings, so an offline settings change does not redeclare an older Type.

## Writes through other Store handles

`DocStore::load` still allows raw reads. Its writes require an unregistered Doc or a DocStore declaration at commit, even if no structured handle was opened.
`Table::load` and `YDoc::load` also allow raw reads. Their writes require either no registration or the corresponding native Type, even when another Store in the transaction uses structured data.
Commit checks every writer of a patch, not just the last handle. It resolves the declaration from verified main history for each changed Store, including legacy dotted paths and unlocked password metadata. System subtrees have no Store registration.

The first native write or settings update for a Store walks its main history. Reopening the Database on the same Instance or authenticated service connection can reuse a checkpoint for the same account session, signer, read identity, root, Store and projection. On a verified linear branch this reads the checkpoint Entry and the suffix since then, including intervening writes to other Stores. The cache retains at most 128 checkpoints per local Instance or service authentication. Eviction, a new session, joins and historical snapshots can require another full walk.

These checkpoints do not accelerate opt-in structured replay. Validating historical contributions can still read the full main history, even on a structured value cache hit. Table lookups are unchanged.

### Migrating existing writers

If your Store uses `DocStore::load` internally, implement `DocStoreDelegate` and switch to `DocStore::load_for::<Self>(txn, name)`. Accept only Type IDs your Store owns and can safely edit as Docs; read compatibility alone is not enough.

In a legacy dotted Store name, `config` is reserved after the first path segment: `team.config.notes` would traverse another row's configuration. Migrate such data to a non-overlapping name rather than treating config as a registration.

A failed commit consumes the transaction, including its clones and Store handles. Start a fresh transaction and restage the intended changes.

## Inspecting and reading

`Transaction::inspect_contribution` reports the Type of one contribution and the Entries that declared it, without decoding the value or having code for that Type.
`UnresolvedType` means the complete history gives no unique Type. `HistoryUnavailable` means the history could not be checked, which is not evidence that no Type exists.

Reading is stricter. It requires every contribution in the Store history it consumes to be of the reader's exact Type, and refuses the whole view otherwise. It does not skip contributions, convert them, or guess from their bytes.
Both peers' branches remain readable on their own. A mixed view needs a Type that supports both, which this Store does not provide.
Ordinary `open` also checks the registered Type, so use `get_store_viewer` or a transaction at an earlier snapshot to read values whose Store has since changed Type.

An Entry with no value for the Store is not a contribution, even if it changes the declaration. An empty view reports `has_source() == false`.
An explicitly written empty value or `Lww::NoOp` is a real contribution. A zero-length payload is malformed for these Types.

## Config belongs to the Type

Eidetica carries a Store's config but does not interpret it. `StructuredType::grammar` receives the config in the history of each contribution and returns whatever distinguishes its row grammar or merge parameters, or an error.
Values with different results are never combined, even under one Type. Return an empty Doc if the config does not matter.
Concurrent config changes are passed as separate values rather than a merged guess, so a Type that cannot resolve them can refuse the combined view.
If a value is staged before its Type is declared, it is taken as encoded for the default config, and the commit fails if the declared config means something else. Declare first when the config matters.
`set_config` changes only the config. It does not declare a Type, and commit refuses the edit if the final Type is not the one whose handle made it.

## Value encoding and compatibility

Values are canonical DAG-CBOR structural Serde data. Nested `Map`, `Lww`, and application values do not need their own byte wrappers or version headers.
Use stable field and variant names and preserve all state needed by later merges. Canonical encoding covers admitted wire values, not arbitrary histories that happen to produce the same application result.

The shared [DAG-CBOR domain](../internal/crdt.md) includes full `i64` and `u64` values. Use `serde_bytes` for byte strings.
`schema::u128_bytes` and `schema::i128_bytes` encode full-width integers as exactly 16 big-endian bytes; `schema::KeyedPairs` encodes non-text-keyed maps as sorted pairs and rejects duplicate encoded keys.

Use the original reader for legacy Stores. Declaring a new Type over one does not adopt its earlier values.
Older software can retain and relay the opaque Entry. These checks are in the typed API and do not change how Entries are verified or synced, so they do not prove that another writer's payload is well formed.

## PasswordStore and cache

For `PasswordStore<StructuredStore<T>>`, initialize or unlock as usual and use `inner()` for typed reads and writes.
Public history shows only the wrapper's Type. `PasswordStore::inspect_contribution` on an unlocked Store reports the inner Type from the protected metadata in that contribution's own history, and `declare_inner` changes the inner Type and config.
If the historical metadata cannot be opened with the unlocked key, it is unavailable. The current inner Type is not used instead. This path does not rotate keys.

New encrypted structured metadata reserves 4096 bytes for the JSON-encoded Type string (including quotes and escapes) before padding the config, so changing the name alone cannot change the ciphertext length. Larger names are refused on write; historical metadata remains readable. This does not conceal whether an Entry has a Store value or a metadata update, the size of the application value, larger configs, or the existing public Store name and DAG shape.

Reads check the captured, verified history before using a cached value. The cache can skip the application fold but not that check; this is a whole-state API, not a bounded row lookup.
The service relays Entries and stores opaque cache bytes under its existing login boundary; it does not decrypt or execute application code.
