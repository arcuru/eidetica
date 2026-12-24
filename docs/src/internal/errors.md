# Errors

The database uses a custom `Result` (`crate::Result`) and `Error` (`crate::Error`) type hierarchy defined in [`crates/lib/src/lib.rs`](https://github.com/arcuru/eidetica/blob/main/crates/lib/src/lib.rs). Errors are typically propagated up the call stack using `Result`.

The `#[non_exhaustive]` `Error` enum uses a modular approach with structured error types from each component:

- `Io(#[from] std::io::Error)`: Wraps underlying I/O errors from backend operations, filesystem access, or unmapped remote service errors.
- `Serialize(#[from] serde_json::Error)`: Wraps errors occurring during JSON serialization or deserialization.
- `DatabaseCreation { root_id: Box<ID>, source: Box<Error> }`: Post-genesis creation failure retaining the committed root ID and the underlying `Error`.
- `Auth(Box<auth::AuthError>)`: Structured authentication errors with detailed context.
- `Backend(Box<backend::BackendError>)`: Database storage, retrieval, and Store-state errors.
- `Instance(Box<instance::InstanceError>)`: Instance management errors.
- `CRDT(Box<crdt::CRDTError>)`: CRDT operation and merge errors.
- `Store(Box<store::StoreError>)`: Store data access and validation errors.
- `Transaction(Box<transaction::TransactionError>)`: Transaction coordination errors.
- `State(state::StateError)`: Snapshot-bound State read errors (stored inline; `StateError` is a small `Copy` enum).
- `Sync(Box<sync::SyncError>)`: Synchronization and bootstrap errors.
- `Entry(Box<entry::EntryError>)`: Entry structure and serialization errors.
- `Id(Box<entry::id::IdError>)`: Content identifier parsing and validation errors.
- `Account(Box<account::AccountError>)`: Account and credential management errors.

`#[error(transparent)]` delegates display and error sourcing. Conversion with `?` depends on `From`: `Io` and `Serialize` use `#[from]`, while `From<CRDTError>` explicitly boxes the error. See [Error Handling Design](../design/error_handling.md).

## Database Creation Failures

`Error::DatabaseCreation { root_id, source }` adds context when genesis succeeded but a later creation step failed.
`root_id` is the exact committed root, and `source` is the original typed `Error`, also available through the standard error source chain.
`Error::created_database_id()` returns that ID without destructuring the error.
The wrapper reports module `database`; inspect `source` for the underlying error category.

`Database::create` and `create_with_init` attach this context to connected session-key registration failures after genesis.
`AccountSession::create_database`, `create_database_with_init`, and `DatabaseBuilder::build` also retain it for subsequent local tracking, key installation, and sync setup failures.
The wrapper is constructed locally by the SDK, including on connected clients; it does not add a service request or change the wire format.
Pre-genesis failures keep their original error, without a created ID.
A failed commit acknowledgement can still have an unknown outcome; this is not response-loss recovery.

The ID grants no authority and does not imply that tracking, key registration, or sync setup completed.
Repair must use the retained credentials and normal Auth checks, not create a replacement root.
See [Database Sharing](../user_guide/database_management.md#creation-failures) for caller handling.

## Cross-Process Error Propagation

When using the [service (daemon) mode](service.md), errors must cross a Unix socket boundary. The `ServiceError` wire type in [`crates/lib/src/service/error.rs`](https://github.com/arcuru/eidetica/blob/main/crates/lib/src/service/error.rs) captures the originating module (`Error::module()`), discriminant name, and diagnostic message without serializing the `source()` chain. A `LocalStateSyncPending` error also carries the committed Entry ID:

```rust,ignore
pub struct ServiceError {
    pub module: String,  // e.g. "backend"
    pub kind: String,    // e.g. "EntryNotFound"
    pub message: String, // Diagnostic message
    pub committed_entry_id: Option<ID>, // Only for confirmed post-commit reconciliation failure
}
```

Invalid staging capabilities, expired views, and oversized records have explicit backend errors: an expired, foreign, or already-published Store-state token returns `InvalidStoreStateStagingToken`, a cleared or unpublished view returns `InvalidStoreStateView`, and a record that cannot fit below the service frame bound returns `RecordTooLarge`.

On the client, `service_error_to_eidetica_error()` matches `(module, kind)` pairs. Even a recognized variant can lose details: `RecordTooLarge` gets `encoded_bytes: 0`, and `EntryNotInTree` gets default IDs for both the Entry and the tree. Unknown pairs become `Error::Io` with a diagnostic message. Don't assume a classifier such as `is_not_found()` gives identical results locally and remotely.
