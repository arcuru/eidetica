# Eidetica Documentation

Eidetica is an experimental Rust database. An application can store data locally and exchange history with other peers without a central server. APIs and storage formats can change before 1.0; don't assume a migration path.

## What you can do today

1. [Build a SQLite application](user_guide/getting_started.md). Insert, read, update and delete rows in a `Table`, then reopen the file and check the result. A commit records an immutable, content-addressed Entry; deleting a row doesn't erase its history.
2. [Share a database with another peer](user_guide/synchronization_guide.md#two-peer-walkthrough). Request access, approve the new key, retry the join and exchange signed writes over loopback HTTP. A ticket locates the database; it doesn't grant access.
3. [Run a local daemon](user_guide/service.md). Let one process own storage and connect clients over a Unix socket. See the [CLI](user_guide/cli.md) and [container setup](user_guide/docker.md) for first start.

To use the **same Account** on another installation, follow [Linked Accounts and app login](user_guide/linked_accounts.md) instead. [Identity membership](user_guide/identity_guide.md) and permission to write an application's data are separate decisions.

Sync exchanges whole Entries. [Background replication](user_guide/synchronization_guide.md#ongoing-replication) needs configuration and authority; neither delivery time nor connectivity across networks is guaranteed. Selective sync is a [design goal](design/synchronization.md), not a Store filter you can enable.

## Upgrading Eidetica

A successful build doesn't tell you whether two installations can sync or whether the new binary can open your data.

- **Rust API.** We may deliberately break APIs before 1.0. On [docs.rs](https://docs.rs/eidetica), select the `eidetica` version from your `Cargo.lock` and compare it with the target release. Update and test the calls your application uses.
- **Peer sync.** Coordinate the upgrade across all peers that need to sync, including daemons acting as peers. The [peer handshake](internal/sync.md#peer-protocol-compatibility) requires an exact match. A v2 peer and a v3 peer fail that check even for ordinary transfers.
- **Local service.** Upgrade clients and their daemon together. The [service handshake](internal/service.md#wire-protocol) checks its own version and revision (currently v0.2). Both ends must also support the operations you use.

Incompatible wire changes get a new protocol version or revision. Neither handshake negotiates a downgrade. If a version is rejected, install compatible builds on both ends before retrying. Don't rely on mixed-version operation.

**Before opening existing data**, stop all users of the backend and keep a consistent offline backup. Check the [supported migrations and refusals](design/verification.md#persistence-restart-and-forward-migration) for your stored format. SQL and InMemory JSON have separate version counters, independent of the crate and both protocols.

Try the upgrade on a separate copy. Verify the history, authoritative records and access permissions before switching over. If the format is unsupported, keep the original intact and follow the [recovery guidance](user_guide/cli.md#storage-compatibility-and-older-candidate-data). Don't edit version markers or bypass verification or authorization.

## Where to look next

- [User Guide](user_guide/index.md): application concepts, a [Todo tutorial](user_guide/tutorial_todo_app.md) and [code examples](user_guide/examples_snippets.md).
- [Development API](rustdoc/eidetica/index.html): rustdoc built alongside this book. Development examples may use different APIs from your release.
- [Internals](internal/index.md): how the library works and how to contribute.
- [Design documents](design/index.md): implementation decisions and proposals.
