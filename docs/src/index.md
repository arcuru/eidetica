# Eidetica Documentation

Eidetica is an experimental Rust database. An application can store data locally and exchange history with other peers without a central server. APIs and storage formats can change before 1.0; don't assume a migration path.

## What you can do today

1. [Build a SQLite application](user_guide/getting_started.md). Insert, read, update and delete rows in a `Table`, then reopen the file and check the result. A commit records an immutable, content-addressed Entry; deleting a row doesn't erase its history.
2. [Share a database with another peer](user_guide/synchronization_guide.md#two-peer-walkthrough). Request access, approve the new key, retry the join and exchange signed writes over loopback HTTP. A ticket locates the database; it doesn't grant access.
3. [Run a local daemon](user_guide/service.md). Let one process own storage and connect clients over a Unix socket. See the [CLI](user_guide/cli.md) and [container setup](user_guide/docker.md) for first start.

To use the **same Account** on another installation, follow [Linked Accounts and app login](user_guide/linked_accounts.md) instead. [Identity membership](user_guide/identity_guide.md) and permission to write an application's data are separate decisions.

Sync exchanges whole Entries. [Background replication](user_guide/synchronization_guide.md#ongoing-replication) needs configuration and authority; neither delivery time nor connectivity across networks is guaranteed. Selective sync is a [design goal](design/synchronization.md), not a Store filter you can enable.

## Where to look next

- [User Guide](user_guide/index.md): application concepts, a [Todo tutorial](user_guide/tutorial_todo_app.md) and [code examples](user_guide/examples_snippets.md).
- [Development API](rustdoc/eidetica/index.html): rustdoc built alongside this book. For a released dependency, select its version on [docs.rs](https://docs.rs/eidetica); examples for development may use different APIs.
- [Internals](internal/index.md): how the library works and how to contribute.
- [Design documents](design/index.md): implementation decisions and proposals.
