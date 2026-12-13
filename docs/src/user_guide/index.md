# User Guide

Start with [Getting Started](getting_started.md) for a complete Rust application, including dependencies and a SQLite file you can reopen. For a larger example, follow the [Todo tutorial](tutorial_todo_app.md).

## Basic Usage Pattern

1. Choose a [backend](concepts/backends.md) such as SQLite. An `Instance` manages storage and local logins. A connected client uses a daemon's backend instead of opening the same file.
2. Use the initial `AccountSession` on a fresh instance or log in on an existing one. [Choose a signing key](authentication_guide.md) to create a logical [Database](concepts/entries_databases.md). Retain its root ID to open it again.
3. In a [Transaction](transactions.md), get named [Stores](concepts/stores.md) such as `DocStore` or `Table<T>`. Stage changes and call `commit()` to record them together in one signed Entry. For a read without a write transaction, use `Database::get_store_viewer`.

See [Core Concepts](core_concepts.md) for the data model and [Code Examples](examples_snippets.md) for individual operations.

## Which connection do you need?

- **Another user needs access to one database:** [share it and issue a ticket](database_management.md), then follow the [two-peer walkthrough](synchronization_guide.md#two-peer-walkthrough). If the request is pending, an authorized administrator must approve it and the requester must retry. See [Bootstrapping](bootstrap.md) for the other outcomes.
- **Another installation needs the same Account:** follow [Linked Accounts and app login](linked_accounts.md#reuse-the-root-on-another-installation). See [Credentials and signers](account_credentials.md) for local access and [Identity membership](identity_guide.md) for delegation.
- **Several local processes need one Instance:** [initialize and start the daemon](service.md#starting-the-daemon), then connect over its socket. Enable the `service` feature if you disabled defaults. The [CLI reference](cli.md) distinguishes daemon and dashboard commands; [Docker](docker.md) covers container first start.
