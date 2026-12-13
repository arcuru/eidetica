# Overview

This section contains documentation for developers and those who want to understand the full system and technology behind Eidetica. It covers architecture, internals, and development practices.

**If you want to contribute**, start with the [Contributing guide](contributing.md) for development environment setup and workflow.

## Architecture Overview

Eidetica is a decentralized database designed to "Remember Everything."

The system is built on a foundation of content-addressable entries organized in databases, with a pluggable backend system for storage. `Entry` objects are immutable and contain Tree/SubTree structures that form the Merkle-DAG, with integrated authentication using Ed25519 digital signatures to verify the integrity of the data and its history. Database and Store abstractions over these internal structures help to translate those concepts into something more familiar to developers.

Start with [Terminology](terminology.md) and [DAG Structure](dag.md). Main parents record observations. Ordinary Store parents consume contributions and can leave observed tips outstanding; `_settings` requires the exact causal pre-write frontier. See [Store-parent frontiers](../design/verification.md#store-parent-frontiers) and [historical Table reads](../design/historical_table_reads.md).

Other key subsystems include:

- [Sync](sync.md): Merkle-CRDT based peer-to-peer synchronization
- [Service (Daemon)](service.md): Local daemon mode for multi-process access over Unix domain sockets
- [Authentication](authentication.md): signed public Transaction commits and verification of Entry history
- [Credentials and signers](account_credentials.md): local access to an Account
- [Bootstrap](bootstrap.md): how peers request and approve database access
- [Encryption](encryption.md): PasswordStore formats, cache encryption, and security boundaries
- [Errors](errors.md): Which error details survive a service call

## API Reference

For detailed API documentation, see the [rustdoc API reference](../rustdoc/eidetica/index.html) (development version) or [docs.rs/eidetica](https://docs.rs/eidetica) (choose the matching published version, which may differ from development).
