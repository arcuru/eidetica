# Design Documents

These chapters explain implementation choices and tradeoffs. For runnable examples, start with the [User Guide](../user_guide/index.md). An implemented design can also discuss proposed extensions.

## Available Design Documents

### Implemented

- [Authentication](authentication.md) — signed public Transaction commits, direct grants, snapshot-pinned delegation and the limits of unsigned low-level history
- [Synchronization](synchronization.md) — exchanging whole Entries over HTTP or Iroh; selective sync is proposed
- [Verification Model](verification.md) — local verification, pinned settings and disclosure limits
- [Settings Storage](settings_storage.md) — how `_settings` writes pin the causal pre-write frontier
- [Subtree Index](subtree_index.md) — Store registration, configuration and type discovery
- [How a Table reads a snapshot](historical_table_reads.md) — row projections and fallback to history
- [Height Strategy](height_strategy.md) — calculating and validating heights
- [Database Ticket](database_ticket.md) — a database locator with address hints, not an access grant; the `tips` parameter is proposed
- [Accounts](accounts.md) — private Account roots, local logins and application references
- [Key Management](key_management.md) — credential bundles and signers
- [Bootstrap & Access Control](bootstrap.md) — existing grants, manual decisions and explicit retry
- [Error Handling](error_handling.md) — module errors and lossy conversion across the service boundary

### Proposed

- [Local Service and Peer Sync](local_service.md) — keeping local Transactions responsive while another device joins and catches up
- [A Frozen Origin for a Named Store](store_inheritance.md) — application overlays and the verification requirements for native inheritance
