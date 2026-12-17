# CLI Reference

The `eidetica` binary provides a server and management commands for inspecting and operating on Eidetica instances.

## Commands

### `serve` (default)

Starts the Eidetica server with HTTP and sync endpoints. On fresh storage, run [daemon init](#daemon-init) first with the same backend and data directory. For unattended initialization, supply `EIDETICA_ADMIN_PASSWORD`; the interactive prompt needs a terminal, not redirected stdin.

Running `eidetica` with no subcommand is equivalent to `eidetica serve`. This default is likely to change in the future. Do not run `serve` alongside `daemon` on the same SQLite backend.

```bash
eidetica serve [OPTIONS]
```

| Option           | Short | Default     | Env Var                 | Description                                                     |
| ---------------- | ----- | ----------- | ----------------------- | --------------------------------------------------------------- |
| `--port`         | `-p`  | `5942`      | `EIDETICA_PORT`         | Port to listen on                                               |
| `--host`         |       | `0.0.0.0`   | `EIDETICA_HOST`         | Bind address                                                    |
| `--backend`      | `-b`  | `sqlite`    | `EIDETICA_BACKEND`      | Storage backend (`sqlite`, `postgres`, `inmemory`)              |
| `--data-dir`     | `-d`  | current dir | `EIDETICA_DATA_DIR`     | Data directory for storage files                                |
| `--postgres-url` |       | —           | `EIDETICA_POSTGRES_URL` | PostgreSQL connection URL (required when backend is `postgres`) |

### `health`

Checks the health of a running Eidetica server by querying its `/health` endpoint. This is an HTTP check: it applies to `serve` and the optional web dashboard, not to the socket-only `daemon`, which has no HTTP listener (confirm that the daemon is up by its startup log line printing the socket path, or by connecting a socket client).

```bash
eidetica health [URL] [OPTIONS]
```

| Argument/Option | Short | Default                 | Description                                              |
| --------------- | ----- | ----------------------- | -------------------------------------------------------- |
| `URL`           |       | `http://127.0.0.1:5942` | URL of the server to check (appends `/health` if needed) |
| `--timeout`     | `-t`  | `5`                     | Timeout in seconds                                       |

Both `http://` and `https://` URLs are supported. If the URL doesn't already end with `/health`, it is appended automatically.

Exits with code 0 on success, code 1 on failure.

### `info`

Displays instance information: device ID, storage backend, user count, and database count.

```bash
eidetica info [OPTIONS]
```

| Option           | Short | Default     | Env Var                 | Description                      |
| ---------------- | ----- | ----------- | ----------------------- | -------------------------------- |
| `--backend`      | `-b`  | `sqlite`    | `EIDETICA_BACKEND`      | Storage backend                  |
| `--data-dir`     | `-d`  | current dir | `EIDETICA_DATA_DIR`     | Data directory for storage files |
| `--postgres-url` |       | —           | `EIDETICA_POSTGRES_URL` | PostgreSQL connection URL        |

Example output:

```text
Device ID:   a1b2c3d4-...
Backend:     sqlite (./eidetica.db)
Users:       2
Databases:   5
```

### `daemon init`

Initialises a fresh Eidetica instance on the chosen backend with an initial admin user. The first user created on an instance is automatically granted Admin on the system databases. Fails if the backend already has an instance on it.

```bash
eidetica daemon [BACKEND OPTIONS] init --username <NAME> [--password <PASS> | --passwordless]
```

| Option           | Default | Env Var                   | Description                                                        |
| ---------------- | ------- | ------------------------- | ------------------------------------------------------------------ |
| `--username`     | —       | —                         | **Required.** Initial admin username. No default.                  |
| `--password`     | —       | `EIDETICA_ADMIN_PASSWORD` | Optional. Prompts twice on a terminal unless passwordless.         |
| `--passwordless` | off     | —                         | Use an empty password (same encrypted storage as `--password ""`). |

`--username` has no default: operators must spell it out so no static credential ships by accident. `--passwordless` is shorthand for `--password ""`, not a different storage mode or a required insecure-use acknowledgement. The explicit flag, password environment variable and interactive prompt all accept an empty string; leaving the option unset prompts rather than silently choosing a password. Empty and nonempty strings use the same encrypted bundle and KDF, but empty-string wrapping provides no meaningful confidentiality against a bundle holder.

Examples:

```bash
# Interactive password prompt:
eidetica daemon --data-dir /var/lib/eidetica init --username ops

# Non-interactive (e.g. CI provisioning):
EIDETICA_ADMIN_PASSWORD=… eidetica daemon --data-dir /var/lib/eidetica init --username ops

# Embedded / single-user dev workflow:
eidetica daemon --data-dir ~/.local/share/eidetica init --username me --passwordless
```

Backend options (`--backend`, `--data-dir`, `--postgres-url`, `--cache-backend`,
`--cache-dir`, `--cache-bytes`, `--cache-namespaces`) go before the `init` subcommand and are shared with `daemon` (see below).

### `daemon`

Runs the Eidetica service daemon against an already-initialised backend. Fails with a pointer at `daemon init` if the backend hasn't been initialised yet. Multiple client processes can connect to the running daemon over the Unix socket to share the same backend storage.

```bash
eidetica daemon [OPTIONS]
```

| Option             | Short | Default       | Env Var                   | Description                                                     |
| ------------------ | ----- | ------------- | ------------------------- | --------------------------------------------------------------- |
| `--dashboard`      |       | off           | `EIDETICA_DASHBOARD`      | Enable web dashboard (never service RPC)                        |
| `--dashboard-host` |       | `127.0.0.1`   | `EIDETICA_DASHBOARD_HOST` | Dashboard bind address (only with `--dashboard`)                |
| `--dashboard-port` |       | `5942`        | `EIDETICA_DASHBOARD_PORT` | Dashboard port (only with `--dashboard`)                        |
| `--http-sync-bind` |       | disabled      | `EIDETICA_HTTP_SYNC_BIND` | Inbound HTTP sync IP:port; shares an equal dashboard bind       |
| `--socket`         | `-s`  | auto-detected | `EIDETICA_SOCKET`         | Unix socket path (see [Service Mode](service.md) for defaults)  |
| `--backend`        | `-b`  | `sqlite`      | `EIDETICA_BACKEND`        | Storage backend (`sqlite`, `postgres`, `inmemory`)              |
| `--data-dir`       | `-d`  | current dir   | `EIDETICA_DATA_DIR`       | Data directory for storage files                                |
| `--postgres-url`   |       | —             | `EIDETICA_POSTGRES_URL`   | PostgreSQL connection URL (required when backend is `postgres`) |
| `--cache-backend`  |       | primary's own | `EIDETICA_CACHE_BACKEND`  | Derived-cache engine (`sqlite`, `inmemory`)                     |

`--cache-backend` selects where disposable Derived state lives, independently of
`--backend`. Omitted, each backend keeps its own cache: a SQLite file for `sqlite`,
PostgreSQL tables for `postgres`, memory for `inmemory`. `--cache-backend sqlite`
with `--backend postgres` uses the instance-key SQLite file in the cache directory
described below; `--cache-backend inmemory` keeps Derived state in process memory
for `sqlite` or `postgres`. A split primary retains no Derived state of its own.
PostgreSQL reclaims Derived rows from an earlier configuration on open; a SQLite
primary leaves its earlier cache file untouched, so remove it offline if unwanted.
`--backend inmemory --cache-backend sqlite` is refused: a persistent cache must
not outlive an in-memory primary. Use the same selection for commands that use the cache.
See [Separate cache engine](concepts/backends.md#separate-cache-engine).

SQLite commands also accept `--cache-dir` (`EIDETICA_CACHE_DIR`), an application
directory rather than a SQLite filename. The default is the native platform
cache location, with an `eidetica` subdirectory. Each initialized instance uses
its existing device public key as a filesystem-safe filename. Initialization uses
memory until complete metadata exists; the next open creates its disk cache.
Use the same override for `daemon init`, `daemon`, `serve`, `info`, `db list`,
reset and repair. It applies to a SQLite primary's own cache and to
`--cache-backend sqlite`; other configurations do not use it.
See [SQLite cache storage](concepts/backends.md#disposable-sqlite-cache) for exact
platform defaults, permissions, sensitive contents and offline cleanup.

Commands that use the cache also accept `--cache-bytes`
(`EIDETICA_CACHE_BYTES`) and `--cache-namespaces`
(`EIDETICA_CACHE_NAMESPACES`, default `1024`). They bound the selected cache
engine. The byte defaults are `268435456` for an in-memory cache and `4294967296`
for a file-backed SQL cache. These count live derived
record key/value payload, not total memory or physical disk use. Zero disables
retention; oversized derived materializations use history instead. The daemon
installs these bounds before startup trim; remote clients cannot override them.
See [cache retention](../internal/cache.md#retention-and-verification-boundaries)
for reader-generation costs and legacy-client limits.

The daemon runs until interrupted with SIGINT or SIGTERM. Clients connect using `Instance::connect("unix://...")`. See [Service (Daemon) Mode](service.md) for full documentation.

### `maintain`

Checkpoint the WAL of a stopped SQLite instance's `eidetica.db`. Stop the
daemon or server and other database users first. The command takes the same
exclusive storage claim as the daemon; it does not send a service request.

```bash
eidetica maintain --data-dir /var/lib/eidetica
eidetica maintain --data-dir /var/lib/eidetica --vacuum
```

Maintenance does not open, create, or trim the Derived cache file. Cache options
are accepted for compatibility but ignored, and no platform cache location is needed.

Use `--vacuum` only to reclaim space after a large deletion: SQLite rewrites the
file and needs extra free disk space. The command checkpoints after the rewrite.
`--json` reports the WAL page count and backfilled page count at the passive
sample, along with whether the truncating checkpoint succeeded. These are not
counts of pages newly written by this command.

While running, `daemon` and `serve` check the SQLite history WAL in the
background, first one minute after startup and then hourly. They try to
truncate a WAL of at least 4 MiB without waiting for a reader or writer to
release its lock. If the backend is busy, they try again at the next pass.
They do not run full `VACUUM` or maintain the separate Derived cache file.

### `account` (offline account maintenance)

Stop the daemon and any other process using the store first. Account maintenance
requires exclusive ownership of an existing SQLite or PostgreSQL instance. Use
the daemon's storage flags, including `--device-key-dir` if configured. JSON
InMemory stores are not supported. These commands do not use the daemon socket.

```bash
eidetica account --data-dir ./data --username alice inventory --json
eidetica account --data-dir ./data --username alice grant-admin bob
eidetica account --data-dir ./data --username bob revoke-admin alice
eidetica account --data-dir ./data --username alice change-password
```

Inventory reports login IDs, names, status, Account roots and public login keys.
It lists active direct admin keys on each system tree separately (including keys
with no login, but excluding the instance device key). Inventory does not change
roles or credentials; signing in uses the usual login bookkeeping.

Grant a replacement admin first, then sign in as that distinct login to revoke
the old login's admin role. Self-demotion and changes to a named login whose
signing key is shared by another login are refused. The two system trees commit
separately. If a change is interrupted, inspect inventory and rerun the command
as a login with admin on both trees. Revocation does not remove the login, its
Account, or access to tracked application databases.

Passwords are prompted without echo. On Unix, `--password-file` (before the
subcommand) and `change-password --new-password-file` accept files owned by the
invoking user with mode `0400` or `0600`. Each must contain one nonempty UTF-8
line, at most 4096 bytes including an optional trailing newline. Passwordless
logins use an empty response at the current-password prompt. These commands take
no plaintext passwords in arguments or environment variables.

`change-password` rewraps stored credentials, not the password file itself.
After success, update or replace any private client password files before
restarting clients. The login ID, keys, Account root and tracked databases stay
the same. Rewrapping does not invalidate already unlocked keys or old backups.

To rotate an ordinary login's signing key, read its current public key from
`inventory`. If it holds instance admin on either system tree, first use a
separate admin login to demote it. A login that shares its key with another
login or does not have direct Admin on its Account cannot rotate this way.

```bash
eidetica account --data-dir ./data --username alice stage-key-rotation --old-key "$old"
eidetica account --data-dir ./data --username alice finish-key-rotation --old-key "$old" --new-key "$new"
```

Set `$new` to the public key printed by the first command. Keep both public IDs.
The second command grants the replacement the old key's direct Account role,
switches the native login anchor, then revokes the old direct grant. If you lose
the first command's output, rerun it with the **original** old ID; it returns the
same replacement. If finishing is interrupted, rerun the second command with
the same pair and the current password, even if inventory now shows the new ID.
A finished pair remains retryable until another rotation is staged.

Only one rotation may be pending per installation. Finish it before starting
the daemon, enabling sync, registering logins, changing instance-admin roles,
or downgrading to a release that does not understand the rotation record. Keep
independent changes to the Account's Auth paused until completion; a conflicting
grant causes rotation to stop rather than overwrite it. Grant instance admin
again separately if needed.

Rotation keeps the login ID, Account root and tracked database mappings. The
old key stays in the local bundle for existing mappings; rotation does not
revoke independent database or Identity access, public access, historical
signatures or copies of private keys. Use separate Auth maintenance on those
targets if the old key is no longer trusted.

### `db list`

Lists all user-created databases with their root IDs and tip counts. System databases are excluded.

```bash
eidetica db list [OPTIONS]
```

| Option           | Short | Default     | Env Var                 | Description                      |
| ---------------- | ----- | ----------- | ----------------------- | -------------------------------- |
| `--backend`      | `-b`  | `sqlite`    | `EIDETICA_BACKEND`      | Storage backend                  |
| `--data-dir`     | `-d`  | current dir | `EIDETICA_DATA_DIR`     | Data directory for storage files |
| `--postgres-url` |       | —           | `EIDETICA_POSTGRES_URL` | PostgreSQL connection URL        |

Example output:

```text
ROOT ID         TIPS
abc123def456    5
xyz789uvw012    2
```

## Global Flags

| Flag     | Description                                          |
| -------- | ---------------------------------------------------- |
| `--json` | Output in JSON format instead of human-readable text |

The `--json` flag works with `info` and `db list`.

## Storage Backends

| Backend    | Description                     | Storage Location                  |
| ---------- | ------------------------------- | --------------------------------- |
| `sqlite`   | SQLite database (default)       | `eidetica.db` in data directory   |
| `postgres` | PostgreSQL database             | Specified by `--postgres-url`     |
| `inmemory` | In-memory with JSON persistence | `eidetica.json` in data directory |

### Disposable device-key store trial

On Unix, `--device-key-dir` (or `EIDETICA_DEVICE_KEY_DIR`)
keeps the SQLite instance's device signing key in a separate file. Leave the option
unset for an existing instance. This is an opt-in trial for fresh, disposable data:

```bash
trial=$(mktemp -d)
install -d -m 0700 "$trial/credentials"
export EIDETICA_DATA_DIR="$trial/data"
export EIDETICA_CACHE_DIR="$trial/cache"
export EIDETICA_DEVICE_KEY_DIR="$trial/credentials"
eidetica daemon --backend sqlite init --username trial --passwordless
eidetica daemon --backend sqlite --socket "$trial/service.sock"
```

Use the same device-key directory on each start and when running `info` or
`db list`. The daemon refuses a missing, invalid or mismatched key. Do not put the
credential file in the cache directory or delete it to retry startup. See
[Device signing key trial](../internal/account_credentials.md#device-signing-key-trial)
for scope and recovery limits.

## Environment Variables

| Variable                  | Description                                                             | Default           |
| ------------------------- | ----------------------------------------------------------------------- | ----------------- |
| `EIDETICA_SOCKET`         | Unix socket path for daemon mode (`daemon`)                             | auto-detected     |
| `EIDETICA_HTTP_SYNC_BIND` | Inbound HTTP peer sync bind (`daemon`); outbound HTTP is always enabled | disabled          |
| `EIDETICA_PORT`           | Port for the HTTP server (`serve`)                                      | `5942`            |
| `EIDETICA_HOST`           | Bind address (`serve`)                                                  | `0.0.0.0`         |
| `EIDETICA_BACKEND`        | Storage backend (`sqlite`, `postgres`, `inmemory`)                      | `sqlite`          |
| `EIDETICA_DATA_DIR`       | Directory for database and data files                                   | current directory |
| `EIDETICA_DEVICE_KEY_DIR` | Separate device-key directory for a disposable SQLite trial             | unset             |
| `EIDETICA_POSTGRES_URL`   | PostgreSQL connection URL                                               | —                 |

Command-line flags take precedence over environment variables.

## Examples

```bash
# Choose one server on an initialized backend. Defaults: SQLite, port 5942.
eidetica

# Start with PostgreSQL backend on a custom port
eidetica serve --port 8080 --backend postgres \
  --postgres-url "postgresql://user:pass@host/db"

# In a second terminal, check the default server (use the actual listener port)
eidetica health http://127.0.0.1:5942

# Stop the server before opening its SQLite backend directly.
# Show instance info as JSON
eidetica info --json

# List databases from a specific data directory
eidetica db list --data-dir /var/lib/eidetica

# Start a daemon for shared multi-process access
install -d -m 0700 "$XDG_RUNTIME_DIR/eidetica"
eidetica daemon --socket "$XDG_RUNTIME_DIR/eidetica/service.sock"
```

### `db reset-local-verification` (offline trust reset)

**Before adopting changed Store-parent, height or authorization verification
rules on retained history**, stop the daemon/server and all writers and readers, back up the database,
then run the reset with the same backend configuration as the instance:

```bash
eidetica db reset-local-verification --backend sqlite --data-dir /var/lib/eidetica --confirm
# Or: --backend inmemory --data-dir <directory containing eidetica.json>
# Or: --backend postgres --postgres-url <instance connection URL>
```

The command does not run during startup or schema migration. **Skipping it can
leave old `Verified` labels trusted under the new rules, or retain `Failed`
labels from a superseded ordinary-Store exact-frontier rule.** The reset is
explicit and operator-managed, not an automatic trust-policy change. It resets _all_
local statuses (`Verified` and `Failed` included) to `Unverified`, clears the
retained Verified frontier in the same step, discards
derived and incomplete Store-state namespaces, and keeps every immutable Entry
and authoritative Store state. It does not verify entries itself. Start the new
version only after the command succeeds, and follow the
[re-verification procedure below](#re-verification-after-reset-or-incomplete-proof)
before relying on reads. Access/sync can attempt verification but does not promise
to acquire or settle delegated dependencies automatically. Verification is
prefix-closed: until ancestors verify, descendants remain `Unverified`.
If any reset step fails, leave the service stopped, diagnose and retry the
command; do not trust the old status labels. An in-memory persistence file
must exist and parse successfully; a missing or corrupt file is never treated
as an empty instance by this command.

SQLite discards its separate disposable cache first, then commits status and
retained-frontier changes together in H. A failure can leave a cold cache even
when labels roll back; leave the service stopped and retry. PostgreSQL retains
its single-transaction status/cache reset. With `--cache-backend`, the selected
cache is discarded first, then the primary resets; the same cold-cache outcome
applies on failure.
The persisted in-memory backend writes a replacement JSON snapshot by atomic
rename on POSIX; if writing fails before rename, the old file remains in
place. Run the command with no other process or API user of the backend:
the normal online `clear_derived_store_state` retains a generation for live
readers, whereas the trust reset deliberately drops it. The in-memory JSON
persistence path has no cross-process ownership lock. On platforms without
atomic replacement rename, take an offline backup and verify the reopened
file before starting the service.

### `db repair-verification` (offline conservative repair)

Stop all users of the backend and make an offline backup first, just as for reset.
Select an existing database and one tree explicitly:

```bash
eidetica db repair-verification --backend sqlite --data-dir /var/lib/eidetica --tree <ROOT_ID> --confirm
# Or: --backend inmemory --data-dir <directory containing eidetica.json>
# Or: --backend postgres --postgres-url <instance connection URL>
```

Repair preserves valid Verified history and existing Failed decisions, demotes only
inconsistent Verified entries and their dependent region to Unverified, and rebuilds
the tree's Verified tips atomically. Missing or foreign parents cannot establish trust;
malformed immutable data and storage errors abort without partial status/tip changes.
The printed demotion count is not a count of successfully verified entries.
Repeat repair is idempotent. Entries, authoritative Store records, and the independent
materialization cache are not cleared. Use the SDK re-verification procedure below
when missing ancestors arrive; repair never promotes entries.

`BackendImpl::repair_verification` exposes the same maintenance operation locally.
Custom backends must implement atomic repair or return an explicit unsupported error.
There is no service-wire repair endpoint. Unlike repair, reset clears **all** local
trust decisions and disposable state. Neither command creates a missing persistence
file or treats corrupt JSON as an empty instance.

#### Storage compatibility and older candidate data

SQL schema and InMemory persistence versions are independent internal integer
format counters, not release versions or stability levels. SQL currently uses `6`
and InMemory uses `4`. Mainline SQL `0` migrates directly to `6`; unversioned or
explicit `_v: 0` InMemory files reconstruct retained state on load and write `4`
on next save. SQL `4` reconstructs the non-Failed frontier on upgrade, and the
v6 upgrade rebuilds raw main and Store tips once. JSON `3` reconstructs only the
non-Failed frontier and child counts. These upgrades preserve account records and trust state.
The v0 upgrade reuses conservative repair, not cryptographic re-verification.
SQL schema, version and any label/tip changes commit together. Clean current-format opens load
persisted tips without a history scan. See the canonical
[supported migration matrix](../design/verification.md#persistence-restart-and-forward-migration).
The unreleased version-1 prefix-tracking format is **unsupported** and refused before
SQL schema initialization; InMemory version-1 files are also refused.
A trust reset does **not** convert that schema or file format.

For an old candidate instance, keep it stopped and retain an untouched offline
backup (including SQLite WAL/SHM files when present, or a consistent PostgreSQL
backup). Do not edit its version marker, drop tables, or overwrite the original.
A supported recovery path is to restore a known mainline-format backup into a
**separate** location and let the new version migrate that copy, then reverify and
compare required Entries and authoritative records before changing application paths.
Alternatively create a separate empty current-format instance and repopulate it through
normal ingest/replication from a complete trusted source, followed by verification.
That is recreation, not conversion: instance-local credentials and authoritative
Store records are not guaranteed to replicate. If either is irreplaceable and no
mainline backup exists, keep the old copy and stop for an explicit recovery plan.
The migration fixtures verify mainline-copy repair and old-format refusal; no
in-place version-1 conversion or automatic deletion is provided.

#### Upgrading a verification-only version-2 database

Existing tips-only version-2 SQL databases migrate atomically to **version 5**,
adding `size_bytes` and `last_access_tick` when absent and backfilling record
sizes once. Version `3` adds empty native local-account storage without copying or
deleting legacy keys. Versions `2`, `3` and `4` all add non-Failed tips without
changing trust labels or Verified tips. Only the v0 transition repairs verification
closure. Derived InMemory records and recency remain ephemeral.

Stop all users of the backend and retain a consistent offline backup before
upgrading. Snapshot digest keys miss old-key cache rows and rebuild from immutable
Entries; old keys are never relabelled. SQLite moves only Derived storage to a
separate disposable file and discards its legacy in-history cache rows. Exclusive startup reclaims abandoned and
retired derived generations, seeds recency and enforces the configured budget
before exposing storage. This does not require a trust reset.

Older SQL constructors refuse the version-5 marker; older InMemory readers refuse
version-4 files. Binary rollback
requires restoring a compatible pre-upgrade backup in a separate location, not
lowering the marker or opening an unsupported layout with old software. Malformed,
newer and unsupported version-1/prefix layouts are refused. No rollout or deployed
client/server compatibility inventory is implied by these migration checks.

### Re-verification after reset or incomplete proof

There is currently **no `db verify` CLI subcommand** and the reset command does
not run verification. Use a local SDK maintenance process with the same backend,
without a concurrent daemon or other backend owner. `Database::verify()` is a
node-local operation, not a client RPC to a connected service instance.

1. After a successful reset, open the backend with the new version. Keep normal
   consumers stopped until you have inspected the rebuilt trust state.
2. Make the immutable main/settings histories and claimed/configured delegated
   snapshots available through ordinary replication or the application's ingest
   API. Reset preserves any Entries already present; it does not fetch missing ones.
3. Explicitly verify delegated databases first, starting with their own
   dependencies, then retry the primary database. Repeat only after a known
   dependency arrives or verifies; running the primary pass alone cannot settle
   a present-but-`Unverified` delegated proof.
4. Inspect the returned `VerifyReport` and the default Verified-frontier reads.
   `failed` and `still_unverified` describe entries considered in that pass,
   not an inventory of all stored failures. A later empty report does not prove
   the whole history is healthy. Record unresolved dependency IDs and rejected
   branches rather than declaring recovery complete from a zero-error return.

For example, on an already opened **local** `Instance`, with the relevant roots
ordered dependency-first:

```rust,no_run
# use eidetica::{Database, Instance, ID};
# async fn reverify(instance: &Instance, roots_dependency_first: &[ID]) -> eidetica::Result<()> {
for root in roots_dependency_first {
    let database = Database::open(instance, root).await?;
    let report = database.verify().await?;
    println!("{root}: {report:?}");
    println!("visible tips: {:?}", database.snapshot().await?);
}
# Ok(())
# }
```

A missing or present-but-`Unverified` dependency leaves the dependent entry
`Unverified` and invisible to default reads. A proven invalid snapshot, signature
or causal pin is `Failed`, not a dependency to fetch; ordinary retry does not
clear that verdict. Operational storage errors should be diagnosed before retry.
Do not manually set statuses to `Verified` or clear only the derived cache to
force progress. An offline trust reset clears previous `Failed` decisions too,
but the same invalid immutable entry will be rejected again under the new rules.

The supported manual sequence is exercised by
`test_delegated_entry_synced_unverified_then_verified`, including reset and
rebuild on the local backend matrix. Sync automatically acquires required
historical proof from the same peer and verifies dependencies before retrying parents,
including dependencies already present but Unverified. The manual sequence
remains available when peers cannot supply the proof.
See the [causal authorization contract](../design/authentication.md#delegated-database-references)
for pointer rewinds, effective removal and the nested-floor recovery limitation.
