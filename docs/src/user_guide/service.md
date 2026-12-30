# Service (Daemon) Mode

Eidetica can run as a local daemon that serves an Instance to multiple client processes over a Unix domain socket. This allows multiple CLI tools and applications to operate on the same Eidetica data without each process opening its own backend.

## When to Use Daemon Mode

Daemon mode is useful when:

- **Multiple processes** need concurrent access to the same Eidetica data
- **CLI tools** want fast startup without opening a storage backend each time
- **Background sync** should persist across short-lived client sessions
- A **long-running process** manages storage while lightweight clients connect on demand

For single-process applications, `Instance::open_backend()` with a local backend is simpler and has no IPC overhead.

## Starting the Daemon

### CLI

The `eidetica daemon` command starts a service server:

```bash
# Initialize with an explicit administrator (prompts for a password)
eidetica daemon init --username ops

# Start with default socket path and SQLite backend
eidetica daemon

# Specify a custom socket path
mkdir -p -m 700 "$HOME/eidetica-run"
eidetica daemon --socket "$HOME/eidetica-run/my-eidetica.sock"

# Use a specific backend
eidetica daemon --backend postgres --postgres-url "postgresql://user:pass@host/db"
```

For a custom layout, use the same settings for every direct command:

```bash
export EIDETICA_DATA_DIR="$HOME/.local/share/eidetica"
export EIDETICA_CACHE_DIR="$HOME/.cache/eidetica"
eidetica daemon init --username ops
eidetica daemon
# After stopping the daemon:
eidetica info
eidetica db list
```

History/credentials remain in `eidetica.db` under the data directory; only Derived
state uses the cache directory. Native platform defaults apply when no cache
override is set. The NixOS module provisions `/var/cache/eidetica` using systemd
`CacheDirectory`; existing administrator directory permissions are not changed by
the application. Its `cacheBackend` option sets `EIDETICA_CACHE_BACKEND` for a
[separate cache engine](concepts/backends.md#separate-cache-engine), such as a
PostgreSQL backend with a SQLite cache there.
See [SQLite cache storage](concepts/backends.md#disposable-sqlite-cache)
and [Docker](docker.md) for directory layout, separate mounts and offline cleanup.
Do not run direct commands against a live service's owned files; use socket clients.

The daemon prints its socket path on startup and runs until interrupted (SIGINT/SIGTERM).

### Opt-in read-only v1 endpoint

Build the CLI with `cargo build -p eidetica-bin --features service-read-v1` and
start it with `eidetica daemon --read-v1` against an initialized backend. This
serves only authenticated Capture through `eidetica::service::read_v1::ReadClient`
on the protected Unix socket selected by `--socket` or the usual default.
Capture requires a caller-held database key with Read permission and returns a
Verified cut, not Store contents. The socket offers no login or writes.
`--read-v1` alone starts no network listener. It cannot be combined with
`--dashboard`, `--http-sync-bind`, or `--sync-ticket`.

To accept peer sync on the same Instance, explicitly add a separate bind:

```bash
eidetica daemon --read-v1 --read-v1-peer-bind 127.0.0.1:5943
```

This starts the existing HTTP sync protocol (`POST /api/v0`), not a read-only
API. Peers can submit Entries. Starting sync can initialize persistent sync
metadata and starts the background engine, but registers no outbound transport.

Before starting this mode, enable sync for the tracked database in an Account's
[dashboard sync preferences](#dashboard-sync-preferences) on the regular daemon,
then stop that daemon. The new listener does not opt databases into sync.
Without an effective sync preference, local Capture can succeed while a peer
pull with the same key fails. Peers still need database access.

The HTTP listener serves neither the SDK nor
the dashboard. It uses plaintext HTTP, so bind only on a trusted network.
No Iroh listener starts. If either bind fails, the daemon exits without
announcing readiness.

Omit `--read-v1` to keep the regular service used by `Instance::connect`. The
two protocols do not share a listener or fall back to one another.

### Standalone web dashboard

Run `eidetica-dashboard` as a client of a regular headless daemon. Start the
daemon as usual, without `--dashboard`, and pass its printed socket path to
the GUI:

```bash
eidetica-dashboard --socket "$XDG_RUNTIME_DIR/eidetica/service.sock"
# Or from a Nix flake checkout:
nix run .#eidetica-dashboard -- --socket "$XDG_RUNTIME_DIR/eidetica/service.sock"
```

Use the actual absolute socket path if the daemon uses a custom socket or a
different default. The Nix package includes both binaries. The GUI uses the
normal trusted Unix service connection; point it only at a daemon and socket
directory you trust. It neither opens the database files nor starts a sync
listener. You can stop or restart it without stopping the daemon.

Open `http://127.0.0.1:5942` in a browser. The standalone GUI only binds to
loopback (`--host` and `--port` select the local address); it is not intended
for remote publication or a reverse proxy. Use passwords for accounts on a
host shared with other users. Each browser login holds its own unlocked
keys and daemon connection in the GUI process. The daemon sees proofs and
signed operations, not the browser password or unlocked keys. A disabled
local login cannot sign in. Sessions are capped at 32, including sign-ins in
progress, and expire after 15 minutes of inactivity. Logout, expiry and
disconnect end that browser session. Sign in again after a restart; if a
write was interrupted, inspect its outcome before retrying.

The standalone database detail shows the daemon's **verified tips**, not a
count or list of all stored Entries. **Access requests** lists pending
requests on your Account, tracked databases and active Identities where you
hold a direct Admin key. Approval records the decision without changing Auth
when existing access already satisfies the request. Delegated access counts
for ordinary requests, but direct membership requires an active direct key.
If a new grant is needed, writing it and recording the decision are separate
steps. Approval does not replace an existing grant. If the decision is
unconfirmed, check both the target's Auth and the queue before trying again.

### Combined web dashboard

`eidetica daemon --dashboard` also hosts the existing login/dashboard, health,
and stats pages. It listens on exactly the address set by `--dashboard-host`
and `--dashboard-port` (default **127.0.0.1:5942**). The default daemon remains
socket-only for local clients. Both listeners and the sync transports use the **same
Instance/backend**, whether SQLite, PostgreSQL, or in-memory; no separate
`serve` process is needed. The dashboard does not expose the trusted Unix
service RPC. It exposes `/api/v0` only when HTTP peer sync is explicitly
configured to share its bind (see below). If either local listener stops unexpectedly, the daemon stops both, flushes
sync, and exits with an error. Shutdown removes its socket.

The dashboard speaks plain HTTP. For remote access, terminate HTTPS at a
reverse proxy (for example, Traefik) and forward to the dashboard's bind
address, preserving the browser's `Host` and `Origin` headers. Who can reach
the HTTP listener directly is up to the bind address and firewall; with a
proxy on the same host, bind to loopback and leave the port closed.

```nix
services.eidetica = {
  enable = true;
  daemon = true;
  dashboard = true;
  host = "127.0.0.1";
  port = 5942;
  initialPasswordFile = "/run/agenix/eidetica-admin-password";
};
```

Browser sessions persist in daemon memory until logout or restart; cookies are
HttpOnly, SameSite=Strict and host-only, and Secure when the browser origin is
HTTPS. Unlike socket-only mode, dashboard logins decrypt signing keys inside
the daemon's web session memory; do not enable the dashboard if the daemon
must never hold plaintext keys. Every web form POST requires an `Origin` that
matches the request's `Host`; requests without one are rejected.

Socket clients unlock locally instead. The daemon returns the named login's
initial encrypted credential before checking the client's proof of possession.
Only grant socket and backend access to trusted processes, even when each app
has its own login. See the [service security model](../internal/service.md#security-model).

A passwordless account uses the ordinary encrypted bundle with an empty-string password; this provides no meaningful confidentiality against a bundle holder. It can be logged into by **anyone who can reach the
dashboard**: other local users, other hosts if the bind allows it, and web
pages open in a local browser through DNS rebinding. Use passwords for any
account a dashboard can reach. The separately launched `serve` command remains
available for legacy HTTP sync and web deployments.

The Home Manager module creates the data directory but does not initialize the backend. Before first start, run [daemon init](cli.md#daemon-init) with the same backend and data directory.

NixOS and Home Manager modules preserve their `serve` default. Set
`services.eidetica.daemon = true;` to switch to the socket daemon and
`services.eidetica.dashboard = true;` to opt into its dashboard; `host` and
`port` set its bind address and port. A dashboard requires daemon mode. The
NixOS module opens the port when `openFirewall = true` and a web listener
(legacy `serve` or the dashboard) is running; an explicit `httpSyncBind` also
opens that sync port. The NixOS daemon puts its socket
at `dataDir/service.sock` (not in systemd's private `/tmp`); client processes
need owner-approved access to that directory.

### HTTP peer sync

The daemon always registers an HTTP client alongside Iroh. It tries Iroh first
and only falls back to a peer's explicitly configured HTTP address if it cannot
establish an Iroh route. Include an HTTP address in the `--sync-ticket` ticket to
allow this fallback; an address learned from a peer does not enable it. A sync or
authorization error after route selection does not trigger fallback. Outbound HTTP
sync works without an HTTP listener or a dashboard. Inbound HTTP peer sync is opt-in:

```bash
# A separate HTTP sync listener, with no dashboard
eidetica daemon --http-sync-bind 0.0.0.0:5943

# Share one listener between the dashboard and /api/v0
eidetica daemon --dashboard --dashboard-host 127.0.0.1 --dashboard-port 5942 \
  --http-sync-bind 127.0.0.1:5942
```

`--http-sync-bind` (or `EIDETICA_HTTP_SYNC_BIND`) takes an IP address and port;
bracket IPv6 addresses, for example `[::1]:5942`. It binds exactly that address,
with no loopback restriction. When it equals the enabled dashboard bind, one
listener serves both surfaces; otherwise the HTTP transport opens its own
listener, serving only `/api/v0`. HTTP sync does not use browser cookies and
does not require a form `Origin` header. Per-database sync authorization still
applies. Inbound HTTP requests do not register push recipients or their addresses.
Configure those relationships separately if the server should push updates to a peer.
The built-in listener serves plain HTTP. For encrypted HTTP sync, terminate TLS
at a reverse proxy and configure peers with the `https://` origin. A bare
`host:port` means `http://`; outbound plain HTTP sync emits a warning. Iroh and
HTTPS protect the connection in transit; signed sync requests alone do not.

Generated tickets advertise transport-owned listeners, not the shared HTTP
endpoint. To connect over the shared port, supply that HTTP address explicitly
(for example with `DatabaseTicket::with_addresses` and `Address::http`).

During shutdown, socket clients and admitted dashboard requests drain before
the final sync flush. On a shared listener, new dashboard requests receive 503
from the start of draining, while `/api/v0` remains available through the flush.
The shared listener closes afterward, as does the separate HTTP listener.
A dashboard drain timeout leaves the dashboard closed to new requests and is
reported as an error instead of flushing alongside active browser writes.

Both NixOS and Home Manager expose `services.eidetica.httpSyncBind` (default
`null`, HTTP client-only); it requires `daemon = true`. To share the dashboard
port, set it to the same `host:port`, for example:

```nix
services.eidetica = {
  daemon = true;
  dashboard = true;
  host = "127.0.0.1";
  port = 5942;
  httpSyncBind = "127.0.0.1:5942";
};
```

**Migration from `serve`:** setting `daemon = true` does not preserve the inbound
HTTP sync previously served on `port`. Set `httpSyncBind` explicitly to keep it.
Enable `dashboard` too if you want to retain the web pages on that same port;
setting `dashboard` alone does not enable inbound HTTP sync. The NixOS
`openFirewall` opt-in opens the configured HTTP sync port as well as any web
port; Home Manager leaves firewall management to the operator.

### Dashboard Account information

The dashboard distinguishes the stable **Account Root ID** from the
instance-local **Username** and **Login ID**.
Public keys are shown by ID and optional display name; private keys and login
credentials are not displayed.
An Account is a private root database, while an Identity declares keys and
delegation under its own Auth policy; they need not correspond one-to-one.

To open an owned app, sign in with your personal login and choose **Browse
linked Accounts** on the dashboard. The Account list shows names you have
linked under `accounts`. Choose a locally active owner Identity, then open
an Account reference. The signed-in user, acting Identity, and viewed Account
are shown separately. Browsing does not log you in as the app or load its
credentials.

Follow a nested Account or choose a data reference from the viewed Account.
Each opened target needs Read through a delegation to the selected Identity,
even when its parent Account is readable. A missing or unreadable target is
shown as inaccessible or unavailable. The dashboard does not sync it, try
another signer, or follow child references automatically. Use **Back** to
return to the previous Account or **Account list** to choose another Identity.

Data previews use the first ten rows of a selected plain `Table` store. You
can choose another store if the first one has no preview. Oversized values
are omitted, and internal and encrypted stores are not previewed. This is a
view of local data, not a database history browser or a guarantee of sync
freshness. See [Linked Accounts and app login](linked_accounts.md) for setup
and examples of separate Account and data Auth.

Tracked-database list failures are reported separately from an empty list.
A database that cannot be opened remains visible as an unavailable row.
Failed name or Entry reads show an error rather than an empty name or zero count.
The detail page shows locally stored state, not runtime sync health.
In combined mode, it loads the full Entry list before displaying the first 100 IDs.

Self-service registration is disabled.
The login and registration pages explain that the operator creates the initial
account with `eidetica daemon init`; further accounts require an administrator
through the existing Account administration API.
The web interface does not provide an account-creation form.
Use the [linked Account API](linked_accounts.md#provision-an-owned-app-and-log-in) to provision an app and give it a separate ordinary daemon login.

### Dashboard sync preferences

Open a tracked database's detail page to edit **your account's** sync-enabled,
sync-on-commit, and periodic-interval preferences.
Blank interval means the background default; explicit intervals must be positive
whole seconds representable by the server's timer.
Saving retains the recorded key mapping, additional sync properties, and unrelated
account settings.
Only an already tracked database whose recorded key/mapping still authorizes reads
can be updated; this form cannot create a tracking record or repair access.

These are preferences, not global daemon switches or a report of network health.
Native local persistence and daemon reconciliation combine the enabled accounts'
preferences: sync-on-commit uses OR and explicit intervals use the minimum.
Another account can therefore keep requesting sync after you disable it.
Disabling neither cancels in-flight work nor revokes access.
The current background scheduler uses a shared timer, so this is not an exact
per-database deadline.

Requests from one browser session hold its write lock through the complete
read/modify/persist; reads in that session take the corresponding read lock.
Separate logins and socket clients do not share that browser lock.
Native observed-value compare/exchange preserves unrelated local changes;
preferences do not replicate to other installations. This is not distributed
compare-and-swap or stale-form detection.
Saving submits all three displayed preferences, so an older form can replace a
newer edit to those fields. Reload before editing to see current values.
A persistence error or lost response is not proof of rollback: the error page links to
reload the actual preferences before retrying.

### Default Socket Path

If no `--socket` is specified, the daemon uses:

1. `$XDG_RUNTIME_DIR/eidetica/service.sock` (preferred on Linux)
2. `/tmp/eidetica-$USER/service.sock` (fallback)

The `EIDETICA_SOCKET` environment variable can also set the socket path.

### Programmatic

To start a daemon from Rust code, use an already initialized SQLite file with no other owner. Enable `sqlite` and `service` on Eidetica and `sync` on Tokio. For executable server and client examples see `two_service_clients_share_one_sqlite_daemon` in `crates/lib/tests/it/service.rs`.

<!-- Code block ignored: Requires async runtime and Unix socket -->

```rust,ignore
use eidetica::Instance;
use eidetica::service::ServiceServer;
use tokio::sync::watch;

// `Instance::connect` accepts a URL describing the backend; here the
// daemon serves a sqlite file. See the rustdoc for the full URL grammar.
let instance = Instance::connect("sqlite://./my_data.db").await?;

let (shutdown_tx, shutdown_rx) = watch::channel(());
// Binding completes only after the socket is ready to accept clients.
let server = ServiceServer::bind(instance, eidetica::service::default_socket_path()).await?;

// Serve until shutdown_tx is dropped.
server.run(shutdown_rx).await?;
```

## Connecting Clients

Clients reach the daemon by passing a `unix://` URL to `Instance::connect`. With the [Getting Started manifest](getting_started.md#installation), add `service` alongside `sqlite`. Run this inside your async application with the default socket and pass the password you chose for `ops` at `daemon init` as `ops_password: &str`. The empty password below is only for the disposable `alice` account. Create it once, then log in directly on later runs.

`Instance::connect_or_create` with a `unix://` URL also only connects: it does
not initialize storage or start a daemon. If no daemon is listening, the call
fails. On success, it ignores `NewAccount` and returns `(instance, None)`;
initialize and start the daemon separately and log in with an existing account.

<!-- Code block ignored: Requires a running daemon -->

```rust,ignore
use eidetica::Instance;

// Connect to a running daemon
let instance = Instance::connect(eidetica::service::default_socket_url()).await?;

let admin = instance.login_account("ops", ops_password).await?;
admin.admin().await?.create_account(eidetica::NewAccount::passwordless("alice")).await?;
let mut user = instance.login_account("alice", "").await?;

let default_key = user.get_default_key()?;
let db = user.create_database(eidetica::crdt::Doc::new(), &default_key).await?;
```

Use the same Transaction and Store calls as in the [SQLite walkthrough](getting_started.md#working-with-data). The daemon owns verification and [sync](synchronization_guide.md#embedded-sync-and-daemon-owned-sync); the client has no local `Sync` handle.

### Opening and checking a database

`Database::open` reads the root using the connection's session identity, which
may not have access even when your account holds a separate key for the database.
`Database::with_key` attaches a transaction signing key; it does not register
the key or change the handle's service identity. For account-held keys, use
`AccountSession::open_database`, or `open_database_with_key` to select a key
explicitly.

Treat `Instance::has_entry` and `Instance::has_database` as best-effort checks,
not as evidence that data is absent. They use the session identity and return
`false` on denial or I/O failure as well as on a missing entry or an empty tip
snapshot, respectively. Don't use a `false` result to decide to create a
replacement database. Use the scoped, fallible operations that match what you
need to read:

<!-- Code block ignored: Requires a logged-in session and known IDs -->

```rust,ignore
let db = user.open_database(&root_id).await?;
let entry = db.get_entry(&entry_id).await?;
let tips = db.snapshot().await?;
```

`get_entry` checks that the entry belongs to that database. `snapshot` reports
the selected tip frontier, which can be empty even on success. Neither is a
global existence check.

## Importing existing entries

`Database::insert_raw` and `Instance::put_entry` with `VerificationStatus::Unverified` have different success conditions in embedded and connected use:

- **Embedded:** Success means the entry was staged without validation. A later verification pass can accept it, leave it pending if proof such as a parent is missing, or mark it failed if it is definitively invalid.
- **Connected over the Unix socket:** Success means the daemon has verified the submitted entry. If the daemon's pass leaves it pending or rejects it, both cases return `TransactionError::EntryValidationFailed`.

A connected `put_entry` does not forward the caller's verification status or write source.
The daemon stages before verifying, so a verification error does not mean the entry was never stored.
A pending entry can become verified when its missing dependencies arrive. If you have those dependencies, submit them before their descendants where possible.

For embedded batch imports, call `Database::verify` to report what that pass promoted, failed, or left pending.
`Database::verify` is local-only. Connected callers that only need acceptance of a submitted entry already get that acknowledgment from the write.
A separate daemon-side report would serve a different need: an importer that must distinguish pending proof from definitive rejection or report the outcome of a whole verification pass.
Neither write returns that report over the socket.

## Security Model

- **Socket-client keys and passwords stay client-side.** The socket daemon sees only encrypted key material and signed entries from those clients. Password verification and key derivation (Argon2id) happen in the client process. The [combined dashboard](#combined-web-dashboard) instead holds unlocked keys in daemon memory; the [standalone dashboard](#standalone-web-dashboard) holds them in its own process.
- **No plaintext secrets cross the socket.** Authentication operations (user creation, login, key management) run locally in the client. PasswordStore decryption and encrypted-cache materialization are also client-side; a warm encrypted Table point read uses only encrypted point-record requests. Only storage operations (get, put, tips, etc.) are forwarded to the daemon.
- **The socket is a local Unix domain socket.** Access is controlled by filesystem permissions on the socket file. Only processes that can reach the socket path can connect.
- **The socket directory defines who is trusted.** Missing directories are created with mode `0700`; the socket is mode `0660`. An existing parent must be owned by the daemon user, must not be writable by group or others, and cannot be reached through a symlink. Its group, setgid bit, and traversal permissions may grant trusted Unix-group members access.

Any process that can connect gets the existing fully trusted service API.
For cross-user clients, pre-provision an owner-controlled directory with the intended group and setgid/traversal bits; the daemon does not change its ownership or mode.
Shared-writable, sticky, and symlinked layouts are rejected.
An adjacent lock coordinates cooperating daemons, stale sockets are recovered, and graceful or dropped servers remove the socket they bound.

> ⚠️ **The deployment bootstrap fails closed.** Both the NixOS module and
> the published container image refuse to start on a fresh backend unless
> the operator supplies a credential source for the initial admin user.
> This avoids silently creating a passwordless admin that any reachable
> client could use.
>
> **NixOS module** — set exactly one of:
>
> - `services.eidetica.initialPasswordFile = "/path/to/password-file";`
>   (recommended; read via systemd `LoadCredential` so the service user
>   never needs read access to the file itself), or
> - `services.eidetica.allowPasswordlessAdmin = true;` (INSECURE; trusted
>   or LAN deployments only — the module warns at rebuild time when this
>   is combined with a web listener: legacy `serve` or the dashboard).
>
> **Container image** — provide one of, in priority order:
>
> 1. A password file mounted at `/run/secrets/admin_password` (preferred;
>    keeps the password off the process table and out of
>    `docker inspect`).
> 2. `EIDETICA_ADMIN_PASSWORD` env.
> 3. `EIDETICA_ALLOW_PASSWORDLESS_ADMIN=1` env (INSECURE; local/dev only).
>
> Without any of the above the container entrypoint exits 1 with an
> actionable error. To bootstrap your own admin with a password manually,
> run `eidetica daemon init --username <NAME>` against the data directory
> before first start.

## Multiple Clients

Multiple clients can connect to the same daemon simultaneously. Each client maintains its own connection and AccountSession:

<!-- Code block ignored: Requires a running daemon -->

```rust,ignore
// Alternative to the single-client example above, starting before Alice exists.
use eidetica::Instance;
let instance1 = Instance::connect(eidetica::service::default_socket_url()).await?;
let admin = instance1.login_account("ops", ops_password).await?;
admin.admin().await?.create_account(eidetica::NewAccount::passwordless("alice")).await?;

// Client 2 (separate process or task): log in as the user that was just created.
let instance2 = Instance::connect(eidetica::service::default_socket_url()).await?;
let user = instance2.login_account("alice", "").await?;
```

All clients share the same underlying storage through the daemon's backend.

For an example that uses a separate daemon on each peer, see the [Shistory two-daemon walkthrough](https://github.com/arcuru/eidetica/blob/main/examples/shistory/README.md#try-it-with-two-local-daemons).

**Entry verification is owned by the daemon.** Clients do not run their own
verification pass — `update_verification_status` and the verification-status
queries are not exposed over the socket. The daemon's Instance stores synced
entries as `Unverified`, runs `Database::verify()`, and serves reads from the
resulting **Verified frontier**. Every connected client therefore sees the
same default Verified view. A handle can opt into the retained non-Failed
frontier with `.allow_unverified()`; its watches inherit the same scope without
changing the daemon's trust decisions. Store reads derive their own unconsumed tips within that cut,
not just Store data at main tips. Client-signed ordinary writes may branch
without consuming observed tips, but `_settings` pins and write parents retain
exact causal validation. No per-Store status or sparse verification is added.
See [Core Concepts](core_concepts.md) and [service read scope](../internal/service.md#read-scope).

## Permission discovery and admission

`Database::find_sigkeys` discovers candidate signing identities for a public key;
`Database::can_access` compares those candidates with the requested permission.
Embedded discovery includes one-hop delegation. Over the socket, the connection
must be able to read the target's settings, and discovery currently returns only
direct and global candidates. A negative result is not a daemon denial of an
already known delegated identity.

`Database::current_permission` checks the handle's configured identity in the SDK.
On a connected handle, that check cannot resolve delegation using the client's
backend, even when the daemon admits a Read using the same proven identity.
Embedded permission queries pin the Verified frontier even on an
`.allow_unverified()` handle. The connected SDK query instead selects the handle's
read scope, so on an opt-in handle it can fail on incomplete diagnostic settings
history. This does not change the daemon's Verified authority checks. Use the
default read scope for permission queries.

Sharing and ticket helpers on tracked Database handles and
`AccountSession::set_sync_preferences` require the SDK's `current_permission`
check. A connected delegated handle can therefore read the database but still
fail these helpers before changing that login's preferences or requesting a
ticket. A ticket locates a database; it does not grant access.

`Database::verify_entry_signature` is a separate historical check. Over the
socket, the daemon requires current Read on the target and on every database
named in the Entry's delegation path, even if the Entry verifies in embedded mode.

## Retiring a failed connection

Call `instance.remote_connection().unwrap().retire()` to permanently close a
connected Instance's transport, including every clone and Database sharing it.
The synchronous, idempotent call shuts down both socket directions without
waiting for a writer lock, another response, or other handles to drop.
Pending response waits fail with `ConnectionAborted`; blocked frame writes
surface native I/O errors, and queued requests cannot reuse the stream.

Retirement does not roll back server work or prove that a write did not commit.
Keep ownership of started writes, await their results, and reconcile uncertain
outcomes before retrying; the library does not replay them. A response already
delivered may still succeed. Retirement cancels attached watches without waiting
for callback work to finish; it does not cancel or join server operations.

To reconnect, call `Instance::connect` with the socket URL again, log in, and
reopen the required handles. The old Instance and its handles remain retired;
retiring them again does not affect the fresh connection. Local Instances have
no remote connection, so callers supporting both modes should handle `None`
instead of unwrapping.

## Configuration Reference

| Option / Env Var                               | Description                                                                              | Default                                         |
| ---------------------------------------------- | ---------------------------------------------------------------------------------------- | ----------------------------------------------- |
| `--dashboard` / `EIDETICA_DASHBOARD`           | Serve web dashboard alongside socket (boolean)                                           | disabled                                        |
| `--dashboard-host` / `EIDETICA_DASHBOARD_HOST` | Dashboard bind address                                                                   | `127.0.0.1`                                     |
| `--dashboard-port` / `EIDETICA_DASHBOARD_PORT` | Dashboard port                                                                           | `5942`                                          |
| `--socket` / `EIDETICA_SOCKET`                 | Unix socket path                                                                         | See [Default Socket Path](#default-socket-path) |
| `--sync-ticket` / `EIDETICA_SYNC_TICKETS`      | Bootstrap/reconcile a database from a native ticket (repeatable; env is comma-separated) | --                                              |
| `--http-sync-bind` / `EIDETICA_HTTP_SYNC_BIND` | Inbound HTTP sync IP:port; shares an equal enabled dashboard bind                        | disabled (outbound HTTP remains enabled)        |
| `--backend`                                    | Storage backend (`sqlite`, `postgres`, `inmemory`)                                       | `sqlite`                                        |
| `--data-dir`                                   | Data directory for storage files                                                         | Current directory                               |
| `--postgres-url`                               | PostgreSQL connection URL                                                                | --                                              |

## Limitations

- **Sync management is server-side.** The daemon loads persisted sync state, starts its Iroh listener, registers an outbound HTTP client, and keeps syncing without connected service clients. Inbound HTTP requires `--http-sync-bind`. Use `--sync-ticket <TICKET>` for owner-side bootstrap and peer setup; the resulting relationships persist across restart. Connected clients cannot drive this lifecycle over the socket; `enable_sync()` on a remote Instance is a no-op. For `AccountSession::join`, the daemon runs the exchange while the client holds its key and signs. See [ticket bootstrap and retry limits](bootstrap.md#current-recovery-limits) and the [manual second-installation walkthrough](linked_accounts.md#reuse-the-root-on-another-installation). Neither enrolls the daemon's device key. Ongoing private replication needs device-key authorization; a suitable global grant also permits replication. Account tracking changes made through the socket are reconciled by the daemon's Instance callbacks.
- **Unix-only.** The service module requires Unix domain sockets and is not available on Windows.
- **Feature flag required.** The `service` feature must be enabled (included in the default `full` feature set).

Watches deliver an ordered initial Snapshot and latest selected-frontier
updates, asynchronously to commits on both local and connected Instances.
See [Write Callbacks](transactions.md#write-callbacks).
The service protocol is v0.1; clients and daemon must upgrade together.
Legacy v0 connections are rejected rather than falling back to bracket events.

## Advisory leases

`Database::local_lease(name)` coordinates cooperative work only among clients
connected to the same live daemon or handles on the same live embedded Instance.
An embedded Instance and its clones share one implicit client.
Lease state is in memory and is not replicated: separate Instances or daemons
can each grant a lease for the same database root and name.
Names are opaque strings of at most 256 UTF-8 bytes; the key includes the database root.

```rust,no_run
# use eidetica::{Database, Result};
# async fn example(database: &Database) -> Result<()> {
let lease = database.local_lease("runtime");
let guard = lease.wait_acquire().await?;
// Run cooperative work only while the guard and transport remain healthy.
// Select guard.lost() alongside long-running work and stop on loss.
if !guard.is_lost() {
    // Perform an idempotent unit of work, recording progress in the database.
}
guard.release().await?;
# Ok(()) }
```

`try_acquire()` returns `LeaseAcquire::Granted`, `Held`, or `AlreadyHeld`.
A client cannot obtain a second independently releasable grant for the same key.
`wait_acquire()` watches and retries on the client; contenders race without FIFO guarantees.
`status()` and `watch()` expose a holder and an observation generation that can reset between watches.
Neither is an authorization token or a durable fencing term.
A watch may coalesce transitions; dropping it unregisters it.

Remote status/watch require Read permission; acquisition requires Write.
Release requires the active grant on the same connection, including after database
permission revocation.
Dropping a remote guard sends a best-effort release; `release().await` waits for acknowledgment.
After a failed login or between a concurrent login challenge and proof, release can return an authentication error and leave the grant held.
Log in successfully on that connection to retry cleanup, or disconnect it.
An immediate reacquire on the same connection may still see `AlreadyHeld` (`AlreadyExists` with `wait_acquire()`).
Await `release()` instead of dropping the guard when reacquiring on the same connection.
Server-observed disconnect and shutdown clean up that connection's grants and watches.
`guard.lost()` signals local Instance teardown or transport loss, not confirmation that the daemon has freed the grant.
A retained `Database` can keep the socket open after the Instance is gone.
Stop work on loss and drop the guard so cleanup can run; the guard never reconnects or reacquires.
A still-connected stalled holder keeps its grant: there is no TTL or renewal.
Embedded guards release synchronously on drop, and Instance teardown loses all grants.
Restarting an Instance clears lease state.

These leases are advisory, not external exactly-once guarantees.
A paused or disconnected old holder can still finish an already-started effect.
Use idempotency keys and persist progress; stop voluntarily on loss.
Ordinary database writes and replication are not fenced by leases.

## Dashboard access requests

An authenticated dashboard session can open **Manage pending database access requests**
(`/dashboard/requests`).
Only requests for databases where a held, mapped Account key currently has Admin
permission are displayed; instance-admin status alone does not grant this authority.
Each request shows its exact database ID, requester public key, requester-supplied
key name, requested permission/priority and Pending lifecycle state.
A key identifies a cryptographic signer, not an independently verified person.

**Approve exact request** and **Reject request** are explicit same-origin form
submissions bound to both the request ID and database ID.
Approval uses the requested permission and priority, subject to existing Auth rules;
an admin cannot create a higher-priority key than its own.
There is no automatic approval or new device authorization.
Refresh before deciding a stale request: already-decided requests are no longer
in the pending list, and opposite decisions cannot reverse a terminal result.

The requesting dashboard distinguishes pending approval, terminal rejection,
network failure and completed access.
Pending requests require an explicit **Retry request** after approval; they do
not create new Account mappings or preferences.
A successful transfer followed by a local bookkeeping error is reported separately,
not as usable local access: local metadata may have persisted despite the error.
Retry explicitly to repair or inspect the recorded state.
The network wait does not hold the per-session lock, and bookkeeping preserves a
tracked preference/key selection changed while that request was waiting.
This observed-state check is not distributed compare-and-set or background completion.
