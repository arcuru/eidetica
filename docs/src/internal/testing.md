# Testing

Most tests are in `tests/it/` as a single integration test binary, following the [matklad pattern](https://matklad.github.io/2021/02/27/delete-cargo-integration-tests.html). Tests validate behavior through public interfaces only.

Unit tests should only be used when integration tests are not feasible or when testing private implementation details.

## Organization

The module structure in `tests/it/` mirrors `src/`. Each module has:

- `mod.rs` for test declarations
- `helpers.rs` for module-specific utilities
- Common helpers in `tests/it/helpers.rs`

## Running Tests

```bash
just test                                                        # Run the suite with SQLite selected
just test sqlite private_cache_admission_is_shared_by_all_builds # Filter to a raw-backend test on SQLite
just test service test_table_basic_crud_operations               # Filter to a test over service RPC (Unix)
```

Pass the backend before the filter. `just test <filter>` without a backend does not set `TEST_BACKEND`. Use the smallest test that exercises the changed path on the affected backend. An in-process service test exercises RPC, but not daemon startup or packaging; use `just nix integration service` when the change needs that smoke test.

The `it` target declares `required-features = ["testing"]`, because it uses
internal hooks — `FixedClock`, `Instance::*_with_clock`, the `testing` module —
that only exist under that feature. Without it cargo skips the target rather than
failing to compile it, so pass `--all-features` (or `--features testing`) when
invoking cargo directly. `just test` and the Nix test packages already do.

The `testing` feature is not in `default` or `full` and must never be taken as a
normal dependency by a workspace member: that would compile the hooks into every
release binary built with `--workspace`. The `release-features` lint fails the
build if `eidetica-bin`'s feature graph ever enables it.

## Backend Matrix Testing

`TEST_BACKEND` selects a test lane, not the backend for every test. Check which fixture the test calls:

| `TEST_BACKEND` | Raw `test_backend()`                       | Service-aware `test_instance*` helpers    |
| -------------- | ------------------------------------------ | ----------------------------------------- |
| Unset or empty | Local InMemory                             | Local InMemory                            |
| `inmemory`     | Local InMemory                             | Local InMemory                            |
| `sqlite`       | Local SQLite (in-memory; `sqlite` feature) | Local InMemory                            |
| `postgres`     | PostgreSQL (`postgres` feature)            | Local InMemory                            |
| `service`      | Local InMemory                             | Private Unix RPC if supported (see below) |

Raw PostgreSQL fixtures connect to `TEST_POSTGRES_URL` (default `postgres://localhost/eidetica_test`) and isolate each backend. The service-aware helpers use RPC only on Unix with the `service` feature and `TEST_BACKEND=service`; otherwise they use local InMemory. RPC fixtures start a fresh in-process daemon backed by InMemory and pass its private `test.sock` path explicitly, without reading `EIDETICA_SOCKET`. For example, `test_table_basic_crud_operations` calls `TestContext::with_database()`, which uses `test_instance_with_user()`: it exercises RPC in the supported service lane, but not SQLite in the SQLite lane.

The `test_local_instance*` helpers, `setup_tree_with_user_key_local()` and `TestContext::with_local_database()` always use local InMemory. Tests that construct their own backends or connect to explicit sockets have their own routing. See [Service Architecture § Testing](./service.md#testing) for the local/wire split.

`just nix integration service` starts the packaged SQLite daemon. Its `test_complete_lifecycle_passwordless` invocation still uses a private in-process daemon and checks account relogin and database reopen, not the packaged socket. The separate `socket_write_visible_to_dashboard` test explicitly connects to `EIDETICA_EXTERNAL_SOCKET`, creates a database and writes its ID to `EIDETICA_EXTERNAL_DB_ID_FILE`. An unreachable socket fails the connection; an unset variable lets the Rust test return early, but the integration requires a nonempty ID file and checks for that ID in the packaged daemon's dashboard, including after restart.

Backend conformance tests cover Store-state record-set separation, private
build invisibility, atomic publication failure, concurrent publication of one
target, derived immutability, half-open binary-key scans, empty and exclusive page
continuation, and lifecycle-safe clearing.
Table cached-state tests instrument local record reads to prove zero reads while
loading a handle, one point lookup for `get`, bounded ordered pages, and
transaction-local put/delete overlays. They also assert that a cold record set
contains one backend record per row while historical Entry deltas remain `Doc`.
Store-state records tests cover a derived clear during an active reader and the
rebuild that follows it, plus the reclaim of the unlinked generation.
Store-state service tests cover publication, reconnect durability,
publication immutability, session scope binding with a refused foreign scope,
shared-cache fallback, byte-verbatim ciphertext, and idle private-build
expiry. Published-view expiry tests use a short view lifetime and keep staging
at its normal five-minute idle lifetime, so a scheduling pause during upload
cannot expire a private build before the view assertions. A separate test checks
that an idle build still publishes while its published view expires. Production
uses the same five-minute idle lifetime for both.
The service Table test asserts that a first point read publishes individual row
records rather than falling back to a whole-`Doc` response.

## Shistory capture tests

Run shistory's service tests with `cargo test -p shistory --all-features --test service`.
The opt-in `shistory/testing` feature adds a hidden `--test-capture-deadline-ms` option.
CLI correctness tests use 30 seconds so runner contention does not turn their
assertions into a latency gate; dedicated deadline tests keep explicit budgets.
Status correctness tests likewise use a 30-second per-lookup budget through the
hidden `--test-status-deadline-ms` option, separate from capture timing.
Dedicated stalled-daemon tests exercise the default and an explicit short override.
Normal builds retain the one-second capture and diagnostic deadlines and do not
accept either test option.
The ignored `populated_sql_capture_profile` test keeps the default deadline and reports
latency separately when explicitly run with `SHISTORY_BASELINE_BIN`.

## Writing Tests

1. Add tests to appropriate module in `tests/it/`
2. Test both happy path and error cases
3. Use helpers from `tests/it/helpers.rs`
4. Follow `test_<component>_<functionality>` naming

## Local-network Iroh sync

For direct-address fixtures, enable Eidetica's `testing` feature in your dev-dependencies and register `IrohTransport::builder().loopback_for_tests(port)` on each peer.
The method is not available in ordinary builds.
It binds only `127.0.0.1`, disables relays, address lookup, port mapping and network probes, and advertises a complete Iroh ticket.
Use `0` for a single lifetime, or resupply the same nonzero UDP port with the same named registration and persisted backend to reuse the ticket after restart.
The port is not persisted, and an occupied port fails startup rather than silently selecting another one.

`test_iroh_mdns_same_host_sync` bootstraps a signed database between two Instances using an endpoint-ID-only ticket, with relays and public address lookup disabled.
It requires multicast, so the sandboxed backend matrix skips it; `nix build .#integration.mdns` runs it explicitly in a LAN-only NixOS VM with no public DNS.
The VM test is part of `just nix full`.
To run it on a multicast-capable host:

```bash
cargo test -p eidetica --all-features --test it test_iroh_mdns_same_host_sync -- --ignored
```

## Ticket-supplied Iroh dial targets

The ignored `test_iroh_ticket_target_*` tests observe the production
`IrohTransport::send_request` ticket decoding and dial path with local listeners.
They characterize attempted dialing, not successful QUIC/relay connections,
database access, or an outbound-target policy.
A malformed-ticket control must produce no UDP traffic; valid tickets must reach
UDP listeners at loopback and private IPv4 literals, and a TCP listener for an
HTTPS relay hostname resolving to a private IPv4 address.
Relays retain the inherited configuration; public address lookup, mDNS, and port
mapping are disabled to remove unrelated discovery traffic.
No production configuration or authorization checks are changed.

On Linux with unprivileged user/network/mount namespaces enabled, build outside
the namespace, then run the cached test runner in a namespace with only loopback
and a private address assigned to it.
The hosts mapping is bind-mounted only inside that mount namespace; no host
configuration or external network is touched.
The tests refuse non-loopback IPv4 routes and fail before dialing if the private
fixture address or hostname mapping is missing.

```bash
# Enter the dev shell (the archive runner needs cargo on PATH).
nix develop
# Build without running the ignored tests on the host network.
nix run .#test-inmemory -- --no-tests pass -E 'test(test_iroh_ticket_target)'
runner=$(nix eval --raw .#apps.x86_64-linux.test-inmemory.program)
hosts=$(mktemp)
printf '127.0.0.1 localhost\n10.77.0.1 ticket-relay.test\n' > "$hosts"
# Remove proxy settings so relay dialing cannot be diverted through a host proxy.
env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy \
  unshare --user --map-root-user --net --mount --propagation private \
  bash -eu -c '
    ip link set lo up
    ip addr add 10.77.0.1/32 dev lo
    mount --bind "$1" /etc/hosts
    ip address show
    ip route show
    # Hide host runtime sockets, including the host-side nscd DNS cache.
    mount -t tmpfs tmpfs /run
    exec "$2" --run-ignored only -E "test(test_iroh_ticket_target)" --success-output immediate
  ' bash "$hosts" "$runner"
rm "$hosts"
```

Both tests have bounded observation windows.
A received datagram or accepted TCP connection proves an attempt before any
application authorization; it does not prove an arbitrary service can be read,
that a relay TLS handshake succeeds, or that any database permissions were bypassed.
These are characterization assertions for the current dependency behavior, not a
requirement to keep allowing such targets if a later policy is adopted.
The normal sandboxed test matrix skips them.

## Multi-instance sync harness

Multi-peer convergence tests build on `eidetica::testing::Cluster` — a harness
for standing up several `Instance`s that sync a shared database, with a
controllable transport and seeded fault-injecting fuzzers. It has its own page:
see [Multi-Instance Test Harness](test_harness.md).
