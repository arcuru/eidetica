# Contributing

This guide covers setting up a local development environment for contributing to Eidetica.

## Prerequisites

Eidetica uses [Nix](https://nixos.org/) for reproducible development environments. Install Nix with flakes enabled, or use the [Determinate Systems installer](https://github.com/DeterminateSystems/nix-installer) which enables flakes by default.
The Nix flake provides pinned versions of all development tools: Rust toolchain, cargo-nextest, mdbook, formatters, and more.

If you want to skip Nix, a standard Rust toolchain should be sufficient.
The main project is structured as a Cargo workspace.

## Command Runner

[just](https://github.com/casey/just) provides convenient commands for common workflows.
Commands wrap cargo, nix, and other tools as needed.

```bash
just   # See all available commands
```

### Common Commands

| Command                | Description                                     |
| ---------------------- | ----------------------------------------------- |
| `just dev`             | Fast local tests and Clippy (no separate build) |
| `just build`           | Build all targets explicitly                    |
| `just test`            | Run tests with cargo nextest                    |
| `just lint`            | Linting (clippy, audit, etc.)                   |
| `just fmt`             | Multi-language formatting (writes files)        |
| `just fmt check`       | Nonmutating format and spelling checks          |
| `just ci`              | Full local check-only pipeline                  |
| `just ci nix`          | Push-CI graph: checks and all integrations      |
| `just nix test sqlite` | Hermetic SQLite check only                      |
| `just nix lint clippy` | Hermetic Clippy check only                      |
| `just nix doc links`   | Offline documentation link check                |

### Testing

| Command         | Description                            |
| --------------- | -------------------------------------- |
| `just test`     | Unit and integration tests via nextest |
| `just test doc` | Code examples in `///` doc comments    |
| `just doc test` | Code examples in mdbook documentation  |

## Nix Commands

Direct Nix commands are available when needed:

| Command                    | Description                                            |
| -------------------------- | ------------------------------------------------------ |
| `nix develop`              | Enter the development shell                            |
| `nix build`                | Build the default package                              |
| `nix flake check`          | Run all CI checks                                      |
| `nix build .#test.default` | Run default tests (sqlite)                             |
| `nix build .#test.all`     | Run all tests including all backends                   |
| `nix build .#lint.default` | Run fast lints (clippy, deny, statix...)               |
| `nix run .#test`           | Interactive test runner (override with `TEST_BACKEND`) |
| `nix run .#fix`            | Auto-fix linting issues and format code                |
| `nix run .#bench`          | Run benchmarks interactively                           |
| `nix run .#coverage`       | Run coverage interactively                             |

Packages are organized into groups: `test`, `doc`, `lint`, `coverage`, `sanitize`.
Each group supports `.#<group>.default` (fast), `.#<group>.all` (all), and `.#<group>.<name>` (specific).
See [CI/Build Infrastructure](ci.md) for details.

Binary caching via a [binary cache](https://cache.eidetica.dev) speeds up builds by providing pre-built dependencies.

## Benchmarks

Criterion benchmarks live in `crates/lib/benches/`. Run them with `nix run .#bench`, or a
single target with `cargo bench --bench backend_benchmarks`. CI runs `cargo bench --workspace`
weekly and uploads the results to Bencher. The Monday 06:00 UTC job fails on a benchmark or
upload error, or when Bencher detects latency more than 50% above the mean of the last
3–8 samples. Check the failed step first: a failed suite does not upload partial results.

Run `cargo bench --bench history` to compare 16 and 1,024 unrelated commits on SQLite and
the Unix socket service. Each write gets a fresh copy of the same checkpointed history.
`cold_capture` measures client open, passwordless login, Database open and a Table insert
through commit. The other writes start at transaction creation. The join has two 32-commit
branches above the shared history. Warm reads open fresh viewers after priming the Store.
These are cold application caches, not cold OS pages or process startup measurements.

For deterministic counts, run `cargo test -p eidetica --all-features --test it native_capture_and_warm_read -- --nocapture`.
The regular integration suite bounds socket requests for writes and warm reads, and Entry
loads and traversals for warm reads. The in-memory server still walks history on commit;
the test reports its write loads separately rather than assuming constant work.

Sample size is set per harness — 30 for `backend_benchmarks`, 50 for `benchmarks` — and
`--sample-size N` overrides it:

```bash
cargo bench --bench backend_benchmarks -- --sample-size 60
```

Two groups build a large tree in every iteration's setup, so they fall back to a reduced
sample size of 10 when the flag is absent: `large_tree_operations` and `get_tree_from_tips`.
Each announces that on stderr. Results are noisy at that size — pass `--sample-size` when a
number needs to be trusted, and note that the tracked history for those two groups was
collected at 10 samples, so it is not comparable with a larger run.

## Development Workflow

Build the smallest useful end-to-end slice and exercise it through a real caller.
When changing a Rust API, identify, migrate and test affected callers rather
than adding speculative compatibility shims. Coordinate with the owners of
external callers.

For incompatible wire changes, bump the protocol version or revision. Reject
unsupported versions explicitly and test that rejection. Preserve stored history
and data integrity without weakening authorization or verification. Document
[upgrade steps](../index.md#upgrading-eidetica) and remaining limitations.

1. Enter the dev shell with `nix develop` or direnv. While editing, run [focused tests](testing.md#running-tests) for the affected behavior and backend in the same worktree.
2. For an ordinary Rust candidate, run `just dev` once (SQLite tests and all-target Clippy), plus `just fmt check`. No separate `just build` is needed. For backend-specific changes, add only the coverage missing from those checks: the smallest test that exercises the affected backend or integration.
3. For docs-only changes, check Markdown formatting with Prettier on the changed files and check the links. `just doc links` checks the rendered book offline, including links to generated API docs. If runnable examples change, test those examples too.

Record the commands, results and tested revision at handoff. Reuse results when the checked inputs are unchanged; after edits or a rebase, rerun the checks affected by the delta. Don't repeat checks just because the change was handed off.

## CI Integration

`just ci` and `just ci nix` are broader checks, not routine follow-ups to `just dev`. See [CI/Build Infrastructure](ci.md#pull-requests-and-manual-ci) for PR coverage and when to request full CI.
