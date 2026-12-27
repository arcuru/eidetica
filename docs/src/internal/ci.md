# CI/Build Infrastructure

Eidetica uses a CI/build system with GitHub Actions, Forgejo CI, and Nix flakes.

The philosophy for CI is that compute resources are cheap and developer resources (my time) are expensive. CI is used for comprehensive testing, status reporting, security checks, dependency updates, documentation generation, and releasing. In the current setup some of these are run multiple times on several platforms to ensure compatibility and reliability across different environments.

The sync integration suite already includes [seeded delivery-order and link-fault tests](test_harness.md#simulation-fuzzers).
They run by default in the all-feature backend test checks, including the SQLite PR check, but use in-memory peers regardless of `TEST_BACKEND`.
Seeds replay the harness's choices, not OS scheduling.
Continuous deterministic simulation remains future work.

## CI Systems

### GitHub Actions

The primary CI runs on GitHub with these workflows. Main CI and its dependent dev publisher share native workflow concurrency: the running pipeline finishes, and GitHub keeps one replaceable pending pipeline. PRs cancel only superseded runs of the same PR; other branches, manual release publishing and release events do not enter the main dev group:

- **[ci.yml](https://github.com/arcuru/eidetica/blob/main/.github/workflows/ci.yml)**: Main CI pipeline (lint, test, integration tests, docs)
- **[publish.yml](https://github.com/arcuru/eidetica/blob/main/.github/workflows/publish.yml)**: Publish pipeline (container images, release artifact caching, size tracking)
- **[sanitizers.yml](https://github.com/arcuru/eidetica/blob/main/.github/workflows/sanitizers.yml)**: Memory and thread sanitizer checks
- **[benchmarks.yml](https://github.com/arcuru/eidetica/blob/main/.github/workflows/benchmarks.yml)**: Performance benchmarks
- **[coverage.yml](https://github.com/arcuru/eidetica/blob/main/.github/workflows/coverage.yml)**: Multi-backend code coverage tracking via Codecov
- **[deploy-docs.yml](https://github.com/arcuru/eidetica/blob/main/.github/workflows/deploy-docs.yml)**: Documentation deployment to GitHub Pages
- **[release-plz.yml](https://github.com/arcuru/eidetica/blob/main/.github/workflows/release-plz.yml)**: Automated releases and crates.io publishing
- **[mirror.yml](https://github.com/arcuru/eidetica/blob/main/.github/workflows/mirror.yml)**: Forgejo mirror sync (main branch only)
- **[security-audit.yml](https://github.com/arcuru/eidetica/blob/main/.github/workflows/security-audit.yml)**: Daily advisory scanning
- **[cargo-update.yml](https://github.com/arcuru/eidetica/blob/main/.github/workflows/cargo-update.yml)**: Monthly cargo dependency updates
- **[flake-update.yml](https://github.com/arcuru/eidetica/blob/main/.github/workflows/flake-update.yml)**: Monthly Nix flake input updates
- **[actions-update.yml](https://github.com/arcuru/eidetica/blob/main/.github/workflows/actions-update.yml)**: Monthly GitHub Actions version updates
- **[dependency-hold.yml](https://github.com/arcuru/eidetica/blob/main/.github/workflows/dependency-hold.yml)**: Merge gate for dependency PRs
- **[update-hold.yml](https://github.com/arcuru/eidetica/blob/main/.github/workflows/update-hold.yml)**: Automatic hold expiry

#### Pull requests and manual CI

GitHub checks the merge candidate for every base branch, including stacked and draft PRs, when you open or reopen a PR, push changes to its head branch or change its base branch.
After retargeting, look for a fresh `CI (aarch64-linux)` result against the new base. Title or body edits alone produce a separate skipped job without replacing or cancelling that check.

`CI (aarch64-linux)` runs formatting (treefmt), lint (including Clippy), module evaluation, the debug binary build and the complete SQLite backend test suite (`legacyPackages.aarch64-linux.ci-pr`).
SQLite is selected at runtime with `TEST_BACKEND=sqlite`; the test binaries still use all features.
Standalone API documentation, doctests and minimal-feature tests are excluded from this lean PR target.
Main pushes and manual CI runs retain all checks, including documentation, doctests, minimal-feature tests and the full backend suite, on both platforms, plus x86 integration tests.
The full `checks` and `legacyPackages.<system>.ci` targets, individual backend/platform/integration targets and their dependency artifacts are unchanged.
Before merge, use manual full CI on the topic branch only for a named risk the PR checks and smaller targeted checks cannot cover, such as a cross-platform or cross-backend change that needs the combined matrix. Record the reason. Don't dispatch full CI automatically for a PR, stack or handoff. Explicit project check requirements and workflow approval rules still apply.

With authorization and write access to `arcuru/eidetica`, use **Actions → CI → Run workflow** and select the topic branch, not `main`. The run checks that branch's head, not a synthetic merge with `main`. Confirm both check jobs succeeded and the run's head SHA matches the exact PR head under review. A run on an older SHA does not satisfy this check.

ARM checks run on the persistent native ARM64 runner described below.
On main pushes and manual main runs, the hosted x86 job starts only after the ARM job succeeds; it then checks x86 and integration and publishes the outputs it checked from that same store (see [Cache Push Isolation](#cache-push-isolation)).
A failed, cancelled or skipped ARM job stops x86 checks, cache publication and the dev publisher.
Manual runs of other branches check x86 on a hosted runner alongside ARM, without credentials or publication.

Each check job builds its whole target set in one `nix build -L --keep-going` graph with `.github/scripts/ci-checks.sh`, so fresh builds stream their logs.
Afterwards it replays the stored log of every leaf check, named by platform and check (for example `aarch64-linux test.sqlite`), whether the check was just built, substituted or failed.
A replayed log is a retained record, not a rerun: a substituted check's log shows an earlier execution.
Where no log is available it warns explicitly and infers no test result; log reporting never changes the build's exit status.

### Persistent ARM64 Runner

ARM checks run on a self-hosted runner registered to this repository only, with labels `self-hosted, Linux, ARM64, zinc, nix`.
Its single listener runs one Eidetica job at a time; other repositories' runners on the same host are independent and may build concurrently.
The runner uses its own unprivileged account, work directory and registration, and is never shared with another repository.
The host's Nix daemon owns substituters, signature checking and build limits; the runner account is an ordinary untrusted client, not a `trusted-user`, so jobs cannot add substituters or keys.
The store persists between jobs, so unchanged outputs are reused instead of rebuilt.
Jobs receive no secrets, the runner holds no cache signing or upload credentials, and nothing it builds is signed or uploaded.

Public pull requests execute contributor code on this runner, so workflow runs from outside collaborators must require approval before they start (repository **Settings → Actions → General → Approval for running fork pull request workflows from contributors → Require approval for all outside collaborators**).

To provision or verify the runner:

1. Create a dedicated unprivileged user and work directory for Eidetica on the host, separate from any other runner.
2. Register a persistent (non-ephemeral) runner for `arcuru/eidetica` with a fresh registration token and the labels above; do not copy another runner's credentials or configuration.
3. Confirm that `nix config show` as the runner user lists `https://cache.eidetica.dev` and its public key among the daemon's substituters, and that the user is not a trusted user (`nix store ping` reports `Trusted: 0`).
4. Confirm the runner is idle in **Settings → Actions → Runners**, then run CI manually on a branch and check that `CI (aarch64-linux)` runs there, skips Nix installation and replays logs.

### Forgejo CI

A dedicated Forgejo runner provides CI redundancy on [code.jackson.dev](https://code.jackson.dev/arcuru/eidetica). The Forgejo workflows mirror the testing in the GitHub Actions setup with minor adaptations for the Forgejo environment. The lint and test jobs each request their existing Nix targets in a single `nix build` invocation so shared dependencies can be scheduled together; job boundaries and checks are unchanged.

## Nix Flake

The Nix flake defines reproducible builds and CI checks that run identically locally and in CI. `just nix full` builds the existing combined push-CI graph (checks and all integration tests) in one `nix-fast-build` invocation, sharing dependencies and overlapping integration with other checks. `just nix check` runs checks only; `just nix integration` runs all integration tests, including the real daemon smoke test. For one hermetic target, use `just nix test sqlite`, `just nix lint clippy`, `just nix doc links`, or `just nix integration service`. Bare `just nix test` retains the interactive archive runner; `just nix test sqlite` builds the cached Nix check.

- `nix build` - Build the default package
- `nix flake check` - Run all CI checks (audit, clippy, doc, test, etc.)

Backend test checks and interactive runners share one all-feature workspace nextest archive.
Each backend check extracts only the runtime archive and remaps the workspace to its own writable source tree, rather than restoring the Cargo dependency and test build targets.
The minimal-feature check still builds separately, and doctests remain in the documentation checks.

Binary caching via a [nix binary cache](https://wiki.nixos.org/wiki/Binary_Cache) speeds up builds by providing pre-built dependencies. It is located at:

- URL - `https://cache.eidetica.dev`
- Public Key - `cache.eidetica.dev-1:eND5gRJlbnool3ZLCWT2H8kkygWS8JcsU76HYXbWPBI=`

## Nix Package Groups

The Nix flake organizes packages into groups with a consistent pattern:

- `.#<group>.default` — runs a sensible default subset
- `.#<group>.all` — runs ALL items in the group
- `.#<group>.<name>` — runs a specific item

| Group         | Default                       | All                         |
| ------------- | ----------------------------- | --------------------------- |
| `test`        | sqlite                        | all backends                |
| `doc`         | api + test + booktest + links | includes book               |
| `lint`        | all except udeps, minversions | includes udeps, minversions |
| `coverage`    | sqlite                        | all backends                |
| `sanitize`    | asan + lsan                   | includes miri               |
| `integration` | all                           | nixos + container           |
| `eval`        | all                           | nixos + hm                  |

## Interactive Runners

Interactive runners execute commands with live output, accepting additional arguments:

| Command                   | Description                                              |
| ------------------------- | -------------------------------------------------------- |
| `nix run`                 | Run the eidetica binary                                  |
| `nix run .#fix`           | Auto-fix linting issues and format code                  |
| `nix run .#bench`         | Run benchmarks interactively                             |
| `nix run .#coverage`      | Run coverage interactively                               |
| `nix run .#test`          | Run tests (no backend set, override with `TEST_BACKEND`) |
| `nix run .#test-sqlite`   | Run tests with sqlite backend                            |
| `nix run .#test-inmemory` | Run tests with inmemory backend                          |
| `nix run .#test-postgres` | Run tests with postgres backend (Linux)                  |
| `nix run .#test-all`      | Run tests with all backends sequentially                 |

## Code Coverage

Code coverage runs against all storage backends to ensure comprehensive test coverage:

| Backend    | CI  | just                     | Nix                             |
| ---------- | --- | ------------------------ | ------------------------------- |
| SQLite     | ✓   | `just coverage`          | `nix build .#coverage.sqlite`   |
| InMemory   | ✓   | `just coverage inmemory` | `nix build .#coverage.inmemory` |
| PostgreSQL | ✓   | `just coverage postgres` | `nix build .#coverage.postgres` |
| All        | —   | `just coverage all`      | `nix build .#coverage.all`      |

### Local Coverage Commands

```bash
just coverage            # SQLite backend (default)
just coverage inmemory   # InMemory backend
just coverage postgres   # PostgreSQL (starts a container automatically)
just coverage all        # All backends, merged into coverage/lcov.info
```

The `coverage all` command runs all three backends sequentially and merges the LCOV reports using `lcov`. Individual reports are saved as `coverage/lcov-{backend}.info`.

### CI Coverage

GitHub Actions builds coverage for the backends one at a time on the same runner and uploads to [Codecov](https://codecov.io) with backend-specific flags. Codecov automatically merges the reports server-side, providing both combined coverage metrics and per-backend breakdowns.

For local development setup, see [Contributing](contributing.md).

## Dependency Management

Dependencies are managed through purpose-built GitHub Actions workflows rather than third-party tools. Three categories of dependencies are updated monthly, each with a mandatory hold period before merge. A daily security audit catches advisory database updates between dependency cycles.

### Security Audits

The [`security-audit.yml`](https://github.com/arcuru/eidetica/blob/main/.github/workflows/security-audit.yml) workflow runs daily at 06:00 UTC. It executes `cargo deny check advisories` against the RustSec Advisory Database.

- On failure: creates or updates a GitHub issue with the `security` label containing the full advisory output
- On success: auto-closes any existing security advisory issue

The `.config/deny.toml` configuration contains an ignore list for known advisories from transitive dependencies (e.g., unmaintained crates pulled in by iroh). The CI lint target (`nix build .#lint.deny`) checks `bans licenses sources` but not `advisories` — advisories are excluded from regular CI because new advisories appear without code changes and would cause flaky builds. The dedicated daily workflow fills this gap.

### Update Workflows

Three monthly update workflows run on the 1st of each month:

| Workflow                                                                                                  | Branch                | What it updates                     |
| --------------------------------------------------------------------------------------------------------- | --------------------- | ----------------------------------- |
| [`cargo-update.yml`](https://github.com/arcuru/eidetica/blob/main/.github/workflows/cargo-update.yml)     | `deps/cargo-update`   | `Cargo.lock` via `cargo update`     |
| [`flake-update.yml`](https://github.com/arcuru/eidetica/blob/main/.github/workflows/flake-update.yml)     | `deps/flake-update`   | `flake.lock` via `nix flake update` |
| [`actions-update.yml`](https://github.com/arcuru/eidetica/blob/main/.github/workflows/actions-update.yml) | `deps/actions-update` | SHA pins in workflow files          |

Each workflow:

1. Sets up the `deps/` branch (creates new or rebases existing onto main)
2. Runs the update command
3. Checks if anything changed (exits cleanly if not)
4. Commits and pushes with `--force-with-lease` (preserving any existing user commits)
5. Creates a PR (or updates the existing one) with `dependencies` and `on-hold` labels
6. Embeds a `<!-- hold-until: YYYY-MM-DD -->` comment in the PR body; CI handles verification

Shared branch setup and commit/PR logic is extracted into composite actions at `.github/actions/`.

The flake update workflow generates an input diff summary with GitHub compare links for each changed flake input (nixpkgs, crane, fenix, etc.).

The actions update workflow parses `uses:` lines across all `.github/workflows/*.yml` and `.forgejo/workflows/*.yml` files, queries the GitHub API for the latest release of each action, and updates SHA pins in-place. It respects the Forgejo constraint: `actions/checkout` in `.forgejo/` stays at v4.

All three workflows support `workflow_dispatch` for manual triggering with a configurable `hold_days` parameter (default: 7).

### Hold Mechanism

Dependency update PRs are gated by a mandatory hold period to allow time for upstream issues to surface before merging.

The hold system has two components:

**[`dependency-hold.yml`](https://github.com/arcuru/eidetica/blob/main/.github/workflows/dependency-hold.yml)** — A PR status check that runs on every pull request to `main`. For branches that start with `deps/`, it queries the GitHub API for the PR's current labels and fails if the `on-hold` label is present, blocking merge. For all other branches, it passes immediately. Live label queries (rather than event payload data) ensure manual re-runs always see current state. This job name (`Dependency Hold`) is configured as a required status check in branch protection.

**[`update-hold.yml`](https://github.com/arcuru/eidetica/blob/main/.github/workflows/update-hold.yml)** — A daily workflow (07:00 UTC) that scans open PRs with the `on-hold` label. It parses the `<!-- hold-until: YYYY-MM-DD -->` comment from each PR body. When today's date meets or exceeds the hold date, it removes the `on-hold` label, creates a passing `Dependency Hold` check run on the PR's HEAD commit, and posts a comment.

```text
Day 0:  cargo-update.yml creates PR with on-hold label
        dependency-hold.yml → FAIL (on-hold label present, merge blocked)

Day 7:  update-hold.yml removes on-hold label + creates passing check run
        Dependency Hold check → PASS (merge allowed)
```

### Required Setup

The hold mechanism requires repository configuration:

- An `on-hold` label in GitHub repo settings
- A `dependencies` label (for categorization)
- `Dependency Hold` added as a required status check in branch protection for `main` (displayed as `Deps: Hold Gate / Dependency Hold` in the checks UI)

## Secret Management

Secrets are scoped to [GitHub Environments](https://docs.github.com/en/actions/deployment/targeting-different-environments/using-environments-for-deployment) with branch restrictions rather than stored as repo-level secrets. This limits the blast radius of a compromised workflow or action.

### Environments

| Environment    | Secrets                                                                                                                    | Purpose                                          |
| -------------- | -------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------ |
| `publish`      | `NIX_CACHE_ACCESS_KEY_ID`, `NIX_CACHE_SECRET_ACCESS_KEY`, `NIX_CACHE_SIGNING_KEY`, `DOCKERHUB_USERNAME`, `DOCKERHUB_TOKEN` | Release builds, cache push, container publishing |
| `release`      | `DOCKERHUB_USERNAME`, `DOCKERHUB_TOKEN`                                                                                    | Container manifest creation                      |
| `automation`   | `PAT_TOKEN`                                                                                                                | PR creation with elevated permissions            |
| `mirror`       | `GIT_SSH_PRIVATE_KEY`                                                                                                      | Forgejo mirror sync                              |
| _(repo-level)_ | `CODECOV_TOKEN`, `BENCHER_API_TOKEN`                                                                                       | Low-risk upload-only tokens                      |

All environments are restricted to the `main` branch. Low-risk tokens that can only upload metrics or coverage data remain at the repo level.

### Cache Push Isolation

Only the protected main x86 job in CI and the jobs in the publish workflow (`publish.yml`) receive the `publish` environment's cache push credentials and signing key. Other CI check jobs, the ARM runner, coverage and sanitizer jobs remain secretless and read-only.

On trusted main push/manual runs, the main x86 job waits for the ARM checks, then builds the x86 checks and integration tests with the project cache as a substituter. It then lists, without building or fetching anything, the realized flake check outputs and the reusable test artifacts (`legacyPackages.x86_64-linux.test.artifacts`): the nextest archive, plus the Cargo targets when that job compiled the tests rather than substituting them. It also lists locally present Cargo dependency outputs from `legacyPackages.x86_64-linux.ci-deps` (shared debug, CI binary, API docs, minimal tests and release). Substituting a check can leave its build-only inputs absent; publication skips those paths. This happens before any secret enters its environment. Only its final step receives credentials; `.github/scripts/publish-cache.sh` refuses any other repository, event or ref, validates the listed store paths, signs them with `nix store sign` and copies them with `nix copy`. It evaluates and builds nothing, and publishes nothing from pull requests or the ARM runner. Integration test results and ARM check outputs are not published.

The workflow-security lint result retains its source-built zizmor backport in its output closure, so successful protected main publication also caches that exact auditor.
Build-only dependencies are not automatically included when copying a check's output.
This avoids recompiling the auditor after workflow edits once the cache is populated; it does not populate a cold cache before the first successful main check run or bypass any publication gate.

CI calls the reusable publisher only after that job succeeds. That calling job grants `packages: write` and names only the publisher's required secrets. GitHub requires those names to be passed even for environment-scoped secrets; the protected callee environments supply their values and take precedence over caller-level values. The repo-level Bencher token is upload-only. The signing key stays in the protected publishing environment, not in CI check jobs. The publisher rebuilds from source rather than consuming PR artifacts.

### Release Build Integrity

The publish workflow builds artifacts (binary and container image) from source using `--option substituters 'https://cache.nixos.org'`, bypassing the project's own binary cache entirely. This prevents a cache poisoning attack from affecting published artifacts. The from-source results are pushed to the cache afterward. The publisher does not rebuild check outputs: on dev runs, main CI has already published the x86 check outputs from the store that checked them. Its fresh publisher store is separate from that check store, so a cached check output never becomes a release artifact.

## Releasing

Releases are automated via [release-plz](https://release-plz.dev/) and configured in [`.config/release-plz.toml`](https://github.com/arcuru/eidetica/blob/main/.config/release-plz.toml). The process uses unified workspace versioning — all crates share a single version and tags follow the `v<major>.<minor>.<patch>` format.

### Publish Workflow

A single [`publish.yml`](https://github.com/arcuru/eidetica/blob/main/.github/workflows/publish.yml) workflow handles all artifact publishing. It is triggered in three ways:

1. **A dependent job in main CI** (`workflow_call`) — after the ARM checks and then the x86 checks and cache publication succeed, CI calls the dev publisher for the same commit. It pushes `dev`-tagged container images, caches the from-source release artifacts and tracks sizes. The native concurrency group covers CI, both publish architectures and the manifest, with no separate CI-completion queue or revision selector. A manual CI run on main uses the same path; a selected nonmain branch gets full CI without publishing.

2. **After a release is created** (`workflow_dispatch`) — triggered by the release-plz workflow after publishing to crates.io and creating a GitHub release. Accepts a tag name and pushes versioned container images (e.g. `1.2.3`, `1.2`, `latest`). Can also be triggered manually to retry a failed release.

3. **Fallback** (`release: published`) — kept as a fallback trigger in case the release is created with a token that fires events (e.g. a PAT or GitHub App token). Under normal operation, release-plz uses `GITHUB_TOKEN`, which does not fire the `release` event due to a GitHub Actions limitation, so the explicit `workflow_dispatch` from trigger 2 is the primary release path.

### Release Flow

```mermaid
flowchart TD
    A["Trigger release PR
    (manual workflow_dispatch)"] --> B["Review and merge PR
    (human review)"]
    B --> C["CI passes on main"]
    B --> D["release-plz detects
    version bump"]
    C --> E["publish.yml
    (dependent reusable job)"]
    E --> F["Build from source +
    dev images +
    Bencher size tracking"]
    D --> G["Publish to crates.io +
    create GitHub release + tag"]
    G --> H["release-plz dispatches
    publish.yml
    (workflow_dispatch)"]
    H --> I["Build from source + push
    versioned container images"]
```

### Step-by-Step

1. **Trigger a release PR** — Manually run the [`Release-plz`](https://github.com/arcuru/eidetica/blob/main/.github/workflows/release-plz.yml) workflow via GitHub Actions (`Actions` → `Release-plz` → `Run workflow`). This runs `release-plz release-pr`, which:
   - Analyzes commits since the last release to determine the version bump
   - Updates version numbers in `Cargo.toml` files
   - Generates the changelog using release-plz's built-in changelog generator
   - Opens a PR titled `chore: release v<version>` with the `release` label

2. **Review the release PR** — The PR body includes a checklist:
   - Review the version bump (previous → next)
   - Review semver compatibility
   - Edit `CHANGELOG.md` to add custom commentary or highlights
   - Ensure CI passes

   > **Note:** Subsequent pushes to `main` while the PR is open will cause release-plz to update the PR (re-analyze commits, adjust version if needed).

3. **Merge the PR** — Merging triggers two independent pipelines:
   - **[`publish.yml`](https://github.com/arcuru/eidetica/blob/main/.github/workflows/publish.yml)**: CI calls it after both architectures pass on main, within the same native concurrency group. It builds that CI run's commit from source, caches those release artifacts, pushes `dev`-tagged container images and tracks sizes via Bencher.
   - **[`release-plz.yml`](https://github.com/arcuru/eidetica/blob/main/.github/workflows/release-plz.yml)**: Detects the version bump and runs `release-plz release`.

4. **Automatic publishing** — The `release-plz release` job:
   - Publishes the crate to [crates.io](https://crates.io/crates/eidetica) via trusted publishing
   - Creates a GitHub release with tag `v<version>` and a release body containing the changelog, install instructions, and documentation links
   - Dispatches `publish.yml` via `workflow_dispatch` with the release tag name

5. **Container image publishing** — The dispatched `publish.yml` run:
   - Builds Nix binary and OCI container image for x86_64 and aarch64
   - Pushes versioned container images to GHCR and Docker Hub (e.g., `1.2.3`, `1.2`, `latest`)
   - Creates multi-arch manifests
   - Attaches SBOM and provenance attestations
   - Updates Docker Hub repository description

   If this workflow fails partway through, it can be manually retried via `workflow_dispatch` with the release tag name (e.g., `v1.2.3`). The retry checks out the tagged commit to ensure the build matches the release.

### Container Image Tags

| Trigger                | Tags pushed                                                      | Registries        |
| ---------------------- | ---------------------------------------------------------------- | ----------------- |
| CI passes on main      | `dev`                                                            | GHCR + Docker Hub |
| Release (via dispatch) | `<version>`, `<major>.<minor>`, `latest`\* (+ `<major>` for v1+) | GHCR + Docker Hub |

\* `latest` is only pushed when the release is the highest non-prerelease version (determined via the GitHub Releases API). Backport releases for older branches do not overwrite `latest`.

### Configuration

| File                                | Purpose                                           |
| ----------------------------------- | ------------------------------------------------- |
| `.config/release-plz.toml`          | Version strategy, PR/release templates, changelog |
| `.github/workflows/release-plz.yml` | Release automation workflow                       |
| `.github/workflows/publish.yml`     | Artifact building and container image publishing  |

### Notes

- The `release-plz-pr` job only updates an existing release PR on push to main — it does not create new ones automatically. New release cycles are initiated via `workflow_dispatch`.
- All publish runs build artifacts from source without the project's own Nix cache substitution to prevent cache poisoning (see [Release Build Integrity](#release-build-integrity)).
- The dev path exercises the same build and publish jobs as releases. Native concurrency coalesces main pipelines without cancelling a running publish. It does not search for a historically successful revision or promise commit-order scheduling; rerunning an old main workflow can publish its old commit. Dev and independent release runs use separate intermediate base-image tags.
- Pages deployment follows successful completion of the full CI/dev-publish pipeline, so documentation builds can use its published outputs. It does not follow independent release publishes.
