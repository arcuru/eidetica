# Test packages for different backends
{
  craneLib,
  debugArgs,
  binCiArgs,
  minimalDebugArgs,
  baseArgs,
  pkgs,
  lib,
}: let
  # Args for CI checks (no progress bar for cleaner logs)
  nextestCheckArgs = "--no-fail-fast --show-progress=none";
  # Args for interactive runners (progress bar, only show failures)
  nextestRunnerArgs = "--no-fail-fast --show-progress=bar --status-level fail";

  # Runtime-only output, shared by backend checks, interactive runners and VMs.
  test-archive = testCheckArtifacts.archive;

  # Helper to create backend-specific test runners
  # These are lightweight shell scripts that run tests from the cached archive
  mkTestRunner = {
    name,
    backend ? null,
    extraEnv ? "",
    extraDeps ? [],
    preRun ? "",
  }:
    pkgs.writeShellApplication {
      inherit name;
      runtimeInputs = [pkgs.cargo-nextest] ++ extraDeps;
      text = ''
        ${lib.optionalString (backend != null) "export TEST_BACKEND=${backend}"}
        ${extraEnv}
        ${preRun}
        # Determine workspace directory for tests
        # Use current directory if it has Cargo.toml (project checkout)
        # Otherwise fall back to nix source (for pure nix builds)
        if [[ -f "./Cargo.toml" ]]; then
          NEXTEST_WORKSPACE="$(pwd)"
        else
          echo "Warning: Not in a project directory. Tests requiring source files may fail." >&2
          NEXTEST_WORKSPACE="${baseArgs.src}"
        fi
        cargo-nextest nextest run \
          --archive-file ${test-archive}/archive.tar.zst \
          --workspace-remap "$NEXTEST_WORKSPACE" \
          ${nextestRunnerArgs} \
          "$@"
      '';
    };

  # Interactive test runners (for nix run .#test-runner-*)
  test-runner-default = mkTestRunner {name = "test-runner-default";};

  test-runner-inmemory = mkTestRunner {
    name = "test-runner-inmemory";
    backend = "inmemory";
  };

  test-runner-sqlite = mkTestRunner {
    name = "test-runner-sqlite";
    backend = "sqlite";
  };

  test-runner-service = mkTestRunner {
    name = "test-runner-service";
    backend = "service";
  };

  test-runner-postgres = mkTestRunner {
    name = "test-runner-postgres";
    backend = "postgres";
    extraDeps = [pkgs.postgresql];
    preRun = ''
      TMPDIR="''${TMPDIR:-/tmp}"
      # Allocate our own directory so failed setup cannot stop an existing server.
      PGDATA=$(mktemp -d "$TMPDIR/pgdata-XXXXXX")
      export PGDATA
      export PGHOST="$TMPDIR"
      export PGDATABASE="eidetica_test"

      # Install before setup: nextest and createdb can both fail after startup.
      cleanup() {
        pg_ctl -D "$PGDATA" stop > /dev/null 2>&1 || true
      }
      trap cleanup EXIT
      trap 'exit 129' HUP
      trap 'exit 130' INT
      trap 'exit 143' TERM

      # Suppress postgres output
      initdb --no-locale --encoding=UTF8 --auth=trust > /dev/null 2>&1
      pg_ctl start -o "-k $TMPDIR -h '''" -l "$PGDATA/postgres.log" > /dev/null 2>&1
      createdb "$PGDATABASE" > /dev/null 2>&1

      TEST_POSTGRES_URL="postgres://$(whoami)@localhost/$PGDATABASE?host=$TMPDIR"
      export TEST_POSTGRES_URL
    '';
  };

  # Runner that executes all backends sequentially
  test-runner-all = pkgs.writeShellApplication {
    name = "test-runner-all";
    runtimeInputs = [pkgs.cargo-nextest pkgs.postgresql];
    text = ''
      echo "=== Running inmemory backend tests ==="
      ${test-runner-inmemory}/bin/test-runner-inmemory "$@"

      echo ""
      echo "=== Running sqlite backend tests ==="
      ${test-runner-sqlite}/bin/test-runner-sqlite "$@"

      ${lib.optionalString pkgs.stdenv.isLinux ''
        echo ""
        echo "=== Running service backend tests ==="
        ${test-runner-service}/bin/test-runner-service "$@"

        echo ""
        echo "=== Running postgres backend tests ==="
        ${test-runner-postgres}/bin/test-runner-postgres "$@"
      ''}

      echo ""
      echo "=== All backend tests completed ==="
    '';
  };

  # Compile and archive once, before the Cargo targets are compressed for reuse.
  # Keep the build artifacts in out and only the runtime archive in archive.
  testCheckArtifacts = craneLib.mkCargoDerivation (debugArgs
    // {
      pname = "test-check-artifacts";
      outputs = ["out" "archive"];
      # The archive must not retain Cargo targets through an unused $out/lib RPATH.
      NIX_NO_SELF_RPATH = 1;
      buildPhaseCargoCommand = "cargo nextest archive --archive-file archive.tar.zst --workspace --all-features";
      nativeBuildInputs = baseArgs.nativeBuildInputs ++ [pkgs.cargo-nextest];
      doInstallCargoArtifacts = true;
      installPhaseCommand = ''
        mkdir -p $out $archive
        cp archive.tar.zst $archive/
      '';
    });

  # Run the same workspace tests from the runtime-only archive, without unpacking
  # the dependency and test Cargo targets for every backend (as in Crane partitions).
  testCheckArgs =
    baseArgs
    // {
      cargoArtifacts = null;
      cargoVendorDir = null;
      doInstallCargoArtifacts = false;
      CARGO_PROFILE = "";
      cargoNextestExtraArgs = "--archive-file ${test-archive}/archive.tar.zst --workspace-remap . ${nextestCheckArgs}";
      # Keep the runtime archive reachable when successful checks warm the cache.
      installPhaseCommand = ''
        mkdir -p $out
        ln -s ${test-archive}/archive.tar.zst $out/archive.tar.zst
      '';
    };

  # CI check derivations (hermetic, for nix flake check)
  test-check-inmemory = craneLib.cargoNextest (testCheckArgs
    // {
      pname = "test-check-inmemory";
      TEST_BACKEND = "inmemory";
    });

  # Start long cases from late binaries while there is still other work to
  # fill the remaining slots. Priority changes order, not test selection.
  sqliteSchedule = pkgs.writeText "sqlite-nextest.toml" ''
    [[profile.default.overrides]]
    filter = 'test(=cli_sqlite_repair_preserves_valid_history_and_refuses_missing_or_corrupt_targets) | test(=populated_sql_capture_has_bounded_cold_requests)'
    priority = 1
  '';

  test-check-sqlite = craneLib.cargoNextest (testCheckArgs
    // {
      pname = "test-check-sqlite";
      TEST_BACKEND = "sqlite";
      cargoNextestExtraArgs = "${testCheckArgs.cargoNextestExtraArgs} --tool-config-file eidetica:${sqliteSchedule}";
    });

  test-check-minimal = craneLib.cargoNextest (minimalDebugArgs
    // {
      pname = "test-check-minimal";
      cargoNextestExtraArgs = nextestCheckArgs;
      # Leaf check: nothing consumes its target directory, and Cargo's
      # bookkeeping files make that archive differ between identical builds.
      doInstallCargoArtifacts = false;
    });

  # Service backend check (Linux only, requires Unix sockets)
  test-check-service = craneLib.cargoNextest (testCheckArgs
    // {
      pname = "test-check-service";
      TEST_BACKEND = "service";
    });

  test-check-shistory-hooks = craneLib.mkCargoDerivation (debugArgs
    // {
      pname = "test-check-shistory-hooks";
      inherit (binCiArgs) cargoArtifacts;
      nativeBuildInputs = baseArgs.nativeBuildInputs ++ [pkgs.python3 pkgs.zsh];
      cargoExtraArgs = "-p shistory";
      buildPhaseCargoCommand = "cargo build -p shistory";
      doCheck = true;
      src = lib.cleanSourceWith {
        src = ../..;
        filter = path: type:
          (baseArgs.src.filter path type)
          || builtins.match ".*/examples/shistory/tests/hooks\\.zsh" (toString path) != null
          || builtins.match ".*/examples/shistory/shistory\\.zsh" (toString path) != null;
      };
      checkPhase = ''
        runHook preCheck
        export SHISTORY_REAL_BIN="$PWD/target/debug/shistory"
        zsh -d -f "$PWD/examples/shistory/tests/hooks.zsh" | tee summary
        grep -Fx 'hook checks: 13 passed; 0 failed' summary
        runHook postCheck
      '';
      installPhase = "mkdir -p $out";
    });

  # PostgreSQL backend check (Linux only)
  test-check-postgres = craneLib.cargoNextest (testCheckArgs
    // {
      pname = "test-check-postgres";
      TEST_BACKEND = "postgres";
      # Keep concurrent isolated test pools within the disposable server's
      # default max_connections limit (100) on high-core hosts.
      cargoNextestExtraArgs = "${testCheckArgs.cargoNextestExtraArgs} --test-threads 8";
      nativeBuildInputs =
        baseArgs.nativeBuildInputs
        ++ [
          pkgs.postgresql
        ];
      preCheck = ''
        export PGDATA="$TMPDIR/pgdata"
        export PGHOST="$TMPDIR"
        export PGDATABASE="eidetica_test"

        initdb --no-locale --encoding=UTF8 --auth=trust
        pg_ctl start -o "-k $TMPDIR -h '''"
        createdb $PGDATABASE

        export TEST_POSTGRES_URL="postgres://$(whoami)@localhost/$PGDATABASE?host=$TMPDIR"
      '';
      postCheck = ''
        pg_ctl stop || true
      '';
    });
in {
  # Common build artifacts (compiled test binaries, shared by builds and runners)
  artifacts = testCheckArtifacts;

  # Nextest archive (portable test binary archive for runners and integration tests)
  archive = test-archive;

  # Source tree (for --workspace-remap in archive-based test runs)
  inherit (baseArgs) src;

  # CI build derivations (for nix build .#test.<backend>)
  builds =
    {
      inmemory = test-check-inmemory;
      sqlite = test-check-sqlite;
      minimal = test-check-minimal;
      shistory-hooks = test-check-shistory-hooks;
    }
    // lib.optionalAttrs pkgs.stdenv.isLinux {
      service = test-check-service;
      postgres = test-check-postgres;
    };

  # Default subset for nix flake check / nix build .#test.default
  defaults = {
    sqlite = test-check-sqlite;
  };

  # Interactive runners (for nix run .#test-<backend>)
  runners =
    {
      default = test-runner-default;
      inmemory = test-runner-inmemory;
      sqlite = test-runner-sqlite;
      all = test-runner-all;
    }
    // lib.optionalAttrs pkgs.stdenv.isLinux {
      service = test-runner-service;
      postgres = test-runner-postgres;
    };
}
