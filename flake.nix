{
  description = "Eidetica: Remember Everything";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";

    crane.url = "github:ipetkov/crane";

    # Needed because rust-overlay, normally used by crane, doesn't have llvm-tools for coverage
    fenix = {
      url = "github:nix-community/fenix";
      inputs.nixpkgs.follows = "nixpkgs";
      inputs.rust-analyzer-src.follows = "";
    };

    # Flake helper for better organization with modules
    flake-parts = {
      url = "github:hercules-ci/flake-parts";
      inputs.nixpkgs-lib.follows = "nixpkgs";
    };

    # For creating a universal `nix fmt`
    treefmt-nix = {
      url = "github:numtide/treefmt-nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  # Binary cache configuration
  nixConfig = {
    extra-substituters = ["https://cache.eidetica.dev"];
    extra-trusted-public-keys = ["cache.eidetica.dev-1:eND5gRJlbnool3ZLCWT2H8kkygWS8JcsU76HYXbWPBI="];
  };

  outputs = inputs @ {flake-parts, ...}:
    flake-parts.lib.mkFlake {inherit inputs;} {
      # Import flakes that have a flake-parts module
      imports = [
        inputs.flake-parts.flakeModules.easyOverlay
        inputs.treefmt-nix.flakeModule
      ];

      # System-level outputs (not per-system)
      flake = {
        nixosModules = {
          default = import ./nix/nixos-module.nix;
          eidetica = import ./nix/nixos-module.nix;
        };

        homeManagerModules = {
          default = import ./nix/home-manager.nix;
          eidetica = import ./nix/home-manager.nix;
        };
      };

      # x86_64-darwin is omitted: nixpkgs 26.11 dropped support for it.
      systems = [
        "aarch64-linux"
        "x86_64-linux"
        "aarch64-darwin"
      ];

      perSystem = {
        config,
        system,
        pkgs,
        lib,
        ...
      }: let
        # Import toolchain setup
        toolchain = import ./nix/toolchain.nix {inherit inputs system pkgs;};
        inherit
          (toolchain)
          fenixStable
          fenixNightly
          toolChainStable
          toolChainNightly
          rustSrc
          craneLib
          craneLibNightly
          baseArgs
          baseArgsNightly
          releaseArgs
          releaseCargoExtraArgs
          benchArgs
          debugArgs
          minimalDebugArgs
          binDebugArgs
          binCiArgs
          docApiArgs
          debugArgsNightly
          asanArgs
          lsanArgs
          ;

        # Shared helpers for package definitions
        eidLib = import ./nix/lib.nix {
          inherit pkgs lib;
          defaultToolchain = toolChainStable;
        };

        # Import package groups
        mainPkgs = import ./nix/packages/main.nix {inherit craneLib releaseArgs binDebugArgs binCiArgs;};

        testPkgs = import ./nix/packages/test.nix {inherit craneLib debugArgs binCiArgs minimalDebugArgs baseArgs pkgs lib;};
        coveragePkgs = import ./nix/packages/coverage.nix {inherit craneLibNightly baseArgsNightly fenixNightly toolChainNightly eidLib pkgs lib;};
        sanitizePkgs = import ./nix/packages/sanitize.nix {inherit craneLibNightly debugArgsNightly asanArgs lsanArgs fenixNightly pkgs lib;};
        docPkgs = import ./nix/packages/doc.nix {inherit craneLib debugArgs docApiArgs pkgs lib;};
        lintPkgs = import ./nix/packages/lint.nix {
          inherit craneLib craneLibNightly baseArgs baseArgsNightly debugArgs releaseCargoExtraArgs eidLib pkgs lib;
          treefmtWrapper = config.treefmt.build.wrapper;
        };
        benchPkgs = import ./nix/packages/bench.nix {inherit craneLib benchArgs eidLib;};

        # Import other modules
        containerPkgs = import ./nix/container.nix {
          inherit pkgs;
          inherit (mainPkgs) eidetica-bin;
        };

        nixTests = import ./nix/tests.nix {
          inherit pkgs lib testPkgs;
          inherit (mainPkgs) eidetica-bin;
          eidetica-image = containerPkgs.image;
          nixosModule = import ./nix/nixos-module.nix;
          homeManagerModule = import ./nix/home-manager.nix;
        };

        # Helper to create aggregate packages. An aggregate has no build log
        # of its own, so CI replays its named constituents' logs instead.
        mkAggregate = name: packages:
          pkgs.symlinkJoin {
            inherit name;
            paths = builtins.attrValues packages;
            passthru.constituents = packages;
          };
        mkAll = name: mkAggregate "${name}-all";
      in {
        # Hierarchical package structure via legacyPackages
        # Pattern: nix build .#<group>.<target> for specific targets
        #          nix build .#<group>.default for sensible default
        #          nix build .#<group>.all for all targets in group
        #          nix run .#<group>.<target> for interactive runners (via apps)
        legacyPackages = {
          # Test packages - nested structure with .default and .all aggregates
          # nix build .#test.default (sqlite), .#test.sqlite, .#test.all
          test =
            testPkgs.builds
            // {
              default = testPkgs.builds.sqlite;
              all = mkAll "test" testPkgs.builds;
              inherit (testPkgs) artifacts;
            };

          # Bench package - nix build .#bench runs hermetic benchmarks
          # nix run .#bench for interactive benchmarks
          bench =
            benchPkgs.builds.default
            // {
              inherit (benchPkgs) artifacts;
            };

          # Coverage group - nix build .#coverage.default (sqlite), .#coverage.sqlite, .#coverage.all
          coverage =
            coveragePkgs.builds
            // {
              default = mkAll "coverage" coveragePkgs.defaults;
              all = mkAll "coverage" coveragePkgs.builds;
              inherit (coveragePkgs) artifacts;
            };

          # Sanitizer group - nix build .#sanitize.default (asan+lsan), .#sanitize.asan, .#sanitize.all
          sanitize =
            sanitizePkgs.builds
            // lib.optionalAttrs (sanitizePkgs.builds != {}) {
              default = mkAll "sanitize" sanitizePkgs.defaults;
              all = mkAll "sanitize" sanitizePkgs.builds;
            };

          # Documentation group - nix build .#doc.default (fast), .#doc.api, .#doc.book, .#doc.test
          doc =
            docPkgs.builds
            // {
              default = mkAll "doc" docPkgs.defaults;
              all = mkAll "doc" docPkgs.builds;
            };

          # Lint group - nix build .#lint.default (fast), .#lint.clippy, .#lint.all
          lint =
            lintPkgs.builds
            // {
              default = mkAll "lint" lintPkgs.defaults;
              all = mkAll "lint" lintPkgs.builds;
            };

          # Main eidetica packages - nix build .#eidetica.{bin,image}
          eidetica = {
            bin = mainPkgs.eidetica-bin;
            bin-debug = mainPkgs.eidetica-bin-debug;
            inherit (containerPkgs) image;
            release = pkgs.runCommand "eidetica-release" {} ''
              mkdir -p $out/bin $out/image
              ln -s ${mainPkgs.eidetica-bin}/bin/* $out/bin/
              ln -s ${containerPkgs.image} $out/image/eidetica-image.tar.gz
            '';
          };

          # Default package (eidetica binary)
          default = mainPkgs.eidetica-bin;

          # Integration tests (Linux only) - nix build .#integration.default (all), .#integration.nixos
          integration = lib.optionalAttrs pkgs.stdenv.isLinux (
            nixTests.integration
            // {
              default = mkAll "integration" nixTests.integration;
              all = mkAll "integration" nixTests.integration;
            }
          );

          # Eval tests - nix build .#eval.default (all), .#eval.nixos, .#eval.hm
          eval =
            nixTests.eval
            // {
              default = mkAll "eval" nixTests.eval;
              all = mkAll "eval" nixTests.eval;
            };

          # Fast PR feedback: keep formatting, lint, eval and the debug build,
          # but leave documentation and minimal-feature tests to full CI.
          ci-pr =
            builtins.removeAttrs config.checks ["doc"]
            // {
              test = mkAggregate "test-pr" {
                inherit (testPkgs.builds) sqlite;
              };
            };

          # Build-only Cargo inputs can disappear from the checked output
          # closures. Keep this allowlist separate from the build targets:
          # main publishes only the paths already present after CI.
          ci-deps = map (args: args.cargoArtifacts.outPath) [
            debugArgs
            binCiArgs
            docApiArgs
            minimalDebugArgs
            releaseArgs
          ];

          # Combined push-CI target: the full check set (including the
          # module-injected treefmt check, via config.checks) plus integration
          # tests, as a single attrset. nix-fast-build only accepts one target,
          # so this lets the push pipeline build checks and integration in one
          # invocation — one dependency graph that shares testCheckArtifacts and
          # overlaps the integration VM's serial boot/run with the check
          # compiles instead of running them back-to-back. Integration is
          # Linux-only (gated on stdenv.isLinux); on other systems this is just
          # the checks. Not used by `nix flake check`, which builds `checks`.
          ci =
            config.checks
            // lib.optionalAttrs pkgs.stdenv.isLinux {
              integration = mkAll "integration" nixTests.integration;
            };
        };

        # Standard packages output for `nix build` (bare) and `nix build .#eidetica-bin`
        packages = {
          default = mainPkgs.eidetica-bin;
          inherit (mainPkgs) eidetica-bin;
        };

        # CI checks - packages that run during `nix flake check`
        # All checks build in parallel via nix-fast-build for CI efficiency
        # Excluded for performance: release builds, coverage, bench, integration, sanitize
        checks = {
          build = mainPkgs.eidetica-bin-ci;
          test = mkAll "test" testPkgs.builds;
          lint = mkAggregate "lint" lintPkgs.defaults;
          doc = mkAggregate "doc" docPkgs.defaults;
          eval = mkAggregate "eval" nixTests.eval;
        };

        # Formatting configuration via treefmt
        treefmt = {
          projectRootFile = "flake.nix";
          programs = {
            # Nix formatting
            alejandra.enable = true;

            # Markdown, JSON, YAML formatting
            prettier = {
              enable = true;
              excludes = [
                "docs/book/\\.html"
              ];
            };

            # Rust formatting
            rustfmt.enable = true;

            # Keep shell formatting consistent with the existing two-space style.
            shfmt = {
              enable = true;
              indent_size = 2;
              simplify = true;
            };

            # Spell checking
            typos = {
              enable = true;
              configFile = ".config/typos.toml";
            };
          };
        };

        # Application definitions (for nix run)
        # These provide interactive runners that accept arguments
        # Note: apps must be flat - nested structures go through legacyPackages
        apps = let
          mkApp = program: description: {
            type = "app";
            inherit program;
            meta = {inherit description;};
          };
        in
          {
            default = mkApp "${mainPkgs.eidetica-bin}/bin/eidetica" "Run the Eidetica binary";
            eidetica = mkApp "${mainPkgs.eidetica-bin}/bin/eidetica" "Run the Eidetica database";
            eidetica-dashboard = mkApp "${mainPkgs.eidetica-bin}/bin/eidetica-dashboard" "Run the Eidetica web dashboard";
            fix = mkApp "${lintPkgs.runners.fix}/bin/eidetica-fix" "Run auto-fixes and format code";
            bench = mkApp "${benchPkgs.runners.default}/bin/bench-runner" "Run benchmarks interactively";
            coverage = mkApp "${coveragePkgs.runners.default}/bin/coverage-runner" "Run coverage interactively";
            doc-links = mkApp "${docPkgs.runners.links-online}/bin/doc-links-online" "Check documentation links online";

            # Test runners - flat names (nested access via legacyPackages)
            # nix run .#test (default: no backend set), nix run .#test-sqlite, etc.
            test = mkApp "${testPkgs.runners.default}/bin/test-runner-default" "Run tests (override backend with TEST_BACKEND)";
            test-inmemory = mkApp "${testPkgs.runners.inmemory}/bin/test-runner-inmemory" "Run tests with inmemory backend";
            test-sqlite = mkApp "${testPkgs.runners.sqlite}/bin/test-runner-sqlite" "Run tests with SQLite backend";
            test-all = mkApp "${testPkgs.runners.all}/bin/test-runner-all" "Run tests with all backends";
          }
          // lib.optionalAttrs pkgs.stdenv.isLinux {
            test-postgres = mkApp "${testPkgs.runners.postgres}/bin/test-runner-postgres" "Run tests with PostgreSQL backend";
          };

        # Overlay attributes for easy access to packages
        overlayAttrs = {
          inherit (config.legacyPackages) eidetica;
        };

        # Development shell configuration
        devShells.default = import ./nix/dev-shell.nix {
          inherit pkgs lib rustSrc toolChainNightly;
          rustAnalyzer = fenixStable.rust-analyzer;
          # Pass the full list of packages so the devshell can pickup the dependencies
          devPackages =
            {inherit (mainPkgs) eidetica-bin;}
            // testPkgs.builds
            // lintPkgs.builds
            // docPkgs.builds
            // coveragePkgs.builds
            // sanitizePkgs.builds;
        };
      };
    };
}
