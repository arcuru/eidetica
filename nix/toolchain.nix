# Rust toolchain and Crane build configuration
{
  inputs,
  system,
  pkgs,
}: let
  # Stable Rust toolchain for main builds (tests, linting, docs)
  # Only the components builds actually need. `.toolchain` combines ALL stable
  # components, which drags in rustc-docs, rust-docs, reproducible-artifacts and
  # llvm-tools — hundreds of MB of unpacked HTML and fixtures that no build uses,
  # and enough to exhaust the disk on smaller CI runners.
  fenixStable = inputs.fenix.packages.${system}.stable;
  toolChainStable = fenixStable.withComponents [
    "cargo"
    "rustc"
    "rust-std"
    "clippy"
    "rustfmt"
  ];
  craneLibStable = (inputs.crane.mkLib pkgs).overrideToolchain toolChainStable;

  # Nightly Rust toolchain for coverage (llvm-tools-preview) and sanitizers (miri, -Z flags)
  # Use .complete as a component source but NOT .complete.toolchain — that combines ALL
  # components and breaks when any component isn't published for a given nightly date.
  # Instead, explicitly list only the components needed via .withComponents.
  fenixNightly = inputs.fenix.packages.${system}.complete;
  toolChainNightly = fenixNightly.withComponents [
    "cargo"
    "rustc"
    "rust-std"
    "rust-src"
    "clippy"
    "rustfmt"
  ];
  craneLibNightly = (inputs.crane.mkLib pkgs).overrideToolchain toolChainNightly;

  # Default to stable for main builds
  craneLib = craneLibStable;
  rustSrc = fenixStable.rust-src;

  inherit (pkgs) lib;

  # Mold linker for faster link times (Linux only)
  moldBuildInputs = lib.optionals pkgs.stdenv.isLinux [pkgs.mold];
  moldFlags = lib.optionalString pkgs.stdenv.isLinux " -C link-arg=-fuse-ld=mold";

  # Base arguments for cargo derivations
  # These are shared by all builds
  baseArgs =
    {
      # Clean source to include only Rust-relevant files
      # Exclude .config/ (linter/tool configs) so config-only changes
      # don't invalidate all cargo artifacts
      src = lib.cleanSourceWith {
        src = ../.;
        filter = path: type:
          !(type == "directory" && builtins.baseNameOf path == ".config")
          && (craneLib.filterCargoSources path type || lib.hasSuffix ".proto" path);
      };
      strictDeps = true;
      nativeBuildInputs =
        [pkgs.pkg-config]
        ++ moldBuildInputs;
      buildInputs = with pkgs; [
        openssl
      ];
    }
    // lib.optionalAttrs pkgs.stdenv.isLinux {
      RUSTFLAGS = "-C link-arg=-fuse-ld=mold";
    };

  # Artifact caches must match both profile and resolved dependency features.

  devArgs = baseArgs // {CARGO_PROFILE = "dev";};

  # Stable Nix CI builds keep dev/test assertions but omit debug info.
  # Cargo's built-in test profile inherits dev's debug setting.
  ciDevArgs = devArgs // {CARGO_PROFILE_DEV_DEBUG = "0";};

  # Bench deps - uses buildDepsOnly with bench stubs injected via dummy hook
  # The dummy source from crane doesn't include bench files, so we add them
  cargoArtifactsBench = craneLib.buildDepsOnly (baseArgs
    // {
      pname = "bench";
      cargoBuildCommand = "cargo bench --no-run --workspace --all-features";
      cargoCheckCommand = "true"; # skip check phase
      # Inject dummy bench files before build (crane's dummy source lacks bench targets)
      # Dynamically creates stubs for all [[bench]] targets found in Cargo.toml
      preBuild = ''
        echo "=== Creating bench stubs ==="
        mkdir -p crates/lib/benches

        # Create criterion stub template
        stub='use criterion::{criterion_group, criterion_main, Criterion};
        fn bench(_c: &mut Criterion) {}
        criterion_group!(benches, bench);
        criterion_main!(benches);'

        # Find all [[bench]] targets and create dummy files for each
        for name in $(grep -A1 '^\[\[bench\]\]' crates/lib/Cargo.toml | grep 'name = ' | sed 's/.*name = "\([^"]*\)".*/\1/'); do
          echo "Creating stub for: $name"
          echo "$stub" > "crates/lib/benches/$name.rs"
        done
        echo "=== Done creating bench stubs ==="
        ls -la crates/lib/benches/
      '';
    });

  # Debug deps for tests, lints, docs (workspace-wide)
  cargoArtifactsDebug = craneLib.buildDepsOnly (ciDevArgs
    // {
      pname = "debug";
      cargoExtraArgs = "--workspace --all-features";
    });

  # These consumers resolve different dependency features from the all-workspace
  # graph. Keep their selection flags shared with their dependency builds.
  minimalDebugArgs = let
    args =
      ciDevArgs
      // {
        cargoExtraArgs = "-p eidetica --no-default-features --features testing";
      };
  in
    args
    // {
      cargoArtifacts = craneLib.buildDepsOnly (args
        // {
          pname = "debug-minimal";
          # Nextest consumes compiled artifacts, not dummy check metadata.
          cargoCheckCommand = "true";
        });
    };

  mkBinDebugArgs = profileArgs: depOverrides: let
    args =
      profileArgs
      // {
        cargoExtraArgs = "-p eidetica-bin";
      };
  in
    args
    // {
      cargoArtifacts = craneLib.buildDepsOnly (args
        // {
          pname = "debug-bin";
          doCheck = false;
        }
        // depOverrides);
    };

  # The CI debug and release binaries don't run tests. Keep the Cargo
  # target entry point, but don't key either binary on its test-only modules.
  binSrc = let
    itDir = toString ../. + "/crates/lib/tests/it/";
  in
    lib.cleanSourceWith {
      inherit (baseArgs) src;
      filter = path: type:
        !(type == "regular" && lib.hasPrefix itDir path && lib.hasSuffix ".rs" path && path != itDir + "main.rs");
    };

  # Keep the developer-facing bin-debug package unchanged.
  binDebugArgs = mkBinDebugArgs devArgs {};
  binCiArgs =
    mkBinDebugArgs ciDevArgs {
      # The real CI binary build only reuses compiled dependencies.
      cargoCheckCommand = "true";
    }
    // {src = binSrc;};

  docApiArgs = let
    args =
      ciDevArgs
      // {
        cargoExtraArgs = "--locked -p eidetica --all-features";
      };
  in
    args
    // {
      cargoArtifacts = craneLib.buildDepsOnly (args
        // {
          pname = "debug-doc-api";
          doCheck = false;
          # Rustdoc reuses the metadata produced by the dummy check.
          cargoBuildCommand = "true";
        });
    };

  # Nightly base args for sanitizer builds (need -Z flags)
  baseArgsNightly =
    {
      src = lib.cleanSourceWith {
        src = ../.;
        filter = path: type:
          !(type == "directory" && builtins.baseNameOf path == ".config")
          && (craneLibNightly.filterCargoSources path type || lib.hasSuffix ".proto" path);
      };
      strictDeps = true;
      nativeBuildInputs =
        [pkgs.pkg-config]
        ++ moldBuildInputs;
      buildInputs = with pkgs; [
        openssl
      ];
    }
    // lib.optionalAttrs pkgs.stdenv.isLinux {
      RUSTFLAGS = "-C link-arg=-fuse-ld=mold";
    };

  # Debug deps for nightly builds (miri needs nightly debug artifacts)
  cargoArtifactsDebugNightly = craneLibNightly.buildDepsOnly (baseArgsNightly
    // {
      pname = "debug-nightly";
      CARGO_PROFILE = "dev";
      cargoExtraArgs = "--workspace --all-features";
    });

  # Build cargo dependencies with AddressSanitizer (Linux only, nightly)
  # Uses dev profile to match test builds
  cargoArtifactsAsan = craneLibNightly.buildDepsOnly (baseArgsNightly
    // {
      pname = "asan";
      CARGO_PROFILE = "dev";
      RUSTFLAGS = "-Zsanitizer=address${moldFlags}";
      CARGO_BUILD_TARGET = "x86_64-unknown-linux-gnu";
    });

  # Build cargo dependencies with LeakSanitizer (Linux only, nightly)
  # Uses dev profile to match test builds
  cargoArtifactsLsan = craneLibNightly.buildDepsOnly (baseArgsNightly
    // {
      pname = "lsan";
      CARGO_PROFILE = "dev";
      RUSTFLAGS = "-Zsanitizer=leak${moldFlags}";
      CARGO_BUILD_TARGET = "x86_64-unknown-linux-gnu";
    });

  # The production binary's feature policy is shared by the release build,
  # its dependency cache, and the release-features guard.
  releaseCargoExtraArgs = let
    args = "-p eidetica-bin";
  in
    assert !(lib.hasInfix "--all-features" args); args;

  releaseArgs = let
    args =
      baseArgs
      // {
        CARGO_PROFILE = "release";
        cargoExtraArgs = releaseCargoExtraArgs;
      };
  in
    args
    // {
      src = binSrc;
      # Stage only compiled dependencies for the binary. Checking or compiling
      # tests against Crane's dummy sources does not check the real workspace.
      cargoArtifacts = craneLib.buildDepsOnly (args
        // {
          pname = "release";
          cargoCheckCommand = "true";
          doCheck = false;
        });
    };

  # Bench arguments (uses bench profile artifacts)
  benchArgs =
    baseArgs
    // {
      cargoArtifacts = cargoArtifactsBench;
    };

  # Common arguments for debug builds (analysis tools that don't need runtime performance)
  debugArgs =
    ciDevArgs
    // {
      cargoArtifacts = cargoArtifactsDebug;
    };

  # Arguments for AddressSanitizer builds (Linux only, nightly)
  asanArgs =
    baseArgsNightly
    // {
      cargoArtifacts = cargoArtifactsAsan;
      RUSTFLAGS = "-Zsanitizer=address${moldFlags}";
      CARGO_BUILD_TARGET = "x86_64-unknown-linux-gnu";
    };

  # Arguments for LeakSanitizer builds (Linux only, nightly)
  lsanArgs =
    baseArgsNightly
    // {
      cargoArtifacts = cargoArtifactsLsan;
      RUSTFLAGS = "-Zsanitizer=leak${moldFlags}";
      CARGO_BUILD_TARGET = "x86_64-unknown-linux-gnu";
    };

  # Debug arguments for nightly builds (miri)
  debugArgsNightly =
    baseArgsNightly
    // {
      cargoArtifacts = cargoArtifactsDebugNightly;
      CARGO_PROFILE = "dev";
    };
in {
  inherit
    fenixStable
    fenixNightly
    toolChainStable
    toolChainNightly
    rustSrc
    craneLib
    craneLibNightly
    baseArgs
    baseArgsNightly
    cargoArtifactsBench
    cargoArtifactsDebug
    cargoArtifactsDebugNightly
    cargoArtifactsAsan
    cargoArtifactsLsan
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
}
