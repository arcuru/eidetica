# Eidetica distribution: CLI and companion dashboard binaries
{
  craneLib,
  releaseArgs,
  binDebugArgs,
}: let
  eidetica-bin = craneLib.buildPackage (releaseArgs
    // {
      pname = "eidetica-bin";
      doCheck = false; # Tests run separately with nextest
      meta = {
        description = "Eidetica CLI and companion dashboard";
        mainProgram = "eidetica";
      };
    });

  # Debug build for CI checks, with feature-matched dependencies
  eidetica-bin-debug = craneLib.buildPackage (binDebugArgs
    // {
      pname = "eidetica-bin-debug";
      doCheck = false;
    });
in {
  inherit eidetica-bin eidetica-bin-debug;
}
