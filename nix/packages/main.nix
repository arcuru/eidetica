# Eidetica distribution: CLI and companion dashboard binaries
{
  craneLib,
  releaseArgs,
  binDebugArgs,
  binCiArgs,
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

  mkDevBin = args:
    craneLib.buildPackage (args
      // {
        pname = "eidetica-bin-debug";
        doCheck = false;
      });
  eidetica-bin-debug = mkDevBin binDebugArgs;
  eidetica-bin-ci = mkDevBin binCiArgs;
in {
  inherit eidetica-bin eidetica-bin-debug eidetica-bin-ci;
}
