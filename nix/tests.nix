# Nix module and container tests for eidetica
#
# This file defines integration tests for:
# - NixOS module evaluation (fast sanity check)
# - Home Manager module evaluation (fast sanity check)
# - NixOS VM integration test (full service test)
# - OCI container test (container runtime test)
{
  pkgs,
  lib,
  testPkgs,
  eidetica-bin,
  eidetica-image,
  nixosModule,
  homeManagerModule,
}: let
  # Evaluate NixOS module with service disabled
  nixosEvalDisabled = lib.nixosSystem {
    inherit (pkgs) system;
    modules = [
      nixosModule
      {
        boot.loader.grub.device = "nodev";
        fileSystems."/" = {
          device = "none";
          fsType = "tmpfs";
        };
        system.stateVersion = "25.11";
        nixpkgs.pkgs = pkgs;
      }
    ];
  };

  # Evaluate NixOS module with service enabled
  nixosEvalEnabled = lib.nixosSystem {
    inherit (pkgs) system;
    modules = [
      nixosModule
      {
        boot.loader.grub.device = "nodev";
        fileSystems."/" = {
          device = "none";
          fsType = "tmpfs";
        };
        system.stateVersion = "25.11";
        nixpkgs.pkgs = pkgs;
        services.eidetica = {
          enable = true;
          package = pkgs.hello; # Dummy package for eval test
          port = 8080;
          backend = "sqlite";
          host = lib.mkDefault "0.0.0.0";
          openFirewall = true;
          allowPasswordlessAdmin = true;
        };
      }
    ];
  };

  # Stub module providing Home Manager-like options
  hmStubModule = {lib, ...}: {
    options = {
      xdg.dataHome = lib.mkOption {
        type = lib.types.str;
        default = "/home/test/.local/share";
      };
      home.activation = lib.mkOption {
        type = lib.types.attrs;
        default = {};
      };
      systemd.user.services = lib.mkOption {
        type = lib.types.attrsOf lib.types.attrs;
        default = {};
      };
      # Required for assertions in the module
      assertions = lib.mkOption {
        type = lib.types.listOf lib.types.attrs;
        default = [];
      };
    };
  };

  # Evaluate Home Manager module with service disabled
  hmEvalDisabled = lib.evalModules {
    modules = [
      hmStubModule
      homeManagerModule
      {_module.args.pkgs = pkgs;}
    ];
  };

  # Evaluate Home Manager module with service enabled
  hmEvalEnabled = lib.evalModules {
    modules = [
      hmStubModule
      homeManagerModule
      {_module.args.pkgs = pkgs;}
      {
        services.eidetica = {
          enable = true;
          package = pkgs.hello;
          port = 9000;
          backend = "sqlite";
        };
      }
    ];
  };

  # Force evaluation of configs to catch errors at build time
  nixosDisabledResult = nixosEvalDisabled.config.services.eidetica.enable;
  nixosEnabledResult = nixosEvalEnabled.config.services.eidetica;
  hmDisabledResult = hmEvalDisabled.config.services.eidetica.enable;
  hmEnabledResult = hmEvalEnabled.config.services.eidetica;
  nixosVariant = settings:
    (nixosEvalEnabled.extendModules {
      modules = [{services.eidetica = settings;}];
    }).config;
  nixosHeadless = nixosVariant {daemon = true;};
  nixosSyncOnly = nixosVariant {
    daemon = true;
    httpSyncBind = "[::1]:8081";
  };
  nixosPaired = nixosVariant {
    daemon = true;
    dashboard = true;
    host = "::1";
    httpSyncBind = "0.0.0.0:8081";
    environment.EIDETICA_SOCKET = "/var/lib/eidetica/private/custom service.sock";
  };
  hmVariant = settings:
    (hmEvalEnabled.extendModules {
      modules = [{services.eidetica = settings;}];
    }).config;
  hmHeadless = hmVariant {daemon = true;};
  hmPaired = hmVariant {
    daemon = true;
    dashboard = true;
    host = "127.0.0.2";
    httpSyncBind = "0.0.0.0:9001";
    environment.EIDETICA_SOCKET = "/home/test/private/custom service.sock";
  };
  loopbackRefused = config:
    lib.any (a: !a.assertion && lib.hasInfix "requires a numeric loopback" a.message) config.assertions;
  collisionRefused = config:
    lib.any (a: !a.assertion && lib.hasInfix "must use distinct ports" a.message) config.assertions;
  socketRefused = config:
    lib.any (a: !a.assertion && lib.hasInfix "EIDETICA_SOCKET must be an absolute path" a.message) config.assertions;
  invalidSocketsRefused = variant: settings:
    lib.all (socket: socketRefused (variant (settings // {environment.EIDETICA_SOCKET = socket;}))) [
      "relative.sock"
      "/tmp/query?.sock"
      "/tmp/fragment#.sock"
    ];
  pairedExec = host: port: "/bin/eidetica-dashboard --host ${host} --port ${toString port} --socket \${EIDETICA_SOCKET}";
  nixosGui = nixosPaired.systemd.services.eidetica-dashboard;
  hmGui = hmPaired.systemd.user.services.eidetica-dashboard;
in {
  eval = {
    # Fast module evaluation test for NixOS module
    # Evaluates the module at flake eval time and writes results
    nixos = pkgs.runCommand "eval-nixos" {} ''
      mkdir -p $out

      echo "NixOS module evaluation test"

      # Test 1: Service disabled (default)
      echo "Service disabled: ${lib.boolToString nixosDisabledResult}" > $out/disabled.txt
      ${
        if !nixosDisabledResult
        then "echo '✓ Module evaluates correctly with service disabled'"
        else "echo '✗ Service should be disabled by default' && exit 1"
      }

      # Test 2: Service enabled with custom config
      echo "Service enabled: ${lib.boolToString nixosEnabledResult.enable}" > $out/enabled.txt
      echo "Port: ${toString nixosEnabledResult.port}" >> $out/enabled.txt
      echo "Backend: ${nixosEnabledResult.backend}" >> $out/enabled.txt
      echo "Host: ${nixosEnabledResult.host}" >> $out/enabled.txt
      ${
        if nixosEnabledResult.enable && nixosEnabledResult.port == 8080 && nixosEnabledResult.backend == "sqlite"
        then "echo '✓ Module evaluates correctly with service enabled'"
        else "echo '✗ Service configuration mismatch' && exit 1"
      }

      ${
        if
          lib.hasSuffix "/bin/eidetica serve" nixosEvalEnabled.config.systemd.services.eidetica.serviceConfig.ExecStart
          && nixosEnabledResult.httpSyncBind == null
          && lib.elem 8080 nixosEvalEnabled.config.networking.firewall.allowedTCPPorts
          && lib.hasSuffix "/bin/eidetica daemon" nixosHeadless.systemd.services.eidetica.serviceConfig.ExecStart
          && !(nixosHeadless.systemd.services ? eidetica-dashboard)
          && !(lib.elem "eidetica-dashboard.service" nixosHeadless.systemd.services.eidetica.wants)
          && nixosHeadless.networking.firewall.allowedTCPPorts == []
          && nixosSyncOnly.systemd.services.eidetica.environment.EIDETICA_HTTP_SYNC_BIND == "[::1]:8081"
          && nixosSyncOnly.networking.firewall.allowedTCPPorts == [8081]
          && lib.hasSuffix "/bin/eidetica daemon" nixosPaired.systemd.services.eidetica.serviceConfig.ExecStart
          && lib.hasSuffix (pairedExec "::1" 8080) nixosGui.serviceConfig.ExecStart
          && nixosGui.environment.EIDETICA_SOCKET == "/var/lib/eidetica/private/custom service.sock"
          && nixosGui.environment.EIDETICA_SOCKET == nixosPaired.systemd.services.eidetica.environment.EIDETICA_SOCKET
          && nixosGui.serviceConfig.User == nixosPaired.systemd.services.eidetica.serviceConfig.User
          && nixosGui.serviceConfig.Group == nixosPaired.systemd.services.eidetica.serviceConfig.Group
          && nixosGui.requires == ["eidetica.service"]
          && nixosGui.partOf == ["eidetica.service"]
          && lib.elem "eidetica.service" nixosGui.after
          && lib.elem "network.target" nixosPaired.systemd.services.eidetica.after
          && lib.elem "eidetica-dashboard.service" nixosPaired.systemd.services.eidetica.wants
          && !(lib.elem "eidetica-dashboard.service" nixosPaired.systemd.services.eidetica.requires)
          && !(socketRefused nixosPaired)
          && invalidSocketsRefused nixosVariant {
            daemon = true;
            dashboard = true;
            host = "::1";
          }
          && nixosPaired.systemd.services.eidetica.environment.EIDETICA_HTTP_SYNC_BIND == "0.0.0.0:8081"
          && nixosPaired.networking.firewall.allowedTCPPorts == [8081]
          && !(loopbackRefused nixosPaired)
          && !(collisionRefused nixosPaired)
          && collisionRefused (nixosVariant {
            daemon = true;
            dashboard = true;
            host = "::1";
            httpSyncBind = "[::]:8080";
          })
          && loopbackRefused (nixosVariant {
            daemon = true;
            dashboard = true;
          })
        then "echo '✓ NixOS: peer firewall, independent dashboard, and invalid binds'"
        else "echo '✗ NixOS service command mismatch' && exit 1"
      }

      echo "All NixOS module evaluation tests passed" > $out/result
    '';

    # Fast module evaluation test for Home Manager module
    hm = pkgs.runCommand "eval-hm" {} ''
      mkdir -p $out

      echo "Home Manager module evaluation test"

      # Test 1: Service disabled (default)
      echo "Service disabled: ${lib.boolToString hmDisabledResult}" > $out/disabled.txt
      ${
        if !hmDisabledResult
        then "echo '✓ Module evaluates correctly with service disabled'"
        else "echo '✗ Service should be disabled by default' && exit 1"
      }

      # Test 2: Service enabled with custom config
      echo "Service enabled: ${lib.boolToString hmEnabledResult.enable}" > $out/enabled.txt
      echo "Port: ${toString hmEnabledResult.port}" >> $out/enabled.txt
      echo "Backend: ${hmEnabledResult.backend}" >> $out/enabled.txt
      ${
        if hmEnabledResult.enable && hmEnabledResult.port == 9000 && hmEnabledResult.backend == "sqlite"
        then "echo '✓ Module evaluates correctly with service enabled'"
        else "echo '✗ Service configuration mismatch' && exit 1"
      }

      ${
        if
          lib.hasSuffix "/bin/eidetica serve" hmEvalEnabled.config.systemd.user.services.eidetica.Service.ExecStart
          && hmEnabledResult.httpSyncBind == null
          && lib.hasSuffix "/bin/eidetica daemon" hmHeadless.systemd.user.services.eidetica.Service.ExecStart
          && !(hmHeadless.systemd.user.services ? eidetica-dashboard)
          && hmHeadless.systemd.user.services.eidetica.Unit.Wants == ["network-online.target"]
          && lib.elem (builtins.toJSON "EIDETICA_SOCKET=%t/eidetica/service.sock") hmHeadless.systemd.user.services.eidetica.Service.Environment
          && lib.hasSuffix "/bin/eidetica daemon" hmPaired.systemd.user.services.eidetica.Service.ExecStart
          && lib.hasSuffix (pairedExec "127.0.0.2" 9000) hmGui.Service.ExecStart
          && hmGui.Service.Environment == [(builtins.toJSON "EIDETICA_SOCKET=/home/test/private/custom service.sock")]
          && lib.all (v: lib.elem v hmPaired.systemd.user.services.eidetica.Service.Environment) hmGui.Service.Environment
          && lib.elem "EIDETICA_HTTP_SYNC_BIND=0.0.0.0:9001" hmPaired.systemd.user.services.eidetica.Service.Environment
          && hmGui.Unit.Requires == ["eidetica.service"]
          && hmGui.Unit.After == ["eidetica.service"]
          && hmGui.Unit.PartOf == ["eidetica.service"]
          && hmPaired.systemd.user.services.eidetica.Unit.Wants == ["network-online.target" "eidetica-dashboard.service"]
          && !(hmPaired.systemd.user.services.eidetica.Unit ? Requires)
          && !(socketRefused hmPaired)
          && !(socketRefused (hmVariant {
            daemon = true;
            dashboard = true;
          }))
          && invalidSocketsRefused hmVariant {
            daemon = true;
            dashboard = true;
          }
          && !(loopbackRefused hmPaired)
          && !(collisionRefused hmPaired)
          && collisionRefused (hmVariant {
            daemon = true;
            dashboard = true;
            environment.EIDETICA_HTTP_SYNC_BIND = "0.0.0.0:09000";
          })
          && loopbackRefused (hmVariant {
            daemon = true;
            dashboard = true;
            host = "192.0.2.1";
          })
        then "echo '✓ Home Manager: peer bind, independent dashboard, and invalid binds'"
        else "echo '✗ Home Manager service command mismatch' && exit 1"
      }

      echo "All Home Manager module evaluation tests passed" > $out/result
    '';
  };

  integration = {
    # Multicast needs a real interface/route, which the Nix build sandbox lacks.
    # Run the same-host sync regression in a LAN-only VM, with no public DNS.
    mdns = pkgs.testers.nixosTest {
      name = "eidetica-mdns-sync";

      nodes.machine = _: {
        # The debug archive extracts to about 8.9 GiB (9119 MiB). Leave room for
        # filesystem overhead and archive growth; /tmp is tmpfs.
        virtualisation.diskSize = 12288;
        networking = {
          dhcpcd.enable = false;
          nameservers = ["127.0.0.1"];
          firewall.allowedUDPPorts = [5353];
          interfaces.eth1.ipv4.routes = [
            {
              address = "224.0.0.0";
              prefixLength = 4;
            }
          ];
        };
        environment.systemPackages = [pkgs.cargo-nextest];
      };

      testScript = ''
        machine.start()
        machine.wait_for_unit("multi-user.target")
        machine.succeed(
          "mkdir -p /var/lib/nextest && cp -r ${testPkgs.src} /tmp/src && chmod -R u+w /tmp/src",
          timeout=300,
        )
        # Archive extraction is setup, not part of the sync behavior deadline.
        machine.succeed(
          "tar --use-compress-program=${pkgs.zstd}/bin/zstd "
          "-xf ${testPkgs.archive}/archive.tar.zst -C /var/lib/nextest",
          timeout=300,
        )
        result = machine.succeed(
          "cargo-nextest nextest run "
          "--cargo-metadata /var/lib/nextest/target/nextest/cargo-metadata.json "
          "--binaries-metadata /var/lib/nextest/target/nextest/binaries-metadata.json "
          "--target-dir-remap /var/lib/nextest/target --workspace-remap /tmp/src "
          "--show-progress=none --run-ignored only --no-tests fail "
          "-E 'test(=sync::iroh_e2e_test::test_iroh_mdns_same_host_sync)'",
          timeout=60,
        )
        machine.log(result)
        machine.log("mDNS-only same-host sync integration test passed!")
      '';
    };

    # Full NixOS VM integration test
    # Exercise the actual generated units without changing the host services.
    nixos = pkgs.testers.nixosTest {
      name = "eidetica-nixos-service";

      nodes.machine = _: {
        imports = [nixosModule];

        services.eidetica = {
          enable = true;
          package = eidetica-bin;
          daemon = true;
          dashboard = true;
          port = 5943;
          httpSyncBind = "0.0.0.0:5942";
          openFirewall = true;
          environment.EIDETICA_SOCKET = "/var/lib/eidetica/custom service.sock";
          backend = "sqlite";
          # VM test runs against a fresh backend with no operator-supplied
          # credential; opt in to the passwordless bootstrap so the
          # ExecStartPre check succeeds.
          allowPasswordlessAdmin = true;
        };
      };

      testScript = ''
        machine.start()
        machine.wait_for_unit("eidetica.service")
        machine.wait_for_unit("eidetica-dashboard.service")
        machine.wait_for_open_port(5942)
        machine.wait_until_succeeds("curl -fsS http://127.0.0.1:5943/health | grep '\"backend\":\"daemon\"'", timeout=30)
        machine.succeed("test \"$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:5942/login)\" = 404")
        machine.succeed("test \"$(curl -sS -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:5943/api/v0)\" = 404")
        machine.succeed("test -S '/var/lib/eidetica/custom service.sock'")
        machine.succeed("test $(systemctl show -p User --value eidetica-dashboard.service) = eidetica")
        # A separate daemon start must pull in the dashboard without help from the boot target.
        machine.succeed("systemctl stop eidetica.service")
        machine.fail("systemctl is-active eidetica-dashboard.service")
        machine.succeed("systemctl start eidetica.service")
        machine.wait_until_succeeds("curl -fsS http://127.0.0.1:5943/health | grep '\"backend\":\"daemon\"'", timeout=30)
        machine.succeed(
            "set -eu; umask 077; cookies=$(mktemp); trap 'rm -f \"$cookies\"' EXIT; "
            "base=http://127.0.0.1:5943; "
            "page=$(curl -fsS -c \"$cookies\" \"$base/login\"); "
            r"""generation=$(printf '%s' "$page" | sed -n 's/.*name="generation" value="\([^"]*\)".*/\1/p'); """
            "test -n \"$generation\"; "
            "status=$(curl -fsS -o /dev/null -w '%{http_code}' -b \"$cookies\" -c \"$cookies\" -H \"Origin: $base\" "
            "--data username=admin --data password= --data \"generation=$generation\" \"$base/login\"); "
            "test \"$status\" = 303; "
            "curl -fsS -b \"$cookies\" \"$base/dashboard\" | grep -F '<title>Eidetica - Dashboard</title>'"
        )
        daemon_pid = machine.succeed("systemctl show -p MainPID --value eidetica.service").strip()
        assert int(daemon_pid) > 0
        machine.succeed("systemctl stop eidetica-dashboard.service")
        machine.fail("curl -fsS --max-time 2 http://127.0.0.1:5943/health")
        machine.succeed("systemctl is-active eidetica.service")
        machine.wait_for_open_port(5942, timeout=5)
        assert machine.succeed("systemctl show -p MainPID --value eidetica.service").strip() == daemon_pid

        machine.log("NixOS service integration test passed!")
      '';
    };

    # Service daemon integration test
    # Starts the real eidetica daemon binary, then runs a smoke test against it.
    #
    # Why a smoke test instead of the full suite?
    # The daemon hosts a single shared Instance/backend. Every test that calls
    # test_backend() gets a RemoteBackend connected to that same Instance, so
    # state (users, databases) leaks between tests. Most tests assume a clean
    # backend (e.g. they all create_user("test_user")), so running them all
    # against one daemon causes widespread collisions. The full test suite with
    # per-test backend isolation is already covered by `nix build .#test.service`.
    #
    # This test validates what test.service cannot: that the actual compiled
    # `eidetica daemon` binary starts, binds a socket, and serves requests
    # correctly over the real Unix socket protocol.
    service =
      pkgs.runCommand "integration-service" {
        nativeBuildInputs = [eidetica-bin pkgs.cargo-nextest];
      } ''
        SOCKET="$TMPDIR/test.sock"
        DATA="$TMPDIR/data"
        export EIDETICA_CACHE_DIR="$TMPDIR/cache"

        # The daemon refuses to run an uninitialised backend, so initialise a
        # fresh sqlite instance first, then start the daemon against the same
        # data dir. (inmemory can't be used here: init and daemon are separate
        # processes and an in-memory backend wouldn't persist between them.)
        eidetica daemon --backend sqlite --data-dir "$DATA" init \
          --username admin --passwordless
        DAEMON_LOG="$TMPDIR/daemon.log"
        eidetica daemon --backend sqlite --data-dir "$DATA" --socket "$SOCKET" \
          >"$DAEMON_LOG" 2>&1 &
        DAEMON_PID=$!
        trap 'if [ -n "$DAEMON_PID" ]; then kill "$DAEMON_PID" 2>/dev/null || true; wait "$DAEMON_PID" 2>/dev/null || true; fi' EXIT

        # Wait for both the service socket and unconditional sync startup.
        for i in $(seq 1 50); do
          if [ -S "$SOCKET" ] && grep -q "Daemon sync listener started" "$DAEMON_LOG"; then
            break
          fi
          if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
            echo "Daemon exited prematurely"
            cat "$DAEMON_LOG"
            exit 1
          fi
          sleep 0.1
        done

        if [ ! -S "$SOCKET" ] || ! grep -q "Daemon sync listener started" "$DAEMON_LOG"; then
          echo "Timed out waiting for daemon startup"
          cat "$DAEMON_LOG"
          exit 1
        fi

        echo "Daemon started (pid=$DAEMON_PID, socket=$SOCKET)"

        # Copy source to a writable location (nextest creates target/nextest/ in the workspace)
        cp -r ${testPkgs.src} "$TMPDIR/src"
        chmod -R u+w "$TMPDIR/src"

        # Run a focused smoke test against the external daemon.
        # All tests share one daemon so we run a single representative test that
        # exercises user creation, login, key generation, database creation, and
        # store operations -- validating the full protocol stack end-to-end.
        export TEST_BACKEND=service
        export EIDETICA_SOCKET="$SOCKET"
        cargo-nextest nextest run \
          --archive-file ${testPkgs.archive}/archive.tar.zst \
          --workspace-remap "$TMPDIR/src" \
          --show-progress=none \
          -E 'test(=account::account_lifecycle_tests::test_complete_lifecycle_passwordless)'

        kill -TERM "$DAEMON_PID"
        wait "$DAEMON_PID"
        DAEMON_PID=""
        grep -q "All sync servers stopped" "$DAEMON_LOG"
        grep -q "Daemon shut down" "$DAEMON_LOG"
        test ! -e "$SOCKET"

        # Exercise real peer transfer over the standalone wildcard sync bind.
        DAEMON_LOG="$TMPDIR/daemon-http-separate.log"
        EIDETICA_HTTP_SYNC_BIND=0.0.0.0:0 \
          eidetica daemon --backend sqlite --data-dir "$DATA" --socket "$SOCKET" \
            >"$DAEMON_LOG" 2>&1 &
        DAEMON_PID=$!
        for i in $(seq 1 50); do
          if [ -S "$SOCKET" ] && grep -q "HTTP sync listening on " "$DAEMON_LOG"; then break; fi
          if ! kill -0 "$DAEMON_PID" 2>/dev/null; then cat "$DAEMON_LOG"; exit 1; fi
          sleep 0.1
        done
        HTTP_PORT=$(sed -n 's/.*HTTP sync listening on http:\/\/0.0.0.0:\([0-9]*\).*/\1/p' "$DAEMON_LOG" | head -1)
        if [ ! -S "$SOCKET" ] || [ -z "$HTTP_PORT" ]; then cat "$DAEMON_LOG"; exit 1; fi
        awk -v port="$(printf '%04X' "$HTTP_PORT")" \
          '$2 == "00000000:" port && $4 == "0A" { found=1 } END { exit !found }' /proc/net/tcp
        EIDETICA_EXTERNAL_SOCKET="$SOCKET" EIDETICA_EXTERNAL_HTTP_BIND="127.0.0.1:$HTTP_PORT" \
          cargo-nextest nextest run \
            --archive-file ${testPkgs.archive}/archive.tar.zst \
            --workspace-remap "$TMPDIR/src" --show-progress=none --no-tests fail \
            -E 'test(=daemon_http_inbound_sync)'
        kill -TERM "$DAEMON_PID"
        wait "$DAEMON_PID"
        DAEMON_PID=""
        test ! -e "$SOCKET"

        # No inbound bind or dashboard is configured on this second daemon:
        # its startup ticket must still bootstrap over outbound HTTP.
        export EIDETICA_BIN="${eidetica-bin}/bin/eidetica"
        cargo-nextest nextest run \
          --archive-file ${testPkgs.archive}/archive.tar.zst \
          --workspace-remap "$TMPDIR/src" --show-progress=none --no-tests fail \
          -E 'test(=daemon_http_outbound_without_listener) | test(=daemon_http_listener_survives_final_flush) | test(=daemon_json_write_survives_graceful_restart)'

        EIDETICA_TEST_DAEMON=${eidetica-bin}/bin/eidetica \
          EIDETICA_TEST_DASHBOARD=${eidetica-bin}/bin/eidetica-dashboard \
          cargo-nextest nextest run \
            --archive-file ${testPkgs.archive}/archive.tar.zst \
            --workspace-remap "$TMPDIR/src" --show-progress=none --no-tests fail \
            -E 'binary(=standalone_dashboard)'

        echo "Service integration test passed"
        mkdir -p $out
        echo "passed" > $out/result
      '';

    # Exercise the opt-in store with the packaged daemon, without repeating
    # the default service smoke test's socket and dashboard workloads.
    device-key-restart =
      pkgs.runCommand "integration-device-key-restart" {
        nativeBuildInputs = [eidetica-bin pkgs.jq];
      } ''
        export EIDETICA_CACHE_DIR="$TMPDIR/cache"
        export RUST_LOG=eidetica=debug
        KEY_DIR="$TMPDIR/device-key"
        install -d -m 0700 "$KEY_DIR"
        DAEMON=(eidetica daemon --backend sqlite --data-dir "$TMPDIR/data")
        "''${DAEMON[@]}" --device-key-dir "$KEY_DIR" init \
          --username admin --passwordless >"$TMPDIR/init.log" 2>&1 || {
          echo "Opt-in daemon init failed"
          exit 1
        }
        DEVICE_ID=$(sed -n 's/^  Device ID:    //p' "$TMPDIR/init.log")
        test -n "$DEVICE_ID"

        DAEMON_PID=""
        trap 'if [ -n "$DAEMON_PID" ]; then kill "$DAEMON_PID" 2>/dev/null || true; wait "$DAEMON_PID" 2>/dev/null || true; fi' EXIT
        export EIDETICA_DEVICE_KEY_DIR="$KEY_DIR"
        for start in 1 2; do
          SOCKET="$TMPDIR/device-key-$start.sock"
          LOG="$TMPDIR/start-$start.log"
          "''${DAEMON[@]}" --socket "$SOCKET" >"$LOG" 2>&1 &
          DAEMON_PID=$!
          for attempt in $(seq 1 100); do
            if [ -S "$SOCKET" ] && grep -q 'Daemon sync listener started' "$LOG"; then
              break
            fi
            kill -0 "$DAEMON_PID" 2>/dev/null || break
            sleep 0.1
          done
          if [ ! -S "$SOCKET" ] || ! grep -q 'Daemon sync listener started' "$LOG"; then
            echo "Opt-in daemon start $start did not become ready"
            exit 1
          fi
          kill -TERM "$DAEMON_PID"
          wait "$DAEMON_PID"
          DAEMON_PID=""
          grep -Fq "Instance initialized (device ID: $DEVICE_ID)" "$LOG"
        done

        # Never pass the key in argv or echo the captured logs on failure.
        jq -e --rawfile init "$TMPDIR/init.log" \
          --rawfile first "$TMPDIR/start-1.log" --rawfile restart "$TMPDIR/start-2.log" \
          '.signing_key | select(type == "string" and length > 0) as $key
           | all([$init, $first, $restart][]; contains($key) | not)' \
          "$KEY_DIR/instance-secrets.json" >/dev/null
        echo "Device key restart test passed (same device ID; no key in init or daemon logs)"
        mkdir -p "$out"
        echo "passed" > "$out/result"
      '';

    # OCI container integration test
    # Loads the container image and verifies it starts and responds
    container = pkgs.testers.nixosTest {
      name = "eidetica-oci-container";

      nodes.machine = _: {
        virtualisation.podman.enable = true;
        environment.systemPackages = [pkgs.sqlite];
      };

      testScript = ''
        machine.start()
        machine.wait_for_unit("multi-user.target")

        # Load the image (this triggers podman socket activation)
        machine.succeed("podman load < ${eidetica-image}")

        import json

        entrypoint = json.loads(machine.succeed("podman image inspect eidetica:dev"))[0]["Config"]["Cmd"][0]

        # Inspect the image defaults without masking them with bind mounts.
        defaults = machine.succeed(
            "podman run --rm eidetica:dev ${pkgs.coreutils}/bin/stat -c '%F %u:%g %a' /config /data /cache"
        ).splitlines()
        assert defaults == ["directory 1000:1000 755"] * 3, f"unexpected image directory metadata: {defaults}"

        def owned(path):
            machine.succeed(f"mkdir -p {path}; chown 1000:1000 {path}")
            return path

        # Distinct administrator-provisioned /config, /data and optional /cache.
        def data(name, persistent_cache=True):
            path = owned("/var/lib/" + name)
            mounts = f"-v {owned(path + '-config')}:/config -v {path}:/data"
            if not persistent_cache:
                return mounts
            return mounts + f" -v {owned(path + '-cache')}:/cache"

        def uninitialised(mounts):
            status, output = machine.execute(f"podman run --rm {mounts} eidetica:dev /bin/eidetica info 2>&1")
            assert status == 1 and "not initialised" in output, "storage must remain uninitialised"

        def refused(name, mounts, options, diagnostic):
            status, output = machine.execute(
                f"podman run --name {name} {mounts} {options} eidetica:dev {entrypoint} info 2>&1"
            )
            assert status == 1, f"{name}: expected refusal exit 1, got {status}"
            assert diagnostic in output, f"{name}: missing refusal diagnostic"
            uninitialised(mounts)
            machine.succeed(f"podman rm {name}")

        # Generate synthetic credentials without printing their values or cookies.
        machine.succeed(
            "umask 077; head -c 24 /dev/urandom | base64 | tr -d '\\n' >/var/lib/admin-password; "
            "head -c 24 /dev/urandom | base64 | tr -d '\\n' >/var/lib/wrong-password; "
            "chown 1000:1000 /var/lib/admin-password"
        )
        secret = "-v /var/lib/admin-password:/run/secrets/admin_password:ro"
        mounts = data("secret-data")
        # A file takes priority over both other configured credential sources.
        machine.succeed(
            f"podman run -d --name eidetica-test -p 5942:5942 {mounts} {secret} "
            "-e EIDETICA_ADMIN_PASSWORD=unused-fallback -e EIDETICA_ALLOW_PASSWORDLESS_ADMIN=1 eidetica:dev"
        )
        machine.wait_until_succeeds("curl -fsS http://localhost:5942/health", timeout=30)

        machine.fail("curl -fsS http://localhost:5942/login")
        machine.succeed("podman stop eidetica-test; podman rm eidetica-test")

        def start_dashboard(mounts, options=""):
            # Loopback is shared with this disposable VM only. Password checks
            # go through the packaged dashboard and the container's own socket.
            machine.succeed(
                f"podman run -d --name eidetica-test --network=host {mounts} {options} "
                f"eidetica:dev {entrypoint} daemon --socket /data/service.sock"
            )
            # The socket can exist before the daemon serves Service requests.
            # Supervise foreground podman exec so a failed startup handshake
            # is retried within the health deadline, not lost in a detach.
            machine.succeed(
                "systemd-run --unit=eidetica-test-dashboard --collect "
                "-p Restart=on-failure -p RestartSec=1s -p StartLimitBurst=30 "
                "/run/current-system/sw/bin/podman exec eidetica-test "
                "/bin/eidetica-dashboard --socket /data/service.sock"
            )
            try:
                machine.wait_until_succeeds(
                    "curl -fsS --max-time 2 http://localhost:5942/health | grep -F '\"backend\":\"daemon\"'", timeout=30
                )
            except Exception:
                _, diagnostics = machine.execute("journalctl -u eidetica-test-dashboard --no-pager; podman logs eidetica-test 2>&1")
                machine.log(diagnostics)
                machine.execute("systemctl stop eidetica-test-dashboard")
                raise

        def stop_dashboard():
            machine.succeed("systemctl stop eidetica-test-dashboard && podman stop eidetica-test && podman rm eidetica-test")

        def login(password_file=None):
            password = f"--data-urlencode password@{password_file}" if password_file else "--data 'password='"
            return machine.succeed(
                "set -eu; umask 077; tmp=$(mktemp -d); trap 'rm -rf \"$tmp\"' EXIT; cookies=$tmp/cookies; "
                "url=http://localhost:5942/login; "
                "page=$(curl -fsS -c \"$cookies\" \"$url\"); "
                r"""generation=$(printf '%s' "$page" | sed -n 's/.*name="generation" value="\([^"]*\)".*/\1/p'); """
                "test -n \"$generation\"; "
                "status=$(curl -sS -o /dev/null -w '%{http_code}' -b \"$cookies\" -c \"$cookies\" -H 'Origin: http://localhost:5942' "
                f"--data username=admin --data \"generation=$generation\" {password} \"$url\"); "
                "if [ \"$status\" = 303 ]; then "
                "browse=$(curl -fsS -b \"$cookies\" -o \"$tmp/page\" -w '%{http_code}' http://localhost:5942/dashboard); "
                "test \"$browse\" = 200; grep -Fq '<title>Eidetica - Dashboard</title>' \"$tmp/page\"; fi; "
                "printf '%s' \"$status\""
            ).strip()

        start_dashboard(mounts)
        correct, empty, wrong = login("/var/lib/admin-password"), login(), login("/var/lib/wrong-password")
        machine.log(f"Secret-file login status: correct={correct}, empty={empty}, wrong={wrong}")
        assert correct == "303", "secret-file password must authenticate"
        assert empty == "200", "empty password must not authenticate"
        assert wrong == "200", "wrong password must not authenticate"
        stop_dashboard()
        # The packaged binary used distinct durable/cache mounts with no
        # credential/history tables in C. Record both images while stopped.
        machine.succeed("test -s /var/lib/secret-data/eidetica.db")
        cache_files = machine.succeed("find /var/lib/secret-data-cache -name '*.sqlite'").splitlines()
        assert len(cache_files) == 1, "instance-key cache file must be separate from /config"
        cache_path = cache_files[0]
        assert not machine.succeed("find /var/lib/secret-data -name '*.cache' -o -name '*.sqlite'").strip()
        assert not machine.succeed("find /var/lib/secret-data-config -mindepth 1").strip(), "/config must not hold storage"
        old_names = set(machine.succeed(f"sqlite3 {cache_path} 'SELECT namespace_id FROM store_state_namespaces WHERE status = 1'").splitlines())
        assert old_names, "real login reads must populate Derived records in /cache"
        assert machine.succeed(f"sqlite3 {cache_path} \"SELECT count(*) FROM sqlite_master WHERE name IN ('entries','local_accounts','instance_secrets','verified_tips')\"").strip() == "0"
        # Restart without any credential source: skip bootstrap and preserve admin.
        start_dashboard(mounts)
        assert login("/var/lib/admin-password") == "303"
        assert login() == "200"
        stop_dashboard()
        retained_names = set(machine.succeed(f"sqlite3 {cache_path} 'SELECT namespace_id FROM store_state_namespaces WHERE status = 1'").splitlines())
        assert old_names & retained_names, "restart must reuse immutable Snapshot namespaces"
        # Supported offline recreation: remove only this instance's C image
        # and SQLite sidecars, not its stable ownership sidecar or shared root.
        machine.succeed(f"rm -f {cache_path} {cache_path}-wal {cache_path}-shm {cache_path}-journal")
        # A stopped process can leave WAL to checkpoint on the next open.
        # Compare SQLite's complete logical image, not an uncheckpointed main file.
        machine.succeed("sqlite3 /var/lib/secret-data/eidetica.db .dump > /var/lib/history-before-recreate.sql")
        machine.succeed(f"podman run --rm {mounts} eidetica:dev /bin/eidetica info")
        machine.succeed("sqlite3 /var/lib/secret-data/eidetica.db .dump > /var/lib/history-after-recreate.sql; cmp /var/lib/history-before-recreate.sql /var/lib/history-after-recreate.sql")
        machine.succeed(f"test -s {cache_path}")
        start_dashboard(mounts)
        assert login("/var/lib/admin-password") == "303", "cache recreation must preserve native credentials"
        stop_dashboard()

        # Legacy layout: an instance bootstrapped in /config by an older image,
        # reproduced through the explicit compatibility override.
        legacy = owned("/var/lib/legacy")
        legacy_cache = owned("/var/lib/legacy-cache")
        legacy_info = machine.succeed(
            f"podman run --rm -v {legacy}:/config -v {legacy_cache}:/cache {secret} "
            f"-e EIDETICA_DATA_DIR=/config eidetica:dev {entrypoint} info"
        )
        machine.succeed(f"test -s {legacy}/eidetica.db")
        dump = "sqlite3 {}/eidetica.db .dump > /var/lib/{}.sql"
        machine.succeed(dump.format(legacy, "legacy-before"))

        def legacy_unchanged():
            machine.succeed(dump.format(legacy, "legacy-after") + "; cmp /var/lib/legacy-before.sql /var/lib/legacy-after.sql")

        # The new default refuses before any open, despite a usable credential
        # that would otherwise bootstrap a fresh instance in the empty /data.
        status, output = machine.execute(
            f"podman run --rm -v {legacy}:/config -v {legacy_cache}:/cache {secret} eidetica:dev {entrypoint} info 2>&1"
        )
        assert status == 1 and "legacy /config location" in output, f"legacy store must be refused: {output}"
        legacy_unchanged()

        # Two stores are ambiguous: neither is selected, opened or changed.
        other = data("other-data")
        machine.succeed(f"podman run --rm {other} {secret} eidetica:dev {entrypoint} info")
        machine.succeed(dump.format("/var/lib/other-data", "other-before"))
        status, output = machine.execute(
            f"podman run --rm -v {legacy}:/config -v /var/lib/other-data:/data eidetica:dev {entrypoint} info 2>&1"
        )
        assert status == 1 and "both /config and /data" in output, f"ambiguous stores must be refused: {output}"
        legacy_unchanged()
        machine.succeed(dump.format("/var/lib/other-data", "other-after") + "; cmp /var/lib/other-before.sql /var/lib/other-after.sql")

        # Documented relocation: mount the same directory at /data. Nothing moves,
        # and the instance identity, history and credentials are retained.
        relocated = f"-v {owned('/var/lib/legacy-new-config')}:/config -v {legacy}:/data -v {legacy_cache}:/cache"
        relocated_info = machine.succeed(f"podman run --rm {relocated} eidetica:dev {entrypoint} info")
        device = lambda text: [line for line in text.splitlines() if line.startswith("Device ID:")]
        assert device(legacy_info) and device(legacy_info) == device(relocated_info), "relocation must keep the instance"
        legacy_unchanged()
        start_dashboard(relocated)
        assert login("/var/lib/admin-password") == "303", "relocation must preserve native credentials"
        assert login() == "200"
        stop_dashboard()

        refused("missing", data("missing-data"), "", "refusing to bootstrap admin user without credentials")
        # cat on a directory fails after the source has been selected. Neither
        # environment credentials nor passwordless opt-in may mask that failure.
        machine.succeed("mkdir /var/lib/broken-secret")
        refused(
            "read-error", data("read-error-data"),
            "-v /var/lib/broken-secret:/run/secrets/admin_password:ro "
            "-e EIDETICA_ADMIN_PASSWORD=unused-fallback -e EIDETICA_ALLOW_PASSWORDLESS_ADMIN=1",
            "failed to read admin password file",
        )

        # An existing but unreadable file is not an absent credential source.
        machine.succeed("touch /var/lib/unreadable-secret; chmod 000 /var/lib/unreadable-secret")
        refused(
            "unreadable", data("unreadable-data"),
            "-v /var/lib/unreadable-secret:/run/secrets/admin_password:ro "
            "-e EIDETICA_ADMIN_PASSWORD=unused-fallback -e EIDETICA_ALLOW_PASSWORDLESS_ADMIN=1",
            "failed to read admin password file",
        )

        # No /cache mount: the image-owned writable directory is disposable.
        mounts = data("env-data", persistent_cache=False)
        start_dashboard(mounts, '-e EIDETICA_ADMIN_PASSWORD="$(cat /var/lib/admin-password)"')
        assert login("/var/lib/admin-password") == "303"
        assert login() == "200"
        stop_dashboard()

        start_dashboard(data("passwordless-data"), "-e EIDETICA_ALLOW_PASSWORDLESS_ADMIN=1")
        assert login() == "303"
        stop_dashboard()
        machine.log("OCI container integration test passed: distinct config/data/cache mounts, restart, legacy refusal/relocation, offline cache recreation, credentials, refusal and disposable image cache")
      '';
    };
  };
}
