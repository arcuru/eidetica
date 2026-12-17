{
  config,
  lib,
  pkgs,
  ...
}:
with lib; let
  cfg = config.services.eidetica;
  dashboard = import ./dashboard-service.nix lib cfg socket;
  socket = cfg.environment.EIDETICA_SOCKET or "${cfg.dataDir}/service.sock";
in {
  options.services.eidetica = {
    enable = mkEnableOption "Eidetica decentralized database server";

    package = mkOption {
      type = types.package;
      default = pkgs.eidetica;
      defaultText = literalExpression "pkgs.eidetica";
      description = "The eidetica package to use.";
    };

    daemon = mkOption {
      type = types.bool;
      default = false;
      description = "Run the Unix-socket daemon rather than legacy serve mode.";
    };

    dashboard = mkOption {
      type = types.bool;
      default = false;
      description = "Run eidetica-dashboard alongside the Unix daemon, at the configured loopback address and port.";
    };

    httpSyncBind = mkOption {
      type = types.nullOr types.str;
      default = null;
      example = "0.0.0.0:5942";
      description = ''
        Inbound HTTP peer sync bind (IP:port); requires daemon. Null keeps HTTP
        client-only. Use a distinct port when the dashboard is enabled.
        IPv6 addresses must be bracketed, for example [::1]:5942.
      '';
    };

    port = mkOption {
      type = types.port;
      default = 5942;
      description = "Port for the eidetica server to listen on.";
    };

    host = mkOption {
      type = types.str;
      default = "127.0.0.1";
      description = "Bind address for HTTP sync in serve mode, or a numeric loopback address for the dashboard.";
    };

    backend = mkOption {
      type = types.enum ["sqlite" "postgres" "inmemory"];
      default = "sqlite";
      description = "Storage backend to use.";
    };

    cacheBackend = mkOption {
      type = types.nullOr (types.enum ["sqlite" "inmemory"]);
      default = null;
      description = ''
        Derived-cache engine, selected independently of `backend`. Null keeps
        the backend's own cache. `sqlite` uses a file under /var/cache/eidetica
        and requires a persistent backend.
      '';
    };

    dataDir = mkOption {
      type = types.path;
      default = "/var/lib/eidetica";
      description = "Directory for eidetica data storage.";
    };

    postgresUrl = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "PostgreSQL connection URL (required when backend=postgres).";
    };

    openFirewall = mkOption {
      type = types.bool;
      default = false;
      description = "Whether to open the HTTP peer sync port in serve mode or for a daemon with httpSyncBind configured. Does not expose the loopback dashboard.";
    };

    user = mkOption {
      type = types.str;
      default = "eidetica";
      description = "User account under which eidetica runs.";
    };

    group = mkOption {
      type = types.str;
      default = "eidetica";
      description = "Group under which eidetica runs.";
    };

    initialUser = mkOption {
      type = types.str;
      default = "admin";
      description = ''
        Username of the initial admin user created on first start.

        The service requires an initialised backend with an admin user. On
        first start (when the backend is not yet initialised) the service
        bootstraps this user; subsequent starts detect the existing instance
        and skip initialisation. The bootstrap credential is controlled by
        `initialPasswordFile` (recommended) or `allowPasswordlessAdmin` —
        exactly one of those must be set, or the module refuses to evaluate.
      '';
    };

    initialPasswordFile = mkOption {
      type = types.nullOr types.path;
      default = null;
      example = "/run/agenix/eidetica-admin-password";
      description = ''
        Path to a file containing the initial admin user's password. The
        file is read by systemd via `LoadCredential` (so it can live on a
        root-owned secret store outside the service user's reach) and
        passed to `eidetica daemon init` via the `EIDETICA_ADMIN_PASSWORD`
        environment variable on first start.

        Exactly one of `initialPasswordFile` or `allowPasswordlessAdmin`
        must be set; without either, the module fails closed at evaluation
        time rather than silently creating a passwordless admin.
      '';
    };

    allowPasswordlessAdmin = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Bootstrap the initial admin user with an **empty password**, using
        the ordinary encrypted credential bundle format. Empty-string wrapping
        provides no meaningful confidentiality against a bundle holder.
        A passwordless admin means anyone who can reach the
        service can act as admin, so only set this for trusted/LAN
        deployments or local development. Use `initialPasswordFile`
        instead for any deployment where others can reach the web
        listener.
      '';
    };

    environment = mkOption {
      type = types.attrsOf types.str;
      default = {};
      description = "Additional environment variables for the service.";
    };
  };

  config = mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.httpSyncBind == null || cfg.daemon;
        message = "services.eidetica.httpSyncBind requires services.eidetica.daemon";
      }
      {
        assertion = !cfg.dashboard || cfg.daemon;
        message = "services.eidetica.dashboard requires services.eidetica.daemon";
      }
      dashboard.loopbackAssertion
      dashboard.distinctPortsAssertion
      dashboard.socketAssertion
      {
        assertion = !(cfg.backend == "inmemory" && cfg.cacheBackend == "sqlite");
        message = "services.eidetica.cacheBackend = \"sqlite\" requires a persistent backend";
      }
      {
        assertion = cfg.backend != "postgres" || cfg.postgresUrl != null;
        message = "services.eidetica.postgresUrl is required when backend is postgres";
      }
      {
        # XOR: exactly one of initialPasswordFile / allowPasswordlessAdmin.
        # Both unset → fail closed (no silent passwordless bootstrap).
        # Both set → ambiguous; reject.
        assertion = (cfg.initialPasswordFile != null) != cfg.allowPasswordlessAdmin;
        message = ''
          services.eidetica requires exactly one of the following to bootstrap the initial admin user on first start:

            services.eidetica.initialPasswordFile = "/path/to/password-file";
              (recommended; the file is read via systemd LoadCredential)

            services.eidetica.allowPasswordlessAdmin = true;
              (INSECURE — anyone reaching the service becomes admin; trusted/LAN only)

          Without one of these the service would either crash-loop on a fresh backend or silently create a passwordless admin, so the module refuses to evaluate.
        '';
      }
    ];

    # Warn loudly when the operator opted into a passwordless admin AND a web
    # listener is running. The assertion above already ensures the opt-in is
    # explicit; this makes the consequence visible at rebuild time.
    warnings = optional (cfg.allowPasswordlessAdmin && cfg.dashboard) ''
      services.eidetica.allowPasswordlessAdmin is true and the dashboard listens on ${cfg.host}:${toString cfg.port}.
      Anyone who can reach it, including other local users, can log in as admin.
      Use services.eidetica.initialPasswordFile to bootstrap with a password.
    '';

    # Create user and group
    users.users.${cfg.user} = {
      isSystemUser = true;
      inherit (cfg) group;
      home = cfg.dataDir;
      createHome = true;
      description = "Eidetica service user";
    };

    users.groups.${cfg.group} = {};

    # Systemd service
    systemd.services.eidetica = {
      description = "Eidetica Decentralized Database Server";
      after = ["network.target"];
      wants = optional cfg.dashboard "eidetica-dashboard.service";
      wantedBy = ["multi-user.target"];

      environment =
        {
          EIDETICA_PORT = toString cfg.port;
          EIDETICA_HOST = cfg.host;
          EIDETICA_BACKEND = cfg.backend;
          EIDETICA_DATA_DIR = cfg.dataDir;
          XDG_CACHE_HOME = "/var/cache";
          EIDETICA_SOCKET = socket;
        }
        // optionalAttrs (cfg.postgresUrl != null) {
          EIDETICA_POSTGRES_URL = cfg.postgresUrl;
        }
        // optionalAttrs (cfg.cacheBackend != null) {
          EIDETICA_CACHE_BACKEND = cfg.cacheBackend;
        }
        // optionalAttrs (cfg.httpSyncBind != null) {
          EIDETICA_HTTP_SYNC_BIND = cfg.httpSyncBind;
        }
        // cfg.environment;

      serviceConfig =
        {
          Type = "simple";
          User = cfg.user;
          Group = cfg.group;
          WorkingDirectory = cfg.dataDir;

          # Bootstrap the initial admin user on first start. `eidetica info`
          # exits non-zero only when the backend is not yet initialised, so this
          # is idempotent: it inits once, then no-ops on every subsequent start.
          # The credential source is decided at module-evaluation time by the
          # initialPasswordFile / allowPasswordlessAdmin assertion above.
          ExecStartPre = let
            initIfNeeded = pkgs.writeShellScript "eidetica-init-if-needed" (
              ''
                set -eu
                if ${cfg.package}/bin/eidetica info >/dev/null 2>&1; then
                  exit 0
                fi
              ''
              + (
                if cfg.initialPasswordFile != null
                then ''
                  EIDETICA_ADMIN_PASSWORD="$(cat "$CREDENTIALS_DIRECTORY/admin-password")" \
                    ${cfg.package}/bin/eidetica daemon init \
                      --username ${escapeShellArg cfg.initialUser}
                ''
                else ''
                  echo "WARNING: bootstrapping a PASSWORDLESS admin user (${escapeShellArg cfg.initialUser})." >&2
                  echo "         Anyone who can reach the service can act as admin." >&2
                  ${cfg.package}/bin/eidetica daemon init \
                    --username ${escapeShellArg cfg.initialUser} \
                    --passwordless
                ''
              )
            );
          in "${initIfNeeded}";

          ExecStart = "${cfg.package}/bin/eidetica ${
            if cfg.daemon
            then "daemon"
            else "serve"
          }";
          Restart = "on-failure";
          RestartSec = "5s";

          # Security hardening
          NoNewPrivileges = true;
          ProtectSystem = "strict";
          ProtectHome = true;
          PrivateTmp = true;
          ReadWritePaths = [cfg.dataDir];
          CacheDirectory = "eidetica";
        }
        // optionalAttrs (cfg.initialPasswordFile != null) {
          # systemd reads the file as root and exposes it to the service at
          # $CREDENTIALS_DIRECTORY/admin-password, so the unprivileged
          # service user never needs read access to the original file.
          LoadCredential = ["admin-password:${cfg.initialPasswordFile}"];
        };
    };

    systemd.services.eidetica-dashboard = mkIf cfg.dashboard {
      description = "Eidetica Web Dashboard";
      wantedBy = ["multi-user.target"];
      requires = ["eidetica.service"];
      after = ["eidetica.service"];
      partOf = ["eidetica.service"];
      environment.EIDETICA_SOCKET = socket;
      serviceConfig = {
        ExecStart = dashboard.command;
        User = cfg.user;
        Group = cfg.group;
        Restart = "on-failure";
        RestartSec = "5s";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
      };
    };

    # Firewall configuration
    networking.firewall.allowedTCPPorts = mkIf cfg.openFirewall (
      optional (!cfg.daemon) cfg.port
      ++ optional (cfg.daemon && cfg.httpSyncBind != null)
      (toInt (last (splitString ":" cfg.httpSyncBind)))
    );
  };
}
