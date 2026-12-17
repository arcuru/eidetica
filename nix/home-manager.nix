{
  config,
  lib,
  pkgs,
  ...
}:
with lib; let
  cfg = config.services.eidetica;
  dashboard = import ./dashboard-service.nix lib cfg socket;
  socket = cfg.environment.EIDETICA_SOCKET or "%t/eidetica/service.sock";
  socketEnvironment = builtins.toJSON "EIDETICA_SOCKET=${socket}";
in {
  options.services.eidetica = {
    enable = mkEnableOption "Eidetica decentralized database server (user service)";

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

    dataDir = mkOption {
      type = types.path;
      default = "${config.xdg.dataHome}/eidetica";
      defaultText = literalExpression ''"''${config.xdg.dataHome}/eidetica"'';
      description = "Directory for eidetica data storage.";
    };

    postgresUrl = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "PostgreSQL connection URL (required when backend=postgres).";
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
        assertion = cfg.backend != "postgres" || cfg.postgresUrl != null;
        message = "services.eidetica.postgresUrl is required when backend is postgres";
      }
    ];

    # Ensure data directory exists
    home.activation.createEideticaDataDir = lib.hm.dag.entryAfter ["writeBoundary"] ''
      mkdir -p "${cfg.dataDir}"
    '';

    # Systemd user service
    systemd.user.services.eidetica = {
      Unit = {
        Description = "Eidetica Decentralized Database Server";
        After = ["network-online.target"];
        Wants = ["network-online.target"] ++ optional cfg.dashboard "eidetica-dashboard.service";
      };

      Service = {
        Type = "simple";
        WorkingDirectory = cfg.dataDir;
        ExecStart = "${cfg.package}/bin/eidetica ${
          if cfg.daemon
          then "daemon"
          else "serve"
        }";
        Restart = "on-failure";
        RestartSec = "5s";
        Environment =
          [
            "EIDETICA_PORT=${toString cfg.port}"
            "EIDETICA_HOST=${cfg.host}"
            "EIDETICA_BACKEND=${cfg.backend}"
            "EIDETICA_DATA_DIR=${cfg.dataDir}"
          ]
          ++ optional cfg.daemon socketEnvironment
          ++ optional (cfg.postgresUrl != null) "EIDETICA_POSTGRES_URL=${cfg.postgresUrl}"
          ++ optional (cfg.httpSyncBind != null) "EIDETICA_HTTP_SYNC_BIND=${cfg.httpSyncBind}"
          ++ mapAttrsToList (name: value: "${name}=${value}") (
            if cfg.daemon
            then removeAttrs cfg.environment ["EIDETICA_SOCKET"]
            else cfg.environment
          );
      };

      Install = {
        WantedBy = ["default.target"];
      };
    };

    systemd.user.services.eidetica-dashboard = mkIf cfg.dashboard {
      Unit = {
        Description = "Eidetica Web Dashboard";
        Requires = ["eidetica.service"];
        After = ["eidetica.service"];
        PartOf = ["eidetica.service"];
      };
      Service = {
        ExecStart = dashboard.command;
        Environment = [socketEnvironment];
        Restart = "on-failure";
        RestartSec = "5s";
      };
      Install.WantedBy = ["default.target"];
    };
  };
}
