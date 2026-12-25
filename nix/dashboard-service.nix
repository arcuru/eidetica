lib: cfg: socket: let
  # Accept only numeric loopback addresses, as eidetica-dashboard does.
  octet = "(0|[1-9][0-9]?|1[0-9]{2}|2[0-4][0-9]|25[0-5])";
  matches = pattern: value: builtins.match pattern value != null;
  ipv6 = lib.splitString "::" cfg.host;
  left = builtins.head ipv6;
  right = lib.last ipv6;
  # Match the port independently of IPv4/IPv6 spelling or wildcard binds.
  collides = bind: bind != null && matches ".*:0*${toString cfg.port}" bind;
in {
  distinctPortsAssertion = {
    assertion =
      !cfg.dashboard
      || cfg.port == 0
      || !(lib.any collides [
        cfg.httpSyncBind
        (cfg.environment.EIDETICA_HTTP_SYNC_BIND or null)
      ]);
    message = "services.eidetica.httpSyncBind and the dashboard's services.eidetica.port must use distinct ports.";
  };

  loopbackAssertion = {
    assertion =
      !cfg.dashboard
      || (
        matches "127(\\.${octet}){3}" cfg.host
        || matches "(0{1,4}:){7}0{0,3}1" cfg.host
        || (builtins.length ipv6
          == 2
          && matches "((0{1,4}:)*0{1,4})?" left
          && matches "(0{1,4}:)*0{0,3}1" right
          && builtins.length (lib.splitString ":" (lib.optionalString (left != "") "${left}:" + right)) <= 7)
      );
    message = "services.eidetica.dashboard requires a numeric loopback services.eidetica.host (e.g. 127.0.0.1 or ::1). Public and wildcard binds are no longer supported for the dashboard.";
  };

  socketAssertion = {
    assertion =
      !cfg.dashboard
      || ((lib.hasPrefix "/" socket || lib.hasPrefix "%t/" socket)
        && !(lib.hasInfix "?" socket || lib.hasInfix "#" socket));
    message = ''
      With services.eidetica.dashboard enabled, EIDETICA_SOCKET must be an absolute path (or start with %t/) without '?' or '#'.
      Replace relative paths with absolute paths under services.eidetica.dataDir and rename any socket path components containing '?' or '#'.
    '';
  };

  # systemd expands the shared socket variable as exactly one argument.
  command = "${cfg.package}/bin/eidetica-dashboard --host ${cfg.host} --port ${toString cfg.port} --socket \${EIDETICA_SOCKET}";
}
