{ config, lib, pkgs, ... }:
let
  cfg = config.services.nucleusd;
  rootless = cfg.rootlessUser != null;
  launcher = pkgs.writeShellScript "nucleus-rootless" (builtins.readFile ./engine-rootless.sh);
  privateConfig = pkgs.writeText "nucleus-containerd.toml" ''
    version = 3
    disabled_plugins = ["io.containerd.grpc.v1.cri", "io.containerd.nri.v1.nri", "io.containerd.internal.v1.opt"]
  '';
  userService = description: command: {
    inherit description;
    unitConfig.ConditionUser = cfg.rootlessUser;
    path = [
      cfg.package pkgs.coreutils pkgs.containerd pkgs.rootlesskit pkgs.slirp4netns
      pkgs.systemd pkgs.iptables pkgs.iproute2 pkgs.util-linux pkgs.buildkit
    ] ++ lib.optional cfg.buildkit pkgs.gitMinimal;
    serviceConfig = {
      ExecStart = "${launcher} ${command}";
      Restart = "on-failure";
      RestartSec = 2;
      Delegate = true;
    };
  };
  userClient = description: command: (userService description command) // {
    wantedBy = [ "default.target" ];
    requires = [ "nucleus-containerd.service" ];
    after = [ "nucleus-containerd.service" ];
    partOf = [ "nucleus-containerd.service" ];
  };
  socketAlias = ''
    link=/run/docker.sock
    target=/run/nucleus/docker.sock
    is_nucleus_link() {
      local dest
      IFS= read -r -d "" dest < <(${pkgs.coreutils}/bin/readlink -z -- "$link") &&
        [[ "$dest" == "$target" ]]
    }
  '';
  builderConfig = pkgs.writeText "nucleus-buildkit.toml" (''
    [worker.containerd.runtime]
      name = "io.containerd.runc.v2"
      options = { BinaryName = "${cfg.package.runtime}/bin/nucleus" }
  '' + lib.optionalString rootless ''
    [cdi]
      disabled = true
  '');
in
{
  options.services.nucleusd = {
    enable = lib.mkEnableOption "Nucleus Docker-compatible Engine";
    package = lib.mkOption { type = lib.types.package; };
    rootlessUser = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Run the engine and its private containerd in this normal user's session. Requires subordinate UID and GID ranges.";
    };
    hardened = lib.mkEnableOption "enforce the hardened OCI profile for all workloads";
    buildkit = lib.mkEnableOption "a BuildKit worker in the nucleus containerd namespace";
    installClient = lib.mkEnableOption "the stock Docker CLI and Compose plugin";
    dockerSocket = lib.mkEnableOption "an owner-only alias at /run/docker.sock for default Docker clients";
  };

  config = lib.mkIf cfg.enable (lib.mkMerge [
    {
      assertions = lib.optional cfg.dockerSocket {
        assertion = !rootless && !config.virtualisation.docker.enable
          && !(config.virtualisation.podman.dockerSocket.enable or false);
        message = "services.nucleusd.dockerSocket requires rootful mode and exclusive use of /run/docker.sock.";
      };
      environment.systemPackages = lib.optionals cfg.installClient [ pkgs.docker-client pkgs.docker-compose ];
    }
    (lib.mkIf rootless {
      assertions = [{
        assertion = config.users.users.${cfg.rootlessUser}.isNormalUser or false;
        message = "services.nucleusd.rootlessUser must identify a configured normal user.";
      }];
      boot.kernelModules = [ "tun" "bridge" "br_netfilter" "nf_nat" ];
      systemd.user.services = {
        nucleus-containerd = userService "Rootless Nucleus containerd" "backend ${privateConfig}";
        nucleusd = userClient "Rootless Nucleus engine"
          ("engine" + lib.optionalString cfg.hardened " --hardened");
        nucleus-buildkit = lib.mkIf cfg.buildkit
          (userClient "Rootless Nucleus BuildKit" "builder ${builderConfig}");
      };
    })
    (lib.mkIf (!rootless) {
      virtualisation.containerd.enable = true;
      boot.kernel.sysctl."net.ipv4.ip_forward" = 1;
      systemd.services.containerd.path = [ pkgs.systemd pkgs.util-linux pkgs.iproute2 pkgs.iptables ];
      systemd.services.nucleusd = {
        description = "Nucleus container engine";
        requires = [ "containerd.service" ];
        after = [ "containerd.service" ];
        wantedBy = [ "multi-user.target" ];
        path = [ pkgs.containerd pkgs.systemd pkgs.iptables pkgs.iproute2 pkgs.util-linux ];
        preStart = lib.optionalString cfg.dockerSocket (socketAlias + ''
          if ! is_nucleus_link; then
            ${pkgs.coreutils}/bin/ln -sT -- "$target" "$link"
          fi
        '');
        postStop = lib.optionalString cfg.dockerSocket (socketAlias + ''
          if is_nucleus_link; then
            ${pkgs.coreutils}/bin/unlink -- "$link"
          fi
        '');
        serviceConfig = {
          ExecStart = "${cfg.package}/bin/nucleusd" + lib.optionalString cfg.hardened " --hardened";
          StateDirectory = "nucleusd";
          StateDirectoryMode = "0700";
          RuntimeDirectory = "nucleusd";
          RuntimeDirectoryMode = "0700";
          Restart = "on-failure";
          Delegate = true;
        };
      };
      systemd.services.nucleus-buildkit = lib.mkIf cfg.buildkit {
        description = "Nucleus BuildKit worker";
        requires = [ "containerd.service" ];
        after = [ "containerd.service" ];
        wantedBy = [ "multi-user.target" ];
        path = [ pkgs.iptables pkgs.gitMinimal ];
        serviceConfig = {
          ExecStart = "${pkgs.buildkit}/bin/buildkitd --config ${builderConfig} --oci-worker=false --containerd-worker=true --containerd-worker-namespace=nucleus --root=/var/lib/nucleusd/buildkit --addr=unix:///run/nucleus/buildkit.sock";
          Restart = "on-failure";
          Delegate = true;
        };
      };
    })
  ]);
}
