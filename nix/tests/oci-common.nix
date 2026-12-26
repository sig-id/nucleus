# Shared by the VM tests of Nucleus as a container engine's runtime.
{ pkgs, nucleus }:

rec {
  image = pkgs.dockerTools.buildImage {
    name = "test";
    tag = "latest";
    copyToRoot = pkgs.buildEnv {
      name = "root";
      # Static packages use musl, whose fork() glibc images do not cover.
      paths = [
        pkgs.pkgsStatic.busybox
        pkgs.dockerTools.fakeNss
        (pkgs.runCommand "busybox32" { } ''
          mkdir -p $out/bin32
          ln -s ${pkgs.pkgsi686Linux.busybox}/bin/busybox $out/bin32/busybox
        '')
      ];
      pathsToLink = [ "/bin" "/bin32" "/etc" ];
    };
    runAsRoot = null;
    extraCommands = "mkdir -m 1777 tmp";
    config = {
      Env = [ "PATH=/bin" ];
      Cmd = [ "/bin/sh" ];
    };
  };

  common = {
    virtualisation = {
      # Root in memory: guest boots do not wait for the builder's disk.
      diskImage = null;
      memorySize = 3072;
      cores = 2;
      docker = {
        enable = true;
        daemon.settings.runtimes = {
          nucleus.path = "${nucleus}/bin/nucleus";
          nucleus-hardened = {
            path = "${nucleus}/bin/nucleus";
            runtimeArgs = [ "--hardened" ];
          };
        };
      };
    };
    # Docker uses AppArmor only if the parser is at its traditional path, and
    # its generated profile does not load on NixOS. It leaves a profile of that
    # name alone, so provide one, with a rule that shows it is enforced.
    security.apparmor = {
      enable = true;
      policies.docker-default.profile = ''
        profile docker-default flags=(attach_disconnected,mediate_deleted) {
          network,
          capability,
          file,
          mount,
          umount,
          signal,
          ptrace,
          unix,
          deny /denied-by-apparmor rw,
        }
      '';
    };
    systemd.services.docker = {
      after = [ "apparmor.service" ];
      preStart = ''
        mkdir -p /sbin
        ln -sfn ${pkgs.apparmor-parser}/bin/apparmor_parser /sbin/apparmor_parser
      '';
    };
    # Provides /dev/ram0, a block device for the device filter test.
    boot.kernelModules = [ "brd" ];
  };
}
