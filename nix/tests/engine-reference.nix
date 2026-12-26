# Run the same Compose and device workflows against a stock Docker daemon. No custom
# OCI runtime, daemon configuration, or connection to the builder's Docker.
{ pkgs, nucleus }:
let
  inherit (import ./oci-common.nix { inherit pkgs nucleus; }) image;
in
pkgs.testers.runNixOSTest {
  name = "nucleus-engine-reference";
  globalTimeout = 300;
  nodes.machine = {
    virtualisation = {
      docker.enable = true;
      diskImage = null;
      memorySize = 3072;
      cores = 2;
      sharedDirectories = pkgs.lib.mkForce {
        nix-store = { source = builtins.storeDir; target = "/nix/.ro-store"; cache = "always"; };
      };
    };
    environment.systemPackages = [ pkgs.docker-compose ];
  };
  testScript = ''
    import json

    machine.wait_for_unit("docker.service")
    machine.succeed("docker version", "docker compose version", "docker load -i ${image}")
  '' + builtins.readFile ./engine-jobs.py + builtins.readFile ./engine-devices.py + ''
    with subtest("Docker checks absent devices on start"):
        machine.succeed("docker create --network none --name absent --device /dev/missing test true")
        machine.fail("docker start absent")
        machine.succeed("docker rm absent")
    machine.succeed("systemctl stop docker.socket docker.service")
    machine.crash()
  '';
}
