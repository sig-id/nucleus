# The guest has no system-wide engine. All Docker operations go through a
# normal account with delegated subuids, including the image import.
{ pkgs, nucleus, engine }:
let
  inherit (import ./oci-common.nix { inherit pkgs nucleus; }) image;
in
pkgs.testers.runNixOSTest {
  name = "nucleus-engine-rootless";
  globalTimeout = 480;
  nodes.machine = {
    imports = [ ../engine-module.nix ];
    users.users.worker = {
      isNormalUser = true;
      uid = 1234;
      linger = true;
      subUidRanges = [{ startUid = 400000; count = 65536; }];
      subGidRanges = [{ startGid = 400000; count = 65536; }];
    };
    users.users.observer.isNormalUser = true;
    services.nucleusd = {
      enable = true;
      package = engine;
      rootlessUser = "worker";
      installClient = true;
      buildkit = true;
    };
    virtualisation = {
      diskImage = null;
      memorySize = 4096;
      cores = 3;
      sharedDirectories = pkgs.lib.mkForce {
        nix-store = { source = builtins.storeDir; target = "/nix/.ro-store"; cache = "always"; };
      };
    };
  };
  testScript = ''
    machine.wait_for_unit("user@1234.service")
    user = "runuser -u worker -- env XDG_RUNTIME_DIR=/run/user/1234 DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1234/bus "
    sock = "/run/user/1234/nucleusd/docker.sock"
    docker = user + "DOCKER_HOST=unix://" + sock + " docker "
    try:
        with subtest("E64 - per-user socket and private backend"):
            machine.wait_until_succeeds(docker + "info", timeout=55)
            machine.fail("command -v dockerd", "systemctl is-active containerd.service",
                         "runuser -u observer -- docker -H unix://" + sock + " version")
            machine.succeed("test ! -e /run/docker.sock && test ! -e /run/containerd/containerd.sock",
                            "test $(stat -c '%u:%a' " + sock + ") = 1234:600",
                            "test $(stat -c '%u:%a' /home/worker/.local/share/nucleusd) = 1234:700",
                            "test $(stat -c %u /run/user/1234/nucleusd/containerd.sock) = 1234",
                            docker + "info --format '{{json .SecurityOptions}}' | grep name=rootless",
                            docker + "load -i ${image}", docker + "run --rm test id -u | grep -x 0")
        with subtest("E65 - privileged remains in the user namespace"):
            machine.succeed("modprobe brd", "test -b /dev/ram0",
                            "echo reserved >/home/worker/restricted && chmod 600 /home/worker/restricted",
                            docker + "run --network none --privileged -d --name limited -v /home/worker:/work test sleep 600")
            pid = int(machine.succeed(docker + "inspect -f '{{.State.Pid}}' limited"))
            assert pid > 1
            caps = int(machine.succeed(f"awk '/CapEff:/ {{print $2}}' /proc/{pid}/status"), 16)
            assert caps & (1 << 21), "missing CAP_SYS_ADMIN inside the user namespace"
            machine.succeed(f"test $(stat -c %u /proc/{pid}) = 1234",
                            f"awk '$1 == 0 && $2 == 1234 && $3 == 1 {{ok=1}} END {{exit !ok}}' /proc/{pid}/uid_map",
                            docker + "exec --privileged limited touch /work/from-user",
                            "test $(stat -c %u /home/worker/from-user) = 1234",
                            docker + "exec -u 1 limited id -u | grep -x 1",
                            docker + "run --rm --network none -u 1 test id -u | grep -x 1",
                            docker + "exec limited test -f /work/restricted")
            machine.fail(docker + "exec limited test -e /dev/ram0",
                         docker + "exec --privileged limited cat /work/restricted")
            for option in ["--device /dev/null", "--gpus all", "--device-cgroup-rule 'c 1:3 r'"]:
                code, output = machine.execute(docker + "create " + option + " test true 2>&1")
                assert code != 0 and "device grants require a rootful engine" in output, output
            machine.succeed(docker + "rm -f limited")
        with subtest("E66 - rootless cgroups, volume and service restart"):
            machine.succeed(docker + "run --network none -d --name keep --memory 64m -v saved:/data test sleep 600",
                            docker + "exec keep cat /sys/fs/cgroup/memory.max | grep -x 67108864",
                            docker + "exec keep sh -c 'echo stored >/data/state'")
            ident = machine.succeed(docker + "inspect -f '{{.Id}}' keep")
            machine.succeed(user + "systemctl --user restart nucleusd")
            machine.wait_until_succeeds(docker + "version", timeout=30)
            assert machine.succeed(docker + "inspect -f '{{.Id}}' keep") == ident
            machine.succeed(docker + "exec keep cat /data/state | grep -x stored",
                            docker + "rm -f keep", docker + "volume rm saved")
        with subtest("E67 - rootless Compose discovery, DNS and port publishing"):
            compose = docker + "compose -p demo -f ${./engine-compose.yaml}"
            machine.succeed(compose + " up --wait --wait-timeout 60", timeout=90)
            machine.wait_until_succeeds(compose + " exec -T client cat /data/seen </dev/null | grep composed", timeout=25)
            web = machine.succeed(docker + "inspect -f '{{.Id}}' demo-web-1").strip()
            machine.succeed(user + "systemctl --user is-active " + web + ".timer",
                            docker + "restart -t 1 demo-web-1")
            machine.wait_until_succeeds(docker + "inspect -f '{{.State.Health.Status}}' demo-web-1 | grep -x healthy", timeout=30)
            machine.succeed(compose + " exec -T client nslookup -type=a store-api 127.0.0.11 </dev/null | grep -F store-api",
                            "curl -fsS http://127.0.0.1:8081 | grep composed",
                            compose + " down -v -t 1")
            machine.fail("curl --max-time 3 -fsS http://127.0.0.1:8081",
                         user + "systemctl --user is-active " + web + ".timer")
        with subtest("E68 - rootless BuildKit shares the private image store"):
            machine.succeed(user + "mkdir /home/worker/context",
                            user + "cp ${pkgs.pkgsStatic.busybox}/bin/busybox /home/worker/context/",
                            "printf 'FROM scratch\\nCOPY busybox /bin/busybox\\nRUN [\"/bin/busybox\",\"touch\",\"/proof\"]\\n' >/home/worker/context/Dockerfile",
                            docker + "build --progress plain -t local-proof /home/worker/context",
                            docker + "run --rm --network none local-proof /bin/busybox test -f /proof", timeout=120)
    finally:
        print(machine.succeed("journalctl _UID=1234 -n 80 --no-pager"))
    machine.succeed(user + "systemctl --user stop nucleus-containerd.service")
    machine.crash()
  '';
}
