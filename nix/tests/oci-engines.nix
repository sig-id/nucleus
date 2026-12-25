# Nucleus as the runtime of rootful Docker and Podman.
#
# Covers what an unprivileged test cannot: device nodes and the device filter,
# AppArmor, bridge networking set up by the engine, and Docker's userns-remap.
# Each check runs under runc as well where the expected value is the engine's
# choice rather than ours.
{ pkgs, nucleus }:

let
  inherit (import ./oci-common.nix { inherit pkgs nucleus; }) image common;
in
pkgs.testers.runNixOSTest {
  name = "nucleus-oci-engines";
  # Takes about a minute. A VM that does not exit must not hold the builder.
  globalTimeout = 900;

  nodes.docker = {
    imports = [ common ];
    virtualisation.docker.daemon.settings.default-runtime = "nucleus";
    virtualisation.podman.enable = true;
  };

  nodes.remap = {
    imports = [ common ];
    virtualisation.docker.daemon.settings = {
      default-runtime = "nucleus";
      userns-remap = "dockremap";
    };
    users.groups.dockremap = { };
    users.users.dockremap = {
      isSystemUser = true;
      group = "dockremap";
      subUidRanges = [{ startUid = 200000; count = 65536; }];
      subGidRanges = [{ startGid = 200000; count = 65536; }];
    };
  };

  testScript = ''
    start_all()

    def run(machine, args, command, engine="docker"):
        return machine.succeed(f"{engine} run --rm {args} test sh -c '{command}'").strip()

    def expect(actual, wanted):
        assert actual == wanted, f"expected {wanted!r}, got {actual!r}"

    for machine in (docker, remap):
        machine.wait_for_unit("docker.service")
        machine.succeed("docker load -i ${image}")
        machine.succeed("docker info --format '{{.DefaultRuntime}} {{.CgroupDriver}}' | grep 'nucleus systemd'")

    with subtest("workloads fork, change owner and switch user"):
        for machine in (docker, remap):
            expect(run(machine, "", "echo $(echo forked)"), "forked")
            expect(run(machine, "", "touch /f; chown 70:71 /f; stat -c %u:%g /f"), "70:71")
            expect(run(machine, "--user 1000:1000", "id -u"), "1000")
            expect(machine.execute("docker run --rm test sh -c 'exit 7'")[0], 7)

    with subtest("confinement is what runc gives the same container"):
        probe = "grep -E \"Cap|NoNew|Seccomp:\" /proc/self/status; cat /proc/self/attr/current; ls /dev; ulimit -n; ls -la /proc/kcore | cut -c1; cat /proc/sys/kernel/hostname | wc -l"
        for args in ("", "--cap-drop ALL --security-opt no-new-privileges", "--privileged"):
            mine = run(docker, args, probe)
            theirs = run(docker, f"--runtime runc {args}", probe)
            assert mine == theirs, f"{args}: {mine}\n--- runc:\n{theirs}"
        expect(run(docker, "", "cat /proc/self/attr/current"), "docker-default (enforce)")
        expect(run(docker, "", "touch /denied-by-apparmor 2>/dev/null || echo denied"), "denied")
        docker.succeed("docker run -d --name aa test sleep 600")
        expect(docker.succeed("docker exec aa cat /proc/self/attr/current").strip(), "docker-default (enforce)")
        docker.succeed("docker rm -f aa")

    with subtest("device filter"):
        expect(run(docker, "", "echo x > /dev/null && head -c1 /dev/zero | wc -c"), "1")
        # Root may create the node, but the filter refuses to open it.
        denied = "mknod /m c 1 1 && ! head -c1 /m 2>/dev/null && echo denied"
        expect(run(docker, "", denied), "denied")
        disk = "/dev/ram0"
        read = "head -c1 /dev/d >/dev/null 2>&1 && echo readable || echo refused"
        write = "(: > /dev/d) 2>/dev/null && echo writable || echo refused"
        expect(run(docker, f"--device {disk}:/dev/d:r", read), "readable")
        expect(run(docker, f"--device {disk}:/dev/d:r", write), "refused")
        expect(run(docker, "--privileged", "mknod /m c 1 1 && head -c1 /m | wc -c"), "1")

    with subtest("limits reach the cgroup and survive a systemd reload"):
        docker.succeed("docker run -d --name limited --memory 64m --cpus 0.5 --pids-limit 50 test sleep 600")
        limits = "docker exec limited sh -c 'cd /sys/fs/cgroup; cat memory.max cpu.max pids.max' | xargs"
        expect(docker.succeed(limits).strip(), "67108864 50000 100000 50")
        docker.succeed("systemctl daemon-reload")
        expect(docker.succeed(limits).strip(), "67108864 50000 100000 50")
        docker.succeed("docker update --memory 96m --memory-swap 96m limited")
        expect(docker.succeed(limits).strip(), "100663296 50000 100000 50")
        docker.succeed("docker pause limited && docker unpause limited")
        docker.succeed("docker restart -t 1 limited && docker rm -f limited")

    with subtest("bridge networking, DNS and published ports"):
        for machine in (docker, remap):
            machine.succeed("docker network create net")
            machine.succeed("docker run -d --name web --network net -p 8080:80 test sh -c 'mkdir /w; echo served > /w/index.html; httpd -f -p 80 -h /w'")
            machine.wait_until_succeeds("curl -fs http://127.0.0.1:8080/ | grep served", timeout=30)
            expect(run(machine, "--network net", "wget -qO- http://web/"), "served")
            machine.succeed("docker rm -f web")

    with subtest("volumes persist and read-only is enforced"):
        docker.succeed("docker volume create data")
        run(docker, "-v data:/v", "echo kept > /v/f")
        expect(run(docker, "-v data:/v:ro", "cat /v/f; touch /v/g 2>/dev/null || echo ro"), "kept\nro")
        expect(run(docker, "--read-only", "touch /x 2>/dev/null || echo ro"), "ro")

    with subtest("userns-remap maps container root to an unprivileged user"):
        remap.succeed("docker run -d --name mapped test sleep 600")
        expect(remap.succeed("stat -c %u /proc/$(docker inspect -f '{{.State.Pid}}' mapped)").strip(), "200000")
        expect(remap.succeed("docker exec mapped id -u").strip(), "0")
        remap.succeed("docker rm -f mapped")

    with subtest("rootful podman"):
        docker.succeed("podman load -i ${image}")
        podman = "podman --runtime ${nucleus}/bin/nucleus"
        # Like Docker's, Podman's generated profile does not load on NixOS.
        args = "--security-opt apparmor=docker-default"
        expect(run(docker, args, "cat /proc/self/attr/current", podman), "docker-default (enforce)")
        expect(run(docker, args, "mknod /m c 1 1 2>/dev/null; head -c1 /m 2>/dev/null || echo denied", podman), "denied")
        expect(run(docker, f"{args} --memory 64m", "cat /sys/fs/cgroup/memory.max", podman), "67108864")

    with subtest("nothing is left behind"):
        for machine in (docker, remap):
            machine.succeed("test -z \"$(docker ps -aq)\"")
            machine.wait_until_fails("systemctl list-units --no-legend | grep 'nucleus OCI container'", timeout=20)
            machine.succeed("test -z \"$(ls /run/docker/runtime-nucleus/moby 2>/dev/null)\"")
  '';
}
