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
    users.users.alice.isNormalUser = true;
    environment.systemPackages = [ pkgs.runc pkgs.jq ];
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

    with subtest("hardened containers lose privileges and cannot run what they wrote"):
        hard = "--runtime nucleus-hardened"
        chosen = "--annotation dev.nucleus.hardened=true"
        for machine in (docker, remap):
            for args in (hard, chosen):
                status = "grep -E \"CapEff|CapBnd|NoNew|Seccomp_filters\" /proc/self/status | cut -f2 | xargs"
                expect(run(machine, args, status), "0000000000000000 0000000000000000 1 2")
            expect(run(machine, hard, "echo $(echo forked)"), "forked")
            dropped = "cp /bin/busybox /tmp/busybox && ! /tmp/busybox true 2>/dev/null && echo refused"
            expect(run(machine, "", "cp /bin/busybox /tmp/busybox && /tmp/busybox echo ran"), "ran")
            expect(run(machine, hard, dropped), "refused")
            # What the loader maps is not execve, which only a mount can stop.
            expect(run(machine, hard, "grep -cE \" /(tmp|home|var|root) .*noexec\" /proc/mounts >/dev/null && echo mounted"), "mounted")
            expect(run(machine, hard, "touch /bin/x 2>/dev/null || echo refused"), "refused")
            # The mount options hold below a directory that may be executed.
            expect(run(machine, f"{hard} -v tools:/bin/tools", "chmod 777 /bin/tools; cp /bin/busybox /bin/tools/busybox; ! /bin/tools/busybox true 2>/dev/null && echo refused"), "refused")
            expect(run(machine, f"{hard} --tmpfs /x:exec", "cp /bin/busybox /x/busybox; /x/busybox echo chosen"), "chosen")
            expect(run(machine, hard, "mount -t tmpfs x /mnt 2>&1 | grep -c \"ermission denied\|not permitted\""), "1")
            machine.succeed("docker volume rm tools")

    with subtest("hardening goes by the mounts, not by their names"):
        copy = lambda path: f"cp /bin/busybox {path}/busybox && test -x {path}/busybox && ! {path}/busybox true 2>/dev/null && echo refused"
        docker.succeed("mkdir -p /srv/tree/sub /srv/tool && mount -t tmpfs none /srv/tree/sub")
        mounted = "--mount type=bind,src=/srv/tree,dst=/opt/tree"
        for options in ("", ",readonly,bind-recursive=writable"):
            expect(run(docker, f"{hard} {mounted}{options}", copy("/opt/tree/sub")), "refused")
        docker.succeed("umount /srv/tree/sub")
        # The container moves a mount away and puts its own program there.
        docker.succeed(f"docker run -d --name mover {hard} -v /srv/tool:/var/lib/tool:ro test sleep 600")
        docker.succeed("docker exec mover sh -c 'mkdir -p /tmp/l/tool && cp /bin/busybox /tmp/l/tool/busybox && mv /var/lib /var/moved && ln -s /tmp/l /var/lib && test -x /var/lib/tool/busybox'")
        docker.fail("docker exec mover /var/lib/tool/busybox true")
        docker.succeed("docker rm -f mover")

    with subtest("hardening covers exec, networking and host namespaces"):
        docker.succeed(f"docker run -d --name web {hard} -p 8081:80 -v srv:/data test httpd -f -p 80 -h /etc")
        docker.wait_until_succeeds("curl -fs http://127.0.0.1:8081/passwd | grep root", timeout=30)
        for args in ("", "--privileged"):
            expect(docker.succeed(f"docker exec {args} web grep CapEff /proc/self/status").split()[1], "0000000000000000")
        docker.fail("docker exec web sh -c 'cp /bin/busybox /tmp/busybox && /tmp/busybox true'")
        docker.succeed("docker exec web kill -0 1")
        docker.succeed("docker rm -f web && docker volume rm srv")
        host_pid = docker.succeed("systemctl show -p MainPID --value docker").strip()
        expect(run(docker, f"--pid host {chosen}", f"kill -0 {host_pid} 2>/dev/null || echo refused"), "refused")
        expect(run(docker, "--pid host --cap-drop ALL", f"kill -0 {host_pid} && echo allowed"), "allowed")

    with subtest("requests hardening cannot honour are refused"):
        for args, message in (
            (f"{hard} --privileged", "all devices"),
            (f"{hard} --annotation dev.nucleus.hardened=false", "contradicts"),
            ("--annotation dev.nucleus.hardened=yes", "expected"),
        ):
            output = docker.fail(f"docker run --rm {args} test true 2>&1")
            assert message in output, f"{args}: {output}"

    with subtest("an ordinary user can run a bundle directly"):
        docker.succeed("mkdir -p /home/alice/b/rootfs && docker create --name export test && docker export export | tar -x -C /home/alice/b/rootfs && docker rm export")
        docker.succeed("chown -R alice /home/alice/b && cd /home/alice/b && runuser -u alice -- runc spec --rootless && jq '.process.terminal=false | .process.args=[\"sleep\",\"600\"]' config.json > c && mv c config.json && chown -R alice /home/alice/b")
        for flags in ("", "--hardened"):
            nucleus = f"${nucleus}/bin/nucleus {flags} --root /home/alice/state"
            alice = lambda command: f"runuser -u alice -- {nucleus} {command}"
            docker.succeed(alice("create --bundle /home/alice/b one </dev/null >/dev/null 2>&1") + " && " + alice("start one"))
            expect(docker.succeed(alice("exec one id -u")).strip(), "0")
            if flags:
                refused = docker.fail(f"{nucleus} checkpoint --image-path /tmp/image one 2>&1")
                assert "hardened" in refused, refused
            docker.succeed(alice("delete --force one"))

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
