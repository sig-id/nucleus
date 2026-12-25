# The less common parts of the OCI runtime interface, through the engine that
# offers them where one does and through hand-written bundles elsewhere.
{ pkgs, nucleus }:

let
  inherit (import ./oci-common.nix { inherit pkgs nucleus; }) image common;

  compose = pkgs.writeText "compose.yaml" ''
    services:
      web:
        image: test
        command: sh -c 'mkdir -p /w; echo composed > /w/index.html; exec httpd -f -p 80 -h /w'
        ports: ["8081:80"]
        volumes: ["data:/data"]
        healthcheck:
          test: ["CMD", "wget", "-qO-", "http://127.0.0.1/"]
          interval: 1s
          retries: 20
      client:
        image: test
        command: sh -c 'wget -qO /data/seen http://web/ && sleep 600'
        depends_on: { web: { condition: service_healthy } }
        volumes: ["data:/data"]
        read_only: true
        mem_limit: 64m
    volumes: { data: {} }
  '';

  # Answers mkdir with success without doing it.
  agent = pkgs.writeScript "agent" ''
    #!${pkgs.python3}/bin/python3
    import array, fcntl, json, os, socket, struct
    server = socket.socket(socket.AF_UNIX)
    server.bind("/run/agent.sock")
    server.listen()
    peer, _ = server.accept()
    data, control, _, _ = peer.recvmsg(65536, socket.CMSG_SPACE(4))
    fd = array.array("i", control[0][2])[0]
    with open("/run/agent.json", "wb") as out:
        out.write(data)
    while True:
        # struct seccomp_notif: id, pid, flags, then seccomp_data.
        request = bytearray(80)
        fcntl.ioctl(fd, 0xC0502100, request)
        number, = struct.unpack_from("Q", request)
        fcntl.ioctl(fd, 0xC0182101, bytearray(struct.pack("QqiI", number, 0, 0, 0)))
  '';
in
pkgs.testers.runNixOSTest {
  name = "nucleus-oci-features";
  # Takes about a minute. A VM that does not exit must not hold the builder.
  globalTimeout = 900;

  nodes.machine = {
    imports = [ common ];
    virtualisation.docker.daemon.settings = {
      default-runtime = "nucleus";
      experimental = true;
    };
    virtualisation.podman.enable = true;
    # CRIU saves firewall rules with iptables, which it runs through a shell.
    systemd.services.docker.path = [ pkgs.criu pkgs.iptables pkgs.bash ];
    environment.systemPackages = [ nucleus pkgs.criu pkgs.docker-compose pkgs.jq ];
  };

  testScript = ''
    import json

    machine.wait_for_unit("docker.service")
    machine.succeed("docker load -i ${image}", "podman load -i ${image}")
    podman = "podman --runtime ${nucleus}/bin/nucleus"
    unconfined = "--security-opt apparmor=docker-default"

    def expect(actual, wanted):
        actual = actual.strip()
        assert actual == wanted, f"expected {wanted!r}, got {actual!r}"

    def run(args, command, name="test"):
        return machine.succeed(f"docker run --rm {args} {name} sh -c '{command}'").strip()

    # Runs a bundle of its own to the end and returns its output.
    def bundle(change, command, prepare="true"):
        machine.succeed("rm -rf /b && mkdir -p /b/rootfs && docker export $(docker create test) | tar -x -C /b/rootfs")
        spec = {
            "ociVersion": "1.2.0",
            "root": {"path": "rootfs"},
            "process": {"args": ["/bin/sh", "-c", command], "cwd": "/", "user": {"uid": 0, "gid": 0},
                        "env": ["PATH=/bin"], "capabilities": {k: ["CAP_SYS_ADMIN", "CAP_NET_ADMIN"] for k in ("bounding", "effective", "permitted")}},
            "mounts": [{"destination": "/proc", "type": "proc", "source": "proc"},
                       {"destination": "/dev", "type": "tmpfs", "source": "tmpfs"}],
            "linux": {"namespaces": [{"type": t} for t in ("mount", "pid", "ipc", "uts", "network")]},
        }
        change(spec)
        machine.succeed(f"cat > /b/config.json <<'EOF'\n{json.dumps(spec)}\nEOF", prepare)
        machine.succeed("nucleus create --bundle /b raw > /b/out 2>&1 && nucleus start raw",
                        "timeout 20 sh -c 'while [ $(nucleus state raw | jq -r .status) != stopped ]; do sleep 0.1; done'",
                        "nucleus delete raw")
        return machine.succeed("cat /b/out").strip()

    machine.succeed("docker run --name odd test sh -c 'mkdir -m 700 /root /private; mkdir -m 755 /state; ln -s /gone/file /dangling; echo nothing > /bad; chmod +x /bad; ln -s /state /linked'",
                    "docker commit odd odd", "docker rm odd")

    with subtest("images with odd permissions, links and programs start as under runc"):
        for runtime in ("runc", "nucleus"):
            r = f"--runtime {runtime}"
            expect(run(f"{r} --user 1000 -w /root", "id -u", "odd"), "1000")
            expect(run(f"{r} -v /etc/hostname:/dangling", "test -s /gone/file && echo yes", "odd"), "yes")
            expect(run(f"{r} --tmpfs /state --tmpfs /new", "stat -c %a /state /new | xargs", "odd"), "755 1777")
        out = machine.fail("docker run --rm odd /bad 2>&1")
        assert "xec format error" in out, out

    with subtest("volumes with shared propagation pass mounts to the host"):
        machine.succeed("mkdir -p /shared && mount --bind /shared /shared && mount --make-shared /shared")
        for runtime in ("runc", "nucleus"):
            run(f"--runtime {runtime} --privileged -v /shared:/s:rshared", "mkdir -p /s/m && mount -t tmpfs t /s/m && touch /s/m/f")
            machine.succeed("test -e /shared/m/f && umount /shared/m")
            run(f"--runtime {runtime} --privileged -v /shared:/s", "mount -t tmpfs t /s/m && touch /s/m/f")
            machine.fail("test -e /shared/m/f")

    with subtest("the host's cgroup mount keeps its options"):
        options = "findmnt -no FS-OPTIONS /sys/fs/cgroup"
        before = machine.succeed(options)
        assert "nsdelegate" in before, before
        run("--cgroupns host --privileged", "test -e /sys/fs/cgroup/system.slice")
        expect(machine.succeed(options), before.strip())

    with subtest("updates keep limits they do not mention"):
        machine.succeed("docker run -d --name lim --cpuset-cpus 0 --cpu-period 50000 --cpu-quota 25000 test sleep 600")
        limits = "docker exec lim sh -c 'cd /sys/fs/cgroup; cat cpuset.cpus cpu.max' | xargs"
        machine.succeed("docker update --memory 96m --memory-swap 96m lim")
        expect(machine.succeed(limits), "0 25000 50000")
        machine.succeed("systemctl daemon-reload")
        expect(machine.succeed(limits), "0 25000 50000")
        machine.succeed("docker update --cpu-quota 40000 lim")
        expect(machine.succeed(limits), "0 40000 50000")
        machine.succeed("docker update --memory-swap 128m lim")
        expect(machine.succeed("docker exec lim cat /sys/fs/cgroup/memory.swap.max"), "33554432")
        machine.succeed("docker rm -f lim")

    with subtest("no executable memfds"):
        machine.succeed("sysctl vm.memfd_noexec=2")
        expect(run("", "echo ok"), "ok")
        # What a container could overwrite through /proc/PID/exe is read-only.
        machine.succeed("docker run -d --name ro test sleep 600")
        expect(machine.succeed("docker exec ro echo ok"), "ok")
        machine.succeed("docker rm -f ro")
        machine.succeed("sysctl vm.memfd_noexec=0")

    with subtest("32-bit programs run under the default seccomp profile"):
        probe = "/bin32/busybox uname -m; /bin32/busybox sh -c \"echo $((40+2))\"; /bin32/busybox chroot / /bin/true && echo ok; /bin32/busybox unshare -m true 2>/dev/null || echo refused"
        outputs = [run(f"--runtime {r}", probe) for r in ("runc", "nucleus")]
        expect(outputs[1], outputs[0])
        assert "42" in outputs[1] and "refused" in outputs[1], outputs

    with subtest("ID-mapped volumes"):
        machine.succeed("mkdir -m 700 /owned && touch /owned/f")
        maps = "--uidmap 0:200000:65536 --gidmap 0:200000:65536"
        for option, owner in (("idmap", "0:0"), ("rw", "65534:65534")):
            out = machine.succeed(f"{podman} run --rm {unconfined} {maps} -v /owned:/o:{option} test stat -c %u:%g /o")
            expect(out, owner)
        machine.succeed(f"{podman} run --rm {unconfined} {maps} -v /owned:/o:idmap test touch /o/new")
        expect(machine.succeed("stat -c %u /owned/new"), "0")

    with subtest("sources only the host's root can reach, in a user namespace"):
        machine.succeed("mkdir -p -m 700 /locked && mkdir -p /locked/in && echo reached > /locked/in/f")
        out = machine.succeed(f"{podman} run --rm {unconfined} --uidmap 0:200000:65536 -v /locked/in:/i test cat /i/f")
        expect(out, "reached")

    with subtest("docker compose"):
        up = "docker-compose -f ${compose} -p demo"
        machine.succeed(f"{up} up -d")
        machine.wait_until_succeeds(f"{up} exec -T client cat /data/seen </dev/null | grep composed", timeout=30)
        machine.succeed("curl -fs http://127.0.0.1:8081/ | grep composed")
        machine.succeed(f"{up} restart -t 1 web")
        machine.wait_until_succeeds("curl -fs http://127.0.0.1:8081/ | grep composed", timeout=30)
        machine.succeed(f"{up} up -d --scale client=2")
        machine.succeed(f"{up} down -v -t 1")
        machine.succeed("test -z \"$(docker ps -aq --filter label=com.docker.compose.project=demo)\"")

    counter = "i=0; while true; do i=$((i+1)); echo $i > /count; sleep 0.1; done"
    with subtest("docker checkpoint"):
        # On a bridge, where only saving works: Docker 29 cannot restore such
        # containers under any runtime.
        machine.succeed(f"docker run -d --name bridged -p 8082:80 test sh -c '{counter}'", "docker checkpoint create --leave-running bridged one")
        expect(machine.succeed("docker inspect -f '{{.State.Running}}' bridged"), "true")
        machine.succeed("docker rm -f bridged")

        machine.succeed(f"docker run -d --name saved --network host -v /shared:/linked/s odd sh -c 'mkdir /w; echo up > /w/index.html; httpd -p 8099 -h /w; {counter}'")
        machine.wait_until_succeeds("test $(docker exec saved cat /count) -gt 10", timeout=20)
        machine.succeed("docker checkpoint create saved two")
        machine.wait_until_succeeds("test $(docker inspect -f '{{.State.Running}}' saved) = false", timeout=10)
        saved = int(machine.succeed("docker cp saved:/count - | tar -xO"))
        machine.fail("curl -m 2 -fs http://127.0.0.1:8099/")
        # Docker may still hold its own copy of the checkpoint for a moment.
        machine.wait_until_succeeds("docker start --checkpoint two saved", timeout=30)
        machine.wait_until_succeeds(f"test $(docker exec saved cat /count) -gt {saved}", timeout=20)
        resumed = int(machine.succeed("docker exec saved cat /count"))
        assert saved < resumed < saved + 200, f"{saved} -> {resumed}"
        expect(machine.succeed("curl -fs http://127.0.0.1:8099/"), "up")
        machine.succeed("docker exec saved test -d /state/s", "docker rm -f saved")

    with subtest("podman checkpoint, exported and imported as another container"):
        machine.succeed(f"{podman} run -d {unconfined} --name p test sh -c '{counter}'")
        machine.wait_until_succeeds(f"test $({podman} exec p cat /count) -gt 10", timeout=20)
        machine.succeed(f"{podman} container checkpoint p --export /p.tar", f"{podman} rm p")
        machine.succeed(f"{podman} container restore --import /p.tar --name q")
        machine.succeed(f"test $({podman} exec q cat /count) -gt 10", f"{podman} rm -f -t 0 q")

    with subtest("time offsets, execution domain, scheduling"):
        def change(spec):
            spec["linux"]["namespaces"].append({"type": "time"})
            spec["linux"]["timeOffsets"] = {"boottime": {"secs": 1000000}, "monotonic": {"secs": 5}}
            spec["linux"]["personality"] = {"domain": "LINUX32"}
            spec["linux"]["memoryPolicy"] = {"mode": "MPOL_BIND", "nodes": "0"}
            spec["process"]["scheduler"] = {"policy": "SCHED_BATCH", "nice": 7}
            spec["process"]["ioPriority"] = {"class": "IOPRIO_CLASS_IDLE", "priority": 3}
        out = bundle(change, "cut -d. -f1 /proc/uptime; uname -m; cut -d' ' -f19,41 /proc/self/stat; grep -c bind:0 /proc/self/numa_maps | sed s/[1-9].*/bound/; ionice")
        uptime, machine_name, scheduling, policy, io = out.splitlines()
        assert int(uptime.split()[0]) > 1000000, out
        assert (machine_name, scheduling, policy, io) == ("i686", "7 3", "bound", "idle"), out

    with subtest("network devices of the host"):
        def change(spec):
            spec["linux"]["netDevices"] = {"dummy7": {"name": "inside"}}
        out = bundle(change, "ip -o addr show dev inside", "ip link add dummy7 type dummy && ip addr add 10.9.8.7/24 dev dummy7 && ip addr add fd00:9::7/64 dev dummy7 nodad && ip link set dummy7 up")
        assert "10.9.8.7/24" in out and "fd00:9::7/64" in out and "dummy7" not in out, out

    with subtest("seccomp agents decide about syscalls"):
        for nnp in (False, True):
            machine.succeed("rm -f /run/agent.*; systemd-run --collect --unit agent ${agent}")
            machine.wait_for_file("/run/agent.sock")
            def change(spec):
                spec["process"]["noNewPrivileges"] = nnp
                spec["linux"]["seccomp"] = {
                    "defaultAction": "SCMP_ACT_ALLOW", "listenerPath": "/run/agent.sock", "listenerMetadata": "hello",
                    "syscalls": [{"names": ["mkdir", "mkdirat"], "action": "SCMP_ACT_NOTIFY"}, {"names": ["sendto"], "action": "SCMP_ACT_NOTIFY"}]}
            expect(bundle(change, "mkdir /made && echo claimed; test -e /made || echo absent"), "claimed\nabsent")
            state = json.loads(machine.succeed("cat /run/agent.json"))
            assert state["metadata"] == "hello" and state["fds"] == ["seccompFd"], state
            assert state["state"]["id"] == "raw" and state["pid"] == state["state"]["pid"], state
            machine.succeed("systemctl stop agent || true")

    with subtest("a failed restore leaves the root filesystem alone"):
        machine.succeed("mkdir -p /b2/rootfs/etc && echo kept > /b2/rootfs/etc/f && cp /b/config.json /b2/ && mkdir -p /nothing && echo '[]' > /nothing/descriptors.json")
        out = machine.fail("nucleus restore --image-path /nothing --bundle /b2 --detach lost 2>&1")
        assert "CRIU failed" in out, out
        expect(machine.succeed("cat /b2/rootfs/etc/f"), "kept")
        machine.fail("test -e /run/nucleus-oci/lost")

    with subtest("hooks of a failed container are cleaned up after"):
        def change(spec):
            hook = lambda command: {"path": "/bin/sh", "args": ["sh", "-c", command], "env": ["PATH=/run/current-system/sw/bin"]}
            spec["hooks"] = {"createRuntime": [hook("echo a > /run/hook"), hook("exit 3")],
                             "poststop": [hook("rm /run/hook")]}
        machine.succeed("ln -sfn /run/current-system/sw/bin/sh /bin/sh")
        failed = False
        try:
            bundle(change, "true")
        except Exception:
            failed = True
        assert failed, "the failing hook was ignored"
        machine.succeed("grep 'exit status: 3' /b/out")
        machine.fail("test -e /run/hook")
        machine.fail("test -e /run/nucleus-oci/raw")
  '';
}
