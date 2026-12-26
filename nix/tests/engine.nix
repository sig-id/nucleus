{ pkgs, nucleus, engine }:
let
  inherit (import ./oci-common.nix { inherit pkgs nucleus; }) image;
  # Keep the shared driver code inside the guest diagnostics try block.
  indented = file: builtins.replaceStrings [ "\n" ] [ "\n    " ]
    (pkgs.lib.removeSuffix "\n" (builtins.readFile file));
  jobs = indented ./engine-jobs.py;
  deviceChecks = indented ./engine-devices.py;
  # Disposable VM-only credentials for the loopback registry.
  users = pkgs.writeText "registry.htpasswd" ''
    alice:$2b$05$PwIl6PU8uf6vxwMfhs1uceCl.yfGbGEYPJ/t/e3DByamcXWUU8Cb.
  '';
  privateRegistry = pkgs.writeText "private-registry.yaml" (builtins.toJSON {
    version = "0.1";
    storage.filesystem.rootdirectory = "/var/lib/private-registry";
    http.addr = "127.0.0.1:5001";
    auth.htpasswd = { realm = "local"; path = users; };
  });
  noPublish = pkgs.writeText "private.yaml" ''
    services:
      web:
        ports: !reset []
  '';
  dockerfile = pkgs.writeText "Dockerfile" ''
    FROM scratch
    COPY busybox /bin/busybox
    RUN ["/bin/busybox", "touch", "/proof"]
    ENTRYPOINT ["/bin/busybox"]
  '';
in
pkgs.testers.runNixOSTest {
  name = "nucleus-engine";
  globalTimeout = 900;
  nodes.machine = {
    imports = [ ../engine-module.nix ];
    services.dockerRegistry.enable = true;
    systemd.services.private-registry = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        ExecStart = "${pkgs.lib.getExe pkgs.distribution} serve ${privateRegistry}";
        StateDirectory = "private-registry";
        DynamicUser = true;
      };
    };
    services.nucleusd = {
      enable = true;
      package = engine;
      buildkit = true;
      installClient = true;
      dockerSocket = true;
    };
    virtualisation = {
      diskImage = null;
      memorySize = 4096;
      cores = 3;
      # All fixtures come from the store. Avoid writable shared and xchg
      # mounts whose virtiofs workers can block on host filesystem sync.
      sharedDirectories = pkgs.lib.mkForce {
        nix-store = { source = builtins.storeDir; target = "/nix/.ro-store"; cache = "always"; };
      };
    };
    environment.systemPackages = [ pkgs.jq ];
  };
  testScript = ''
    import json

    machine.wait_for_unit("nucleusd.service")
    machine.wait_for_unit("nucleus-buildkit.service")
    machine.fail("command -v dockerd")
    machine.wait_until_succeeds("docker version", timeout=30)
    compose = "docker compose -p demo -f ${./engine-compose.yaml}"
    other = "docker compose -p other -f ${./engine-compose.yaml} -f ${noPublish}"
    try:
        with subtest("Host root cannot request rootless startup"):
            status, message = machine.execute("timeout 5 ${engine}/bin/nucleusd --rootless --socket /tmp/invalid.sock --data-root /tmp/invalid 2>&1")
            assert status == 1 and "requires a private user namespace" in message, (status, message)
            machine.succeed("test ! -e /tmp/invalid.sock")
        with subtest("E01, E09 and E10 - transport and errors"):
            machine.succeed("test $(stat -c %a /run/nucleus/docker.sock) = 600")
            machine.succeed("curl --unix-socket /run/nucleus/docker.sock -s -o /dev/null -w %{http_code} http://localhost/v1.53/containers/json | grep 400")
            machine.succeed("docker load -i ${image}", "docker image inspect test", "docker info")
            machine.fail("docker create --runtime runc test true")
            machine.succeed("curl -sS --unix-socket /run/nucleus/docker.sock -o /dev/null -w %{http_code} "
                            """-H 'Content-Type: application/json' -d '{"Image":"missing:local","Cmd":["true"]}' """
                            "http://localhost/containers/create | grep -x 404")
        with subtest("Persistent reads survive a backend helper exit"):
            daemon = int(machine.succeed("systemctl show nucleusd -p MainPID --value"))
            def helper_pid(kind: str) -> int:
                return int(machine.succeed(f"ps -eww -o pid=,ppid=,args= | awk '$2 == {daemon} && /container nucleus-{kind}/ {{print $1}}'"))
            reader = helper_pid("query")
            machine.succeed("docker info", "docker image inspect test")
            assert helper_pid("query") == reader
            machine.succeed(f"kill -KILL {reader}", "docker image inspect test", "docker info")
            assert helper_pid("query") != reader
            stalled = helper_pid("query")
            machine.succeed(f"kill -STOP {stalled}")
            status, _ = machine.execute("curl -fsS --max-time 1 --unix-socket /run/nucleus/docker.sock http://localhost/images/test/json")
            assert status == 28, status
            machine.wait_until_fails(f"kill -0 {stalled}", timeout=20)
            machine.succeed("docker info")
            assert helper_pid("query") != stalled
            machine.succeed("docker run -d --network none --name observed test sleep 60",
                            "docker inspect -f '{{.State.Running}}' observed | grep -x true",
                            "docker kill observed", "docker wait observed | grep -x 137",
                            "docker inspect -f '{{.State.Running}}' observed | grep -x false",
                            "docker rm observed")
        with subtest("Lifecycle writes finish after disconnect and never retry a lost reply"):
            lifecycle_pid = helper_pid("lifecycle")
            machine.succeed("docker create -e PRIVATE_VALUE=first --label private=first --name first test true",
                            "docker inspect first | jq -e '.[0].Config.Labels.private == \"first\"'",
                            "docker rm first",
                            "docker run --rm --network none test sh -c 'test -z \"$PRIVATE_VALUE\"'")
            assert helper_pid("lifecycle") == lifecycle_pid
            create_request = ("curl -sS --unix-socket /run/nucleus/docker.sock "
                              """-H 'Content-Type: application/json' -d '{"Image":"test","Cmd":["true"],"HostConfig":{"AutoRemove":true}}' """
                              "http://localhost/containers/create?name=")
            machine.succeed(f"kill -STOP {lifecycle_pid}")
            status, _ = machine.execute(create_request + "abandoned --max-time 1")
            assert status == 28, status
            machine.succeed("docker info", f"kill -CONT {lifecycle_pid}")
            machine.wait_until_succeeds("docker inspect -f '{{.HostConfig.AutoRemove}}' abandoned | grep -x true", timeout=20)
            machine.succeed("docker rm abandoned", f"kill -STOP {lifecycle_pid}")
            # Kill the stalled worker after the daemon has submitted the write.
            machine.succeed(f"(sleep 2; kill -KILL {lifecycle_pid}) & " + create_request +
                            "lost --max-time 15 | jq -e '.message | contains(\"outcome unknown\")'")
            machine.fail("docker inspect lost")
            machine.succeed("docker create --name recovered test true", "docker rm recovered")
            assert helper_pid("lifecycle") != lifecycle_pid
        with subtest("E02 and E03 - lifecycle"):
            machine.succeed("docker create --name unique test true")
            machine.fail("docker create --name unique test false")
            machine.succeed("docker rm unique")
            machine.succeed("(docker create --name race test true > /tmp/a || true) & (docker create --name race test false > /tmp/b || true) & wait")
            winner = machine.succeed("cat /tmp/a /tmp/b").strip()
            assert len(winner) == 64 and machine.succeed("docker inspect --format '{{.Id}}' race").strip() == winner
            machine.succeed("docker rm race")
            status, out = machine.execute("docker run --rm --network none test sh -c 'echo ok; exit 7'", timeout=30)
            assert status == 7 and out.strip() == 'ok', (status, out)
            machine.succeed("docker run --rm test echo bridge | grep -x bridge", timeout=30)
            status, _ = machine.execute("docker run --rm --network nonexistent test true", timeout=15)
            assert status not in (0, 124), status
            machine.succeed("test -z \"$(docker ps -aq)\"")
        def first_start(ident: str) -> str:
            marker = machine.succeed("find /var/lib/nucleusd/nerdctl -name nucleus-first-start "
                                     f"-exec grep -lFx nucleus-{ident} {{}} +").strip()
            assert marker.startswith("/var/lib/nucleusd/nerdctl/") and "\n" not in marker, marker
            return marker

        with subtest("First bridge start consumes proof and releases both NAT chains"):
            ident = machine.succeed("docker create --name published -p 127.0.0.1:15432:5432 test sleep 300").strip()
            marker = first_start(ident)
            for _ in range(2):
                machine.succeed("docker start published", f"test ! -e {marker}",
                                f"iptables -t nat -S POSTROUTING | grep -F nucleus-{ident}",
                                f"iptables -t nat -S CNI-HOSTPORT-DNAT | grep -F nucleus-{ident}",
                                "docker stop -t 0 published")
                machine.wait_until_succeeds(f"! iptables -t nat -S | grep -F nucleus-{ident}", timeout=15)
            machine.succeed("docker rm published")
        with subtest("Shared rule repair and idempotent forwarding"):
            # Exercise the warm path, then remove one NAT and one isolation
            # rule. A failed batch must fall back without duplicating rules.
            output_rule = "OUTPUT -m addrtype --dst-type LOCAL -j CNI-HOSTPORT-DNAT"
            isolation = ("CNI-ISOLATION-STAGE-2 -o nerdctl0 -m comment --comment "
                         "'CNI firewall plugin rules (ingressPolicy: same-bridge|isolated)' -j DROP")
            admin = "CNI-ADMIN -m comment --comment keep-admin -j RETURN"
            machine.succeed("iptables -A " + admin)
            for repair in (False, True):
                if repair:
                    machine.succeed("iptables -t nat -D " + output_rule, "iptables -D " + isolation)
                machine.succeed("docker run -d --name probe -p 127.0.0.1:15432:80 test sh -c "
                                "'mkdir /w && echo probe >/w/index.html && exec httpd -f -p 80 -h /w'",
                                "iptables -t nat -C " + output_rule, "iptables -C " + isolation,
                                "iptables -C " + admin)
                machine.wait_until_succeeds("curl -fs http://127.0.0.1:15432/ | grep -x probe", timeout=15)
                ip = machine.succeed("docker inspect -f '{{.NetworkSettings.Networks.bridge.IPAddress}}' probe").strip()
                assert ip
                machine.succeed(f"test $(iptables -S CNI-FORWARD | grep -Fc ' {ip}/32 ') -eq 2",
                                "docker rm -f probe", "iptables -C " + admin)
                machine.wait_until_succeeds(f"! iptables -S CNI-FORWARD | grep -F ' {ip}/32 '", timeout=15)
            machine.succeed("iptables -D " + admin)
        with subtest("Short jobs drain both streams and release names on removal"):
            for mode in ("none", "host"):
                run_short = f"docker run --name fleeting --network {mode}"
                for size in (1, 8193, 131073, 3):
                    # No final newline. The largest case spans multiple FIFO reads.
                    script = f"printf %0{size}d 0; printf %0{size}d 0 >&2; printf out; printf err >&2; exit 37"
                    rc, _ = machine.execute(run_short + f" --rm test sh -c '{script}' >/tmp/short-out 2>/tmp/short-err", timeout=30)
                    assert rc == 37, (mode, size, rc)
                    for suffix in ("out", "err"):
                        machine.succeed(f"(printf %0{size}d 0; printf {suffix}) | cmp - /tmp/short-{suffix}")
                machine.succeed(run_short + " -d test sleep 300", "docker stop -t 0 fleeting")
                machine.fail("docker create --name fleeting test true")
                machine.succeed("docker start fleeting", "docker rm -f fleeting",
                                run_short + " --rm test true")
        with subtest("E12 - authenticated registry and credential isolation"):
            machine.wait_for_unit("private-registry.service")
            registry = "127.0.0.1:5001"
            private = registry + "/private:v1"
            machine.wait_until_succeeds(f"curl -so /dev/null -w '%{{http_code}}' http://{registry}/v2/ | grep -x 401")
            machine.succeed(f"docker tag test {private}")
            machine.fail(f"docker push {private}", f"echo wrong | docker login -u alice --password-stdin {registry}")
            machine.succeed(f"echo localtest | docker login -u alice --password-stdin {registry}")
            machine.succeed(f"docker push {private}", f"docker rmi {private}")
            machine.fail(f"docker --config /tmp/empty pull {private}")
            machine.succeed(f"docker pull {private}", f"docker logout {registry}", f"docker rmi {private}")
            machine.fail(f"docker pull {private}")
            machine.succeed("test -z \"$(ls -A /run/nucleusd)\"")
        with subtest("E13 - save and reload"):
            machine.succeed("docker tag test saved:v1", "docker save -o /tmp/image.tar saved:v1", "docker rmi saved:v1")
            machine.fail("docker image inspect saved:v1")
            machine.succeed("docker load -i /tmp/image.tar", "docker run --rm saved:v1 echo saved | grep -x saved")
        with subtest("E14 - container file and directory archives"):
            machine.succeed("docker run -d --name files test sleep 300", "mkdir /tmp/input", "head -c 262144 /dev/urandom > /tmp/input/data")
            machine.succeed("docker cp /tmp/input/data files:/tmp/upload", "docker cp files:/tmp/upload /tmp/result", "cmp /tmp/input/data /tmp/result")
            machine.succeed("docker cp /tmp/input files:/tmp", "docker cp files:/tmp/input /tmp/output", "cmp /tmp/input/data /tmp/output/data")
            machine.succeed("docker cp files:/tmp/upload - | tar -xOf - | cmp /tmp/input/data -")
            machine.succeed("tar -C /tmp/input -cf - data | docker cp - files:/tmp", "docker exec files cmp /tmp/data /tmp/upload")
            machine.fail("docker cp files:/tmp/unknown /tmp/missing")
            machine.succeed("docker rm -f files")
        with subtest("E16 - live resource updates survive restart"):
            machine.succeed("docker run -d --memory 64m --pids-limit 16 --name adjust test sleep 300")
            machine.succeed("docker update --memory 96m --memory-swap 192m adjust")
            machine.succeed("docker exec adjust cat /sys/fs/cgroup/memory.max | grep -x 100663296")
            machine.succeed("docker exec adjust cat /sys/fs/cgroup/pids.max | grep -x 16")
            machine.succeed("docker update --cpus 0.5 --pids-limit 24 adjust", "docker restart -t 1 adjust")
            machine.succeed("docker exec adjust cat /sys/fs/cgroup/cpu.max | grep -x '50000 100000'")
            machine.succeed("docker exec adjust cat /sys/fs/cgroup/pids.max | grep -x 24")
            machine.succeed("docker inspect -f '{{.HostConfig.Memory}}' adjust | grep -x 100663296")
            machine.succeed("docker rm -f adjust")
        with subtest("E17 - stdin, EOF and binary output"):
            machine.succeed("head -c 5000000 /dev/urandom >/tmp/bytes")
            for _ in range(3):
                machine.succeed("docker run --rm -i test cat </tmp/bytes >/tmp/got", "cmp /tmp/bytes /tmp/got", timeout=45)
                status, out = machine.execute("docker run --rm -i test sh -c 'cat >&2; exit 5' </tmp/bytes 2>/tmp/err", timeout=45)
                assert status == 5 and out == "", (status, len(out))
                machine.succeed("cmp /tmp/bytes /tmp/err")
            status, out = machine.execute("printf 'payload\\n' | docker run --rm -i test sh -c 'cat; echo warning >&2; exit 5' 2>/tmp/err", timeout=25)
            assert status == 5 and out == "payload\n", (status, out)
            assert machine.succeed("cat /tmp/err") == "warning\n"
            status, _ = machine.execute("printf input | docker run --rm -i --network nonexistent test cat", timeout=25)
            assert status == 125, status
        with subtest("E18 - attach and terminal resize across restart"):
            machine.succeed("docker run -di --name reader test sh -c 'read a; echo got-$a'")
            assert machine.succeed("printf 'attach\\n' | docker attach reader", timeout=20).strip() == "got-attach"
            machine.succeed("docker rm reader")
            machine.succeed("docker run -dit --name screen test sh -c 'while true; do stty size >/tmp/size; sleep 0.1; done'")
            resize = "curl -fsS --unix-socket /run/nucleus/docker.sock -X POST"
            for h, w in [(41, 103), (35, 82)]:
                if h == 35:
                    machine.succeed("docker restart -t 1 screen")
                machine.succeed(f"{resize} 'http://localhost/containers/screen/resize?h={h}&w={w}'")
                machine.wait_until_succeeds(f"docker exec screen cat /tmp/size | grep -x '{h} {w}'", timeout=15)
            machine.fail(f"{resize} 'http://localhost/containers/screen/resize?h=0&w=80'")
            machine.succeed("docker rm -f screen")
        with subtest("E19 - terminal input, size and exit status"):
            machine.succeed("docker run -d --name task test sleep 300")
            assert machine.succeed("printf piped | docker exec -i task cat", timeout=15) == "piped"
            for command in ["docker run --rm -it test", "docker exec -it task"]:
                status, output = machine.execute(f"printf 'go\\n' | script -qefc 'stty rows 38 cols 97; {command} sh -c \"test -t 0 && read a && sleep 1 && stty size; exit 7\"' /dev/null", timeout=25)
                assert status == 7 and output.strip().endswith("38 97"), (status, output)
            machine.succeed("docker rm -f task")
        with subtest("E55 - exec environment, streams and exact exit status"):
            machine.succeed("docker run -d --name stream --network none -e BUILDKIT_HOST=container test sh -c 'echo stdout; echo stderr >&2; sleep 600'")
            status, output = machine.execute("printf payload | env -u BUILDKIT_HOST docker exec -i -e BUILDKIT_HOST -e VALUE='x y=z' -w /tmp stream sh -c 'echo \"$VALUE:$PWD\"; test -z \"$BUILDKIT_HOST\" || exit 3; cat; echo warning >&2; exit 42' 2>/tmp/warning", timeout=25)
            assert (status, output) == (42, "x y=z:/tmp\npayload"), (status, output)
            assert machine.succeed("cat /tmp/warning") == "warning\n"
            assert machine.succeed("docker exec stream printenv BUILDKIT_HOST").strip() == "container"
            machine.succeed("docker pause stream")
            machine.fail("docker exec stream true", timeout=10)
            machine.succeed("docker unpause stream")
        with subtest("E56 - separate stdout and stderr subscriptions"):
            machine.succeed("${pkgs.python3}/bin/python3 ${./engine-stream.py}", timeout=60)
            machine.succeed("docker rm -f stream")
            for flags in ["-a stdout", "-i -a stdin -a stdout"]:
                status, output = machine.execute(f"docker run --rm --network none {flags} test sh -c 'echo visible; echo hidden >&2; exit 9' </dev/null 2>/tmp/hidden", timeout=25)
                assert (status, output) == (9, "visible\n"), (status, output)
                machine.succeed("test ! -s /tmp/hidden")
        with subtest("E04 and E05 - convergence, service discovery, shared storage"):
            machine.succeed(f"{compose} up -d", timeout=60)
            with subtest("E20 - interactive Compose exec"):
                output = machine.succeed(f"printf 'ok\\n' | script -qefc '{compose} exec web sh -c \"test -t 0 && read a && echo term-ok\"' /dev/null", timeout=25)
                assert output.strip().endswith("term-ok"), output
            machine.wait_until_succeeds(f"{compose} exec -T client cat /data/seen </dev/null | grep composed", timeout=30)
            with subtest("E33 - Compose endpoint alias resolves from its client"):
                machine.succeed(f"{compose} exec -T client wget -qO- http://store-api/ </dev/null | grep composed")
            with subtest("E48 - Compose DNS resolves service name and network alias directly"):
                web_address = machine.succeed("docker inspect demo-web-1 | jq -er '.[0].NetworkSettings.Networks.demo_default.IPAddress'").strip()
                assert web_address
                for hostname in ["web", "store-api"]:
                    machine.succeed(f"{compose} exec -T client nslookup -type=a {hostname} 127.0.0.11 </dev/null | grep -F {web_address}")
            machine.fail("docker exec demo-client-1 touch /read-only")
            machine.fail("docker cp /tmp/input/data demo-client-1:/read-only")
            machine.succeed("docker exec demo-client-1 cat /sys/fs/cgroup/memory.max | grep -x 67108864")
            with subtest("E15 - live statistics and process list"):
                machine.succeed("docker top demo-web-1 | grep httpd")
                machine.succeed("docker stats --no-stream --format '{{.MemUsage}}' demo-client-1 | grep 64MiB", timeout=15)
                endpoint = "curl -fs --unix-socket /run/nucleus/docker.sock http://localhost/containers/demo-client-1/stats"
                machine.succeed(endpoint + "?stream=false | jq -e '.memory_stats.limit == 67108864 and .pids_stats.current > 0 and .precpu_stats.cpu_usage.total_usage > 0'")
            machine.succeed("curl -fs http://127.0.0.1:8081/ | grep composed")
            web = machine.succeed(f"{compose} ps -q web").strip()
            assert len(web) == 64, web
            machine.succeed(f"ctr -n nucleus containers info {web} | jq -r .Runtime.Options.value | base64 -d | grep -aF ${nucleus}/bin/nucleus")
            machine.fail("docker rm demo-web-1")
            machine.succeed(f"{compose} up -d")
            assert machine.succeed(f"{compose} ps -q web").strip() == web
            machine.succeed(f"{other} up -d", timeout=60)
            peer = machine.succeed(f"{other} ps -q web").strip()
            assert len(peer) == 64 and peer != web
            machine.succeed("docker exec other-web-1 sh -c 'echo private > /data/marker'")
            machine.fail("docker exec demo-web-1 cat /data/marker")
        with subtest("E06 - restart, scale and exec"):
            for _ in range(3):
                machine.succeed(f"{compose} restart -t 1 web")
                assert machine.succeed(f"{compose} ps -q web").strip() == web
                machine.wait_until_succeeds("docker inspect --format '{{.State.Health.Status}}' demo-web-1 | grep -x healthy", timeout=20)
            machine.wait_until_succeeds("curl -fs http://127.0.0.1:8081/ | grep composed", timeout=30)
            machine.succeed(f"{compose} up -d --scale client=2")
            assert len(machine.succeed(f"{compose} ps -q client").splitlines()) == 2
            status, out = machine.execute("docker exec demo-web-1 sh -c 'echo out; echo err >&2; exit 9' 2>/tmp/err")
            assert status == 9 and out.strip() == "out", (status, out)
            machine.succeed("grep -x err /tmp/err")
            status, out = machine.execute(f"{compose} exec -T -e VALUE=override web sh -c 'echo \"$VALUE\"; exit 24' </dev/null 2>/tmp/compose-err")
            assert (status, out) == (24, "override\n"), (status, out)
        with subtest("E07 - recovery and project teardown"):
            machine.succeed("systemctl restart nucleusd")
            machine.wait_until_succeeds("docker ps", timeout=30)
            assert machine.succeed(f"{compose} ps -q web").strip() == web
            machine.succeed(f"{compose} exec -T web cat /data/seen </dev/null | grep composed")
            machine.succeed(f"{compose} down -t 1", "docker volume inspect demo_data")
            machine.succeed(f"{compose} down -v -t 1")
            machine.fail("docker volume inspect demo_data")
            machine.succeed("test -z \"$(docker ps -aq --filter label=com.docker.compose.project=demo)\"")
            assert machine.succeed(f"{other} ps -q web").strip() == peer
            machine.succeed("docker exec other-web-1 cat /data/marker | grep -x private")
            machine.succeed(f"{other} down -v -t 1")
        with subtest("E08 - offline Buildx build and run"):
            machine.succeed("mkdir /tmp/context; cp ${dockerfile} /tmp/context/Dockerfile; cp ${pkgs.pkgsStatic.busybox}/bin/busybox /tmp/context/")
            machine.succeed("docker build --progress plain -t local-proof /tmp/context", timeout=90)
            machine.succeed("docker image inspect local-proof", "docker run --rm local-proof ls /proof | grep proof", timeout=30)
        with subtest("E11 - registry round trip without external network"):
            machine.wait_for_unit("docker-registry.service")
            machine.wait_until_succeeds("curl -fs http://127.0.0.1:5000/v2/", timeout=15)
            ref = "127.0.0.1:5000/demo:v1"
            machine.succeed(f"docker tag test {ref}", f"docker push {ref}", f"docker rmi {ref}", timeout=30)
            machine.fail(f"docker image inspect {ref}")
            machine.succeed(f"docker pull {ref}", f"docker run --rm {ref} echo registry | grep -x registry", timeout=30)
        with subtest("E21 - container selection and invalid prune filters"):
            machine.succeed("docker run -d --name live --label batch=a test sleep 300",
                            "docker create --name keep --label batch=a --label keep=yes test true",
                            "docker create --name unrelated --label batch=b test true")
            dead = machine.succeed("docker create --label batch=a test true").strip()
            machine.succeed(f"docker start {dead}", f"docker wait {dead}",
                            f"docker inspect --size {dead} | jq -e '.[0].SizeRw >= 0'")
            machine.fail("docker container prune -f --filter typo=batch")
            machine.succeed("docker container prune -f --filter until=24h", f"docker inspect {dead}")
            report = machine.succeed("docker container prune -f --filter label=batch=a --filter 'label!=keep'")
            assert dead in report, report
            machine.fail(f"docker inspect {dead}")
            machine.succeed("docker inspect keep unrelated", "docker exec live true")
            machine.succeed("docker rm -f live keep unrelated")
        with subtest("E22 - persistent network and volume references"):
            machine.succeed("docker network create --label batch=a held",
                            "docker network create --label batch=a unused",
                            "docker volume create --label batch=a data",
                            "docker create --name owner --network held -v data:/data -v /anon test true")
            anon = machine.succeed("docker inspect owner | jq -er '.[0].Mounts[]|select(.Destination==\"/anon\")|.Name'").strip()
            assert len(anon) == 64, anon
            machine.fail("docker network rm held")
            machine.succeed("docker network prune -f --filter label=batch=a --filter until=24h",
                            "docker network inspect unused", "docker network prune -f --filter label=batch=a",
                            "docker network inspect held", "docker start owner", "docker wait owner")
            machine.fail("docker network inspect unused")
            machine.succeed("systemctl restart nucleusd")
            machine.wait_until_succeeds("docker ps", timeout=30)
            machine.succeed("docker network prune -f", "docker network inspect held bridge host none",
                            "docker volume prune -af", f"docker volume inspect data {anon}",
                            "docker rm owner", "docker network prune -f")
            machine.fail("docker network inspect held")
        with subtest("E23 - anonymous and named volume pruning"):
            generated = machine.succeed("docker volume create").strip()
            named = "a" * 64
            machine.succeed(f"docker volume create {named}")
            report = machine.succeed("docker volume prune -f")
            assert generated in report and anon in report, report
            machine.fail(f"docker volume inspect {generated}", f"docker volume inspect {anon}")
            machine.succeed(f"docker volume inspect data {named}",
                            "docker volume prune -af --filter label=batch=a", f"docker volume inspect {named}")
            machine.fail("docker volume inspect data")
        with subtest("E24 - protect all image tags held by a container"):
            machine.succeed("docker tag test protected:v1", "docker create --name owner test true",
                            "docker image prune -f", "docker image inspect local-proof",
                            "docker image prune -af --filter label=other", "docker image inspect local-proof")
            report = machine.succeed("docker image prune -af")
            assert "local-proof" in report, report
            machine.fail("docker image inspect local-proof")
            machine.succeed("docker image inspect test protected:v1", "docker start owner", "docker wait owner")
        with subtest("E25 - stock system prune, including build cache"):
            generated = machine.succeed("docker volume create").strip()
            machine.succeed("docker system prune -f --filter until=24h", "docker container inspect owner")
            machine.succeed("docker system prune --volumes -f", timeout=60)
            machine.fail("docker container inspect owner", f"docker volume inspect {generated}")
            machine.succeed(f"docker volume inspect {named}", "docker image inspect test",
                            "docker system prune --volumes -f", f"docker volume rm {named}")
        with subtest("E26 - copy before first start and after exit"):
            machine.succeed("mkdir -p /tmp/archive-src/sub", "head -c 1048576 /dev/urandom >/tmp/archive-src/sub/data",
                            "chmod 751 /tmp/archive-src/sub/data", "ln -s sub/data /tmp/archive-src/link")
            machine.succeed("docker create --name stored test sh -c 'cp /tmp/import/sub/data /tmp/export; exit 17'")
            machine.succeed("docker cp /tmp/archive-src stored:/tmp/import",
                            "docker cp stored:/tmp/import /tmp/archive-out",
                            "cmp /tmp/archive-src/sub/data /tmp/archive-out/sub/data",
                            "test $(stat -c %a /tmp/archive-out/sub/data) = 751",
                            "test $(readlink /tmp/archive-out/link) = sub/data",
                            "docker cp stored:tmp/import/sub/data - | tar -xOf - | cmp /tmp/archive-src/sub/data -",
                            "docker inspect -f '{{.State.Status}}' stored | grep -x created")
            machine.fail("docker cp stored:/tmp/missing /tmp/no-file",
                         "docker cp /tmp/archive-src/sub/data stored:/missing/parent/item")
            machine.succeed("mkdir /tmp/contents", "docker cp stored:/tmp/import/. /tmp/contents",
                            "cmp /tmp/archive-src/sub/data /tmp/contents/sub/data",
                            "curl -sS --unix-socket /run/nucleus/docker.sock -o /dev/null -w '%{http_code}' "
                            "'http://localhost/containers/stored/archive?path=/tmp/import/sub/data/.' | grep -x 404")
            put = "curl -sS -X PUT --unix-socket /run/nucleus/docker.sock -o /tmp/rejected -w '%{http_code}' "
            machine.succeed("mkdir -p /tmp/bad-archive/proc", "touch /tmp/bad-archive/first /tmp/bad-archive/proc/item",
                            "tar -C /tmp/bad-archive -cf /tmp/cross.tar first proc/item",
                            put + "--data-binary @/tmp/cross.tar 'http://localhost/containers/stored/archive?path=/' | grep -x 400",
                            put + "--data-binary invalid 'http://localhost/containers/stored/archive?path=/tmp' | grep -x 400")
            machine.fail("docker cp stored:/first /tmp/first")
            machine.succeed("docker start stored", "docker wait stored | grep -x 17",
                            "docker cp stored:/tmp/export /tmp/download", "cmp /tmp/download /tmp/archive-src/sub/data",
                            "tar -C /tmp/archive-src/sub -cf - data | docker cp - stored:/tmp",
                            "docker cp stored:/tmp/data /tmp/copied", "cmp /tmp/copied /tmp/download",
                            "docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' stored | grep -x 'exited 17'",
                            "docker rm stored")
        with subtest("E27 - stopped mount permissions and persistence"):
            machine.succeed("mkdir /tmp/robind; echo original >/tmp/robind/item",
                            "docker volume create offline",
                            "docker create --name offline --read-only -v offline:/data -v /tmp/robind:/locked:ro test cmp /data/item /locked/item")
            machine.fail("docker cp /tmp/download offline:/tmp/item",
                         "docker cp /tmp/download offline:/locked/item")
            machine.succeed("grep -x original /tmp/robind/item",
                            "docker cp offline:/locked/item /tmp/original",
                            "docker cp /tmp/original offline:/data/item",
                            "systemctl restart nucleusd")
            machine.wait_until_succeeds("docker ps", timeout=30)
            machine.succeed("docker cp offline:/data/item /tmp/after-restart", "cmp /tmp/original /tmp/after-restart",
                            "docker start offline", "docker wait offline | grep -x 0",
                            "docker rm offline", "docker volume rm offline")
        with subtest("E28 - recheck state and identity after a paused upload"):
            machine.succeed("docker create --name delayed test sleep 300", "tar -C /tmp/archive-src/sub -cf /tmp/part.tar data")
            for action, status in [("docker start delayed", 409),
                                   ("docker rm delayed && docker create --name delayed test true", 404)]:
                machine.succeed("mkfifo /tmp/feed",
                                "((cat /tmp/part.tar; cat /tmp/feed) | curl -sS -T - --unix-socket /run/nucleus/docker.sock "
                                "-o /tmp/response -w '%{http_code}' 'http://localhost/containers/delayed/archive?path=/tmp' "
                                ">/tmp/code) </dev/null >/tmp/staged-log 2>&1 &")
                machine.wait_until_succeeds("ls -l /proc/$(systemctl show -p MainPID --value nucleusd)/fd | grep -F /var/lib/nucleusd/ | grep -F '(deleted)'", timeout=20)
                machine.succeed(action, timeout=20)
                machine.succeed(": >/tmp/feed", timeout=10)
                machine.wait_until_succeeds(f"grep -x {status} /tmp/code", timeout=20)
                machine.fail("docker cp delayed:/tmp/data /tmp/unexpected")
                machine.succeed("rm /tmp/feed")
                if status == 409:
                    machine.succeed("docker stop -t 0 delayed")
            machine.succeed("docker rm delayed")
        with subtest("E29 - live bridge attachment and removal"):
            machine.succeed("docker network create front", "docker network create extra")
            lan = machine.succeed("docker network create back").strip()
            machine.succeed("docker run -d --network back --name origin test sh -c 'mkdir /w && echo reached >/w/index.html && exec httpd -f -p 80 -h /w'")
            node = machine.succeed("docker run -d --network front --name visitor test sleep 600").strip()
            inspect = "docker inspect visitor | jq -er '.[0].NetworkSettings.Networks"
            pid = machine.succeed("docker inspect -f '{{.State.Pid}}' visitor").strip()
            primary = machine.succeed(inspect + ".front.IPAddress'").strip()
            request = "docker exec visitor wget -T 2 -qO- http://origin/ | grep -x reached"
            machine.fail(request, "docker network connect missing visitor", "docker network connect back missing",
                         "docker network connect --alias 'bad name' back visitor", "docker network disconnect front visitor")
            machine.succeed(inspect + " | keys == [\"front\"]'", f"docker network connect {lan} {node}", request)
            secondary = machine.succeed(inspect + ".back.IPAddress'").strip()
            assert primary and secondary and primary != secondary
            machine.succeed(inspect + f'.back.NetworkID == "{lan}"' + "'",
                            "docker exec visitor ip -4 address show eth1 | grep -F " + secondary,
                            "docker network inspect back | jq -e '.[0].Containers | length == 2'",
                            "docker exec origin grep -w visitor /etc/hosts")
            machine.fail("docker network connect back visitor")
            machine.succeed("systemctl restart nucleusd")
            machine.wait_until_succeeds("docker ps", timeout=30)
            machine.succeed(request, "docker network connect extra visitor")
            other_ip = machine.succeed(inspect + ".extra.IPAddress'").strip()
            machine.succeed("docker network disconnect back visitor",
                            inspect + " | keys == [\"extra\",\"front\"]'",
                            "docker exec visitor ip -4 address show eth2 | grep -F " + other_ip,
                            "docker network inspect back | jq -e '.[0].Containers | length == 1'")
            machine.fail(request, "docker exec origin grep -w visitor /etc/hosts", "docker exec visitor ip link show eth1",
                         "docker network disconnect back visitor")
            assert machine.succeed("docker inspect -f '{{.State.Pid}}' visitor").strip() == pid
            assert machine.succeed(inspect + ".front.IPAddress'").strip() == primary
            machine.succeed("docker network connect back visitor", request, "docker exec visitor ip link show eth1",
                            "docker network disconnect -f back visitor", "docker rm -f origin", "docker network rm back")
        with subtest("E30 - stop with a gap in the live interface numbers"):
            machine.succeed("test -f /var/lib/cni/networks/extra/" + other_ip,
                            "docker stop -t 0 visitor",
                            "test ! -e /var/lib/cni/networks/extra/" + other_ip,
                            inspect + " | keys == [\"extra\",\"front\"]'",
                            "docker network prune -f", "docker network inspect extra")
            proof = machine.succeed("find /var/lib/nucleusd/nerdctl -name nucleus-cni-released "
                                    f"-exec grep -lFx nucleus-{node} {{}} +").strip()
            assert proof.startswith("/var/lib/nucleusd/nerdctl/") and "\n" not in proof, proof
            assert json.loads(machine.succeed(f"tail -n1 {proof}")) == ["front", "", "extra"]
            machine.succeed("iptables -t nat -S")
            machine.wait_until_succeeds(f"! iptables -t nat -S | grep -F nucleus-{node}", timeout=15)
            machine.fail("docker network rm extra")
            machine.succeed("docker start visitor", f"test ! -e {proof}", "docker exec visitor ip link show eth1")
            restarted_ip = machine.succeed(inspect + ".extra.IPAddress'").strip()
            assert restarted_ip
            machine.succeed("docker exec visitor ip -4 address show eth1 | grep -F " + restarted_ip,
                            "docker network disconnect extra visitor",
                            "test ! -e /var/lib/cni/networks/extra/" + restarted_ip, "docker network rm extra",
                            "docker rm -f visitor", "docker network rm front")
        with subtest("E31 - configure secondary bridges while stopped"):
            machine.succeed("docker network create late", "docker create --name deferred test sleep 300",
                            "docker network connect late deferred", "docker network prune -f",
                            "docker network inspect late", "docker start deferred", "docker exec deferred ip link show eth1",
                            "docker stop -t 0 deferred", "docker network disconnect late deferred",
                            "docker network rm late", "docker start deferred")
            machine.fail("docker exec deferred ip link show eth1")
            machine.succeed("docker rm -f deferred")
        with subtest("E32 - compensate failed bridge attachment"):
            machine.succeed("docker network create --subnet 192.0.2.0/30 tiny",
                            "docker run -d --network tiny --name occupant test sleep 300",
                            "docker run -d --name retrying test sleep 300")
            machine.fail("docker network connect tiny retrying", "docker exec retrying ip link show eth1")
            machine.succeed("docker inspect retrying | jq -e '.[0].NetworkSettings.Networks | keys == [\"bridge\"]'",
                            "docker rm -f occupant", "docker network connect tiny retrying",
                            "docker exec retrying ip -4 address show eth1 | grep -F 192.0.2.2",
                            "docker rm -f retrying", "docker network rm tiny")
        with subtest("E34 - aliases follow individual endpoints"):
            machine.succeed("docker network create blue", "docker network create green",
                            "docker run -d --name blueclient --network blue test sleep 600",
                            "docker run -d --name greenclient --network green test sleep 600")
            serve = "test sh -c 'mkdir -p /w; echo catalog >/w/index.html; exec httpd -f -p 80 -h /w'"
            machine.fail("docker create --network blue --network-alias 'bad name' --name invalid test true",
                         "docker inspect invalid")
            machine.succeed("docker create --name catalog --network blue --network-alias shop --network-alias shop.svc " + serve)
            blue = "docker exec blueclient "
            green = "docker exec greenclient "
            lookup = "wget -T 2 -qO- http://"
            def check_alias(net: str, aliases: list[str]) -> None:
                info = json.loads(machine.succeed("docker inspect catalog"))[0]
                assert info["NetworkSettings"]["Networks"][net]["Aliases"] == aliases, info["NetworkSettings"]
            check_alias("blue", ["shop", "shop.svc"])
            machine.fail(blue + "grep -w shop /etc/hosts")
            machine.succeed("docker start catalog")
            machine.wait_until_succeeds(blue + lookup + "shop.svc/ | grep -x catalog", timeout=15)
            machine.succeed("docker network connect --alias orders --alias orders.internal green catalog",
                            blue + lookup + "shop/ | grep -x catalog", green + lookup + "orders.internal/ | grep -x catalog")
            check_alias("green", ["orders", "orders.internal"])
            machine.fail(blue + "grep -w orders /etc/hosts", green + "grep -w shop /etc/hosts",
                         "docker network connect --alias stale green catalog")
            machine.succeed("systemctl restart nucleusd")
            machine.wait_until_succeeds("docker ps", timeout=30)
            machine.succeed(green + lookup + "orders/ | grep -x catalog", "docker stop -t 0 catalog")
            machine.wait_until_succeeds(blue + "sh -c '! grep -w shop /etc/hosts'", timeout=15)
            machine.fail(green + "grep -w orders /etc/hosts")
            check_alias("green", ["orders", "orders.internal"])
            machine.succeed("docker start catalog")
            machine.wait_until_succeeds(green + lookup + "orders/ | grep -x catalog", timeout=15)
            machine.succeed("docker network disconnect green catalog", blue + lookup + "shop/ | grep -x catalog")
            machine.fail(green + "grep -w orders /etc/hosts")
            machine.succeed("docker network connect --alias fresh green catalog", green + lookup + "fresh/ | grep -x catalog")
            check_alias("green", ["fresh"])
            machine.fail(green + "grep -w orders /etc/hosts", green + "grep -w stale /etc/hosts")
        with subtest("E35 - stopped alias replacement and independent peers"):
            machine.succeed("docker stop -t 0 catalog", "docker network disconnect green catalog",
                            "docker network connect --alias stock green catalog")
            check_alias("green", ["stock"])
            machine.fail(green + "grep -w stock /etc/hosts")
            machine.succeed("docker start catalog")
            machine.wait_until_succeeds(green + lookup + "stock/ | grep -x catalog", timeout=15)
            machine.fail(green + "grep -w fresh /etc/hosts")
            machine.succeed("docker run -d --network blue --network-alias shop --name replica test sleep 600",
                            blue + "grep -wc shop /etc/hosts | grep -x 2",
                            "docker rm -f replica", blue + "grep -wc shop /etc/hosts | grep -x 1",
                            blue + lookup + "shop/ | grep -x catalog",
                            "docker rm -f catalog")
            machine.fail(blue + "grep -w shop /etc/hosts", green + "grep -w stock /etc/hosts")
            machine.succeed("docker rm -f greenclient blueclient", "docker network rm green blue")
        with subtest("E36 - withdraw aliases after exit during daemon downtime"):
            machine.succeed("docker network create yellow", "mkdir /tmp/exit-control",
                            "docker run -d --network yellow --name observer test sleep 300",
                            "docker run -d --network yellow --network-alias fleeting --name job "
                            "-v /tmp/exit-control:/control:ro test sh -c 'while [ ! -f /control/exit ]; do sleep 1; done'",
                            "docker exec observer grep -w fleeting /etc/hosts")
            job_pid = int(machine.succeed("docker inspect -f '{{.State.Pid}}' job"))
            assert job_pid > 1
            machine.succeed("systemctl stop nucleusd", "touch /tmp/exit-control/exit")
            machine.wait_until_succeeds(f"test ! -e /proc/{job_pid}/ns/net", timeout=25)
            machine.succeed("systemctl start nucleusd")
            machine.wait_until_succeeds("docker ps", timeout=30)
            machine.succeed("docker inspect -f '{{.State.Status}}' job | grep -x exited")
            machine.fail("docker exec observer grep -w fleeting /etc/hosts")
            machine.succeed("rm /tmp/exit-control/exit", "docker start job",
                            "docker exec observer grep -w fleeting /etc/hosts",
                            "docker rm -f observer job", "docker network rm yellow")
        with subtest("E37 - network ID and name share a discovery domain"):
            amber = machine.succeed("docker network create amber").strip()
            assert len(amber) == 64
            machine.succeed("docker run -d --name peer --network amber test sleep 300",
                            f"docker run -d --name byid --network {amber} --network-alias alpha test sleep 300",
                            "docker exec peer grep -w alpha /etc/hosts",
                            "docker exec byid grep -w peer /etc/hosts",
                            "docker inspect byid | jq -er '.[0].NetworkSettings.Networks.amber.NetworkID' | grep -x " + amber,
                            "docker rm -f byid peer", "docker network rm amber")
        with subtest("E38 - requested and assigned bridge addresses"):
            def check_ip(container: str, network: str, ip: str, active: bool = True) -> None:
                info = json.loads(machine.succeed("docker inspect " + container))[0]
                endpoint_info = info["NetworkSettings"]["Networks"][network]
                assert endpoint_info["IPAMConfig"]["IPv4Address"] == ip, endpoint_info
                assert endpoint_info.get("IPAddress", "") == (ip if active else ""), endpoint_info
                if active:
                    machine.succeed(f"docker exec {container} ip -4 address show | grep -F 'inet {ip}/24'")
            red = machine.succeed("docker network create --subnet 198.51.100.0/24 red").strip()
            for invalid_ip in ["198.51.100.0", "198.51.100.1", "198.51.100.255", "203.0.113.5"]:
                machine.fail(f"docker create --name invalid --network red --ip {invalid_ip} test true", "docker inspect invalid")
            machine.succeed(f"docker create --name fixed --network {red} --ip 198.51.100.33 --network-alias api test sleep 600",
                            "test ! -e /var/lib/cni/networks/red/198.51.100.33")
            check_ip("fixed", "red", "198.51.100.33", False)
            machine.succeed("docker start fixed")
            check_ip("fixed", "red", "198.51.100.33")
            machine.succeed("docker network inspect red | jq -e '.[0].Containers[].IPv4Address == \"198.51.100.33/24\"'",
                            "docker run -d --network red --name reader test sleep 600",
                            "docker exec reader grep -w api /etc/hosts | grep -F 198.51.100.33")
        with subtest("E39 - address conflict compensation and reuse"):
            machine.succeed("docker run -d --name candidate test sleep 600")
            claim = "docker network connect --ip 198.51.100.33 --alias challenger red candidate"
            machine.fail(claim, "docker exec candidate ip link show eth1", "docker exec reader grep -w challenger /etc/hosts")
            status_cmd = ("curl -sS --unix-socket /run/nucleus/docker.sock -o /tmp/conflict -w '%{http_code}' "
                          "-H 'Content-Type: application/json' -d '%s' http://localhost/networks/red/connect")
            for addr, code in [("198.51.100.33", "409"), ("203.0.113.5", "400")]:
                payload = json.dumps({"Container": "candidate", "EndpointConfig": {"IPAMConfig": {"IPv4Address": addr}}})
                assert machine.succeed(status_cmd.replace("%s", payload)).strip() == code, machine.succeed("cat /tmp/conflict")
            machine.succeed("docker inspect candidate | jq -e '.[0].NetworkSettings.Networks | keys == [\"bridge\"]'",
                            "docker exec reader grep -w api /etc/hosts | grep -F 198.51.100.33")
            check_ip("fixed", "red", "198.51.100.33")
            machine.succeed("docker stop -t 0 fixed", "test ! -e /var/lib/cni/networks/red/198.51.100.33", claim)
            check_ip("fixed", "red", "198.51.100.33", False)
            check_ip("candidate", "red", "198.51.100.33")
            machine.fail("docker start fixed")
            check_ip("candidate", "red", "198.51.100.33")
            machine.succeed("docker network disconnect red candidate", "docker start fixed",
                            "docker network connect red candidate",
                            "docker inspect candidate | jq -e '.[0].NetworkSettings.Networks.red.IPAMConfig == null'",
                            "docker network disconnect red candidate")
            check_ip("fixed", "red", "198.51.100.33")
        with subtest("E40 - live and stopped static endpoints survive restart"):
            machine.succeed("docker network create --subnet 203.0.113.0/24 violet",
                            "docker network connect --ip 203.0.113.44 violet fixed", "systemctl restart nucleusd")
            machine.wait_until_succeeds("docker ps", timeout=30)
            check_ip("fixed", "violet", "203.0.113.44")
            machine.succeed("docker stop -t 0 fixed", "docker start fixed")
            check_ip("fixed", "red", "198.51.100.33")
            check_ip("fixed", "violet", "203.0.113.44")
            machine.succeed("docker stop -t 0 fixed", "docker network disconnect violet fixed",
                            "docker network connect --ip 203.0.113.55 violet fixed")
            check_ip("fixed", "violet", "203.0.113.55", False)
            machine.succeed("docker start fixed")
            check_ip("fixed", "violet", "203.0.113.55")
            machine.succeed("docker rm -f fixed reader candidate", "docker network rm violet red")
        with subtest("E41 - Compose requests a distinct IP on each network"):
            cfg = json.dumps({
                "services": {"server": {"image": "test", "command": ["sleep", "600"], "networks": {
                    "front": {"ipv4_address": "198.51.100.66"}, "back": {"ipv4_address": "203.0.113.77"}}}},
                "networks": {"front": {"ipam": {"config": [{"subnet": "198.51.100.0/24"}]}},
                             "back": {"ipam": {"config": [{"subnet": "203.0.113.0/24"}]}}}})
            fixed_compose = "docker compose -p fixedproj -f /tmp/addresses.yaml"
            machine.succeed(f"echo '{cfg}' >/tmp/addresses.yaml", fixed_compose + " up -d")
            check_ip("fixedproj-server-1", "fixedproj_front", "198.51.100.66")
            check_ip("fixedproj-server-1", "fixedproj_back", "203.0.113.77")
            machine.succeed(fixed_compose + " down")
        with subtest("E42 - secondary conflict during start releases the primary lease"):
            machine.succeed("docker network create --subnet 198.51.100.0/24 red",
                            "docker network create --subnet 203.0.113.0/24 violet",
                            "docker run -d --name fixed --network violet --ip 203.0.113.20 test sleep 300",
                            "docker create --name candidate --network red --ip 198.51.100.20 test sleep 300",
                            "docker network connect --ip 203.0.113.20 violet candidate")
            marker = first_start(machine.succeed("docker inspect -f '{{.Id}}' candidate").strip())
            machine.fail("docker start candidate")
            machine.succeed(f"test ! -e {marker}", "test ! -e /var/lib/cni/networks/red/198.51.100.20",
                            "test -e /var/lib/cni/networks/violet/203.0.113.20",
                            "docker rm -f fixed", "docker start candidate",
                            "docker exec candidate ip -4 address show eth0 | grep -F 198.51.100.20/24",
                            "docker exec candidate ip -4 address show eth1 | grep -F 203.0.113.20/24",
                            "docker rm -f candidate", "docker network rm violet")
        with subtest("Stale first-start proof recovers the previous boot's host-local lease"):
            ident = machine.succeed("docker create --name stale --network red --ip 198.51.100.20 test sleep 300").strip()
            marker = first_start(ident)
            lease = "/var/lib/cni/networks/red/198.51.100.20"
            machine.succeed(f"test ! -e {lease}", f"sed -i '2c previous-boot' {marker}",
                            f"printf 'nucleus-{ident}\\r\\neth0' > {lease}",
                            "docker start stale", f"test ! -e {marker}",
                            "docker exec stale ip -4 address show eth0 | grep -F 198.51.100.20/24",
                            "docker rm -f stale", f"test ! -e {lease}")
        with subtest("E43 - release on exit and retain on a nonterminating signal"):
            lease = "/var/lib/cni/networks/red/198.51.100.20"
            # An interrupted setup left one half of the filter pair.
            machine.succeed("iptables -A CNI-FORWARD -s 198.51.100.20/32 -j ACCEPT",
                            "docker run -d --name partial --network red --ip 198.51.100.20 test sleep 300",
                            "test $(iptables -S CNI-FORWARD | grep -Fc ' 198.51.100.20/32 ') -eq 2",
                            "docker rm -f partial")
            machine.wait_until_succeeds("! iptables -S CNI-FORWARD | grep -F ' 198.51.100.20/32 '", timeout=15)
            machine.succeed("docker run -d --name fixed --network red --ip 198.51.100.20 test sleep 1",
                            "docker wait fixed | grep -x 0")
            machine.wait_until_succeeds("test ! -e " + lease, timeout=20)
            machine.succeed("docker run -d --name candidate --network red --ip 198.51.100.20 test sleep 300",
                            "docker kill --signal CONT candidate", "test -e " + lease,
                            "docker exec candidate ip -4 address show eth0 | grep -F 198.51.100.20/24")
            machine.fail("docker start fixed")
            machine.succeed("docker rm -f candidate fixed", "docker network rm red")
        with subtest("E44 - explicit gateway and allocation range"):
            machine.succeed("docker network create --subnet 192.0.2.0/24 --gateway 192.0.2.129 --ip-range 192.0.2.128/26 red")
            machine.fail("docker create --network red --ip 192.0.2.129 --name blocked test true",
                         "docker create --network red --ip 192.0.2.100 --name blocked test true")
            machine.succeed("mkdir /tmp/static-control",
                            "docker run -d --network red --ip 192.0.2.130 --name fixed -v /tmp/static-control:/ctrl:ro test sh -c 'while [ ! -f /ctrl/exit ]; do sleep 1; done'",
                            "docker exec fixed ip -4 address show eth0 | grep -F 192.0.2.130/24")
        with subtest("E44 - cleanup after exit during daemon outage"):
            owner_pid = int(machine.succeed("docker inspect -f '{{.State.Pid}}' fixed"))
            assert owner_pid > 1
            machine.succeed("systemctl stop nucleusd", "touch /tmp/static-control/exit")
            machine.wait_until_succeeds(f"test ! -e /proc/{owner_pid}/ns/net", timeout=30)
            machine.succeed("systemctl start nucleusd")
            machine.wait_until_succeeds("docker ps", timeout=30)
            machine.succeed("test ! -e /var/lib/cni/networks/red/192.0.2.130",
                            "docker run -d --name candidate --network red --ip 192.0.2.130 test sleep 600",
                            "docker rm fixed", "test -e /var/lib/cni/networks/red/192.0.2.130",
                            "docker exec candidate ip -4 address show eth0 | grep -F 192.0.2.130/24")
            machine.fail("docker run -d --name duplicate --network red --ip 192.0.2.130 test sleep 600")
            machine.succeed("docker rm -f candidate duplicate", "docker network rm red")
        with subtest("E45 - DNS views are isolated by network"):
            machine.succeed("docker network create --subnet 198.51.100.0/24 red",
                            "docker network create --subnet 203.0.113.0/24 violet",
                            "docker run -d --name reader --network red test sleep 600",
                            "docker run -d --name stranger --network violet test sleep 600",
                            "docker exec reader grep -x 'nameserver 127.0.0.11' /etc/resolv.conf",
                            "docker run -d --name fixed --network red --ip 198.51.100.30 --network-alias shop test sleep 600")
            def dns_lookup(client: str, host: str) -> str:
                return f"docker exec {client} nslookup -type=a {host} 127.0.0.11"
            def dns_negative(client: str, host: str) -> str:
                return "(" + dns_lookup(client, host) + " 2>&1 || true) | grep NXDOMAIN"
            for dns_name in ["shop", "SHOP.", "fixed"]:
                machine.wait_until_succeeds(dns_lookup("reader", dns_name) + " | grep -F 198.51.100.30", timeout=15)
            # A length-prefixed DNS A question for "shop", transaction ID 0x1234.
            probe = bytes.fromhex("0016 1234 0100 0001 0000 0000 0000 0473686f70 00 0001 0001")
            wire = "".join(f"\\x{octet:02x}" for octet in probe)
            reader_pid = int(machine.succeed("docker inspect -f '{{.State.Pid}}' reader"))
            def dns_tables(pid: int) -> list[str]:
                tables = machine.succeed(f"nsenter -t {pid} -n ${pkgs.nftables}/bin/nft list tables ip")
                return [t for t in tables.splitlines() if t.startswith("table ip nucleus_dns_")]
            assert len(dns_tables(reader_pid)) == 1
            tcp_query = (f"nsenter -t {reader_pid} -n timeout 4 bash -e -o pipefail -c 'exec 3<>/dev/tcp/127.0.0.11/53; "
                         f"printf \"{wire}\" >&3; "
                         "n=$(dd bs=1 count=2 status=none <&3 | od -An --endian=big -tu2); dd bs=1 count=$((n)) status=none <&3 | od -An -v -tx1'")
            reply = bytes.fromhex(machine.succeed(tcp_query))
            assert reply[:2] == probe[2:4] and reply[6:8] == bytes([0,1]) and reply.endswith(bytes([198,51,100,30])), reply
            machine.succeed(f"nsenter -t {reader_pid} -n grep -x 0 /proc/sys/net/netfilter/nf_conntrack_count")
            machine.succeed(dns_negative("stranger", "shop"))
            machine.succeed("docker network connect --alias orders --ip 203.0.113.40 violet fixed")
            machine.wait_until_succeeds(dns_lookup("stranger", "orders") + " | grep -F 203.0.113.40", timeout=15)
            machine.succeed(dns_negative("reader", "orders"),
                            dns_negative("stranger", "shop"),
                            "docker exec reader nslookup -type=a shop | grep -F 198.51.100.30")
            machine.succeed("docker network disconnect violet fixed")
            machine.wait_until_succeeds(dns_negative("stranger", "orders"), timeout=15)
        with subtest("E46 - shared aliases and withdrawal through restart"):
            machine.succeed("docker run -d --name replica --network red --ip 198.51.100.31 --network-alias shop test sleep 600")
            machine.wait_until_succeeds(dns_lookup("reader", "shop") + " | grep -F 198.51.100.31", timeout=15)
            answer = machine.succeed(dns_lookup("reader", "shop"))
            assert "198.51.100.30" in answer and "198.51.100.31" in answer, answer
            reader_id = machine.succeed("docker inspect -f '{{.Id}}' reader").strip()
            reader_dns = "nucleus-dns-" + reader_id + ".service"
            machine.succeed("systemctl is-active " + reader_dns, "systemctl stop nucleusd", "systemctl is-active " + reader_dns, "systemctl start nucleusd")
            machine.wait_until_succeeds("docker ps", timeout=30)
            machine.succeed("docker stop -t 0 fixed")
            machine.wait_until_succeeds("! " + dns_lookup("reader", "shop") + " | grep -F 198.51.100.30", timeout=15)
            machine.succeed(dns_lookup("reader", "shop") + " | grep -F 198.51.100.31", "docker start fixed", "docker rm -f replica")
            machine.wait_until_succeeds(dns_lookup("reader", "shop") + " | grep -F 198.51.100.30", timeout=15)
            machine.succeed("docker stop -t 0 reader")
            machine.fail("systemctl is-active " + reader_dns)
            machine.succeed("docker start reader", dns_lookup("reader", "shop") + " | grep -F 198.51.100.30")
        with subtest("E47 - resolver activation on first custom bridge and upstream forwarding"):
            machine.succeed("docker run -d --name upstream --network red --ip 198.51.100.53 test sh -c 'echo example.test 192.0.2.99 >/tmp/zone; exec dnsd -c /tmp/zone'",
                            "docker run -d --name visitor --dns 198.51.100.53 --dns-search example.test --dns-option ndots:2 test sleep 600",
                            "docker exec visitor grep -x 'nameserver 198.51.100.53' /etc/resolv.conf",
                            "docker network connect red visitor",
                            "docker exec visitor grep -x 'nameserver 127.0.0.11' /etc/resolv.conf",
                            "docker exec visitor grep -x 'search example.test' /etc/resolv.conf",
                            "docker exec visitor grep -x 'options ndots:2' /etc/resolv.conf",
                            dns_lookup("visitor", "shop") + " | grep -F 198.51.100.30")
            machine.wait_until_succeeds(dns_lookup("visitor", "example.test.") + " | grep -F 192.0.2.99", timeout=15)
            visitor_pid = int(machine.succeed("docker inspect -f '{{.State.Pid}}' visitor"))
            assert len(dns_tables(visitor_pid)) == 1
            machine.succeed("docker network disconnect red visitor",
                            "docker exec visitor grep -x 'nameserver 198.51.100.53' /etc/resolv.conf")
            assert not dns_tables(visitor_pid)
            # Simulate an unsupported nft transaction in this VM only.
            # Restore nft before disconnect to exercise the saved backend.
            nft = "${pkgs.nftables}/bin/nft"
            machine.succeed("mount --bind ${pkgs.coreutils}/bin/false " + nft)
            try:
                machine.succeed("docker network connect red visitor",
                                dns_lookup("visitor", "shop") + " | grep -F 198.51.100.30")
            finally:
                machine.succeed("umount " + nft)
            assert not dns_tables(visitor_pid)
            redirects = f"nsenter -t {visitor_pid} -n iptables -t nat -S OUTPUT | grep -F 127.0.0.11"
            machine.succeed(redirects, "docker network disconnect red visitor")
            machine.fail(redirects)
            machine.succeed("docker rm -f visitor reader stranger upstream fixed",
                            "docker network rm violet red")
            machine.fail("systemctl list-units --state=active --no-legend 'nucleus-dns-*.service' | grep nucleus-dns")
        with subtest("E49 - snapshot diff preserves filenames and excludes mounted volumes"):
            machine.succeed("docker volume create isolated",
                            "docker run -d --name writer --network none -v isolated:/mount -e ORIGIN=writer test sleep 600",
                            "docker exec writer sh -c 'echo persistent >/payload; echo application >/manifest.json; echo skip >/mount/private; chmod 755 /tmp; rm /bin/false; touch \"/tmp/two words\"'",
                            "docker exec writer touch $'/tmp/line\\nbreak'",
                            "docker diff writer >/tmp/diff", "grep -Fx 'A /payload' /tmp/diff", "grep -Fx 'D /bin/false' /tmp/diff")
            def changes() -> dict[str, int]:
                result = machine.succeed("curl -fsS --unix-socket /run/nucleus/docker.sock http://localhost/containers/writer/changes")
                return {item["Path"]: item["Kind"] for item in json.loads(result)}
            delta = changes()
            assert "/" not in delta, delta
            assert delta["/tmp"] == 0 and delta["/tmp/two words"] == 1 and delta["/bin/false"] == 2, delta
            assert delta["/tmp/line\nbreak"] == 1 and "/mount/private" not in delta, delta
            machine.fail("docker diff nonexistent", "docker export nonexistent >/tmp/missing.tar")
        with subtest("E50 - tagged image commit resumes a running task"):
            machine.succeed("docker commit -a Tester -m saved -c 'ENV COLOR=blue' -c 'LABEL result=ok' -c 'CMD [\"cat\",\"/payload\"]' writer captured:v1 >/tmp/commit-id",
                            "docker image inspect -f '{{.Id}}' captured:v1 | cmp - /tmp/commit-id",
                            "docker exec writer cat /mount/private | grep -x skip",
                            "docker run --rm --network none captured:v1 | grep -x persistent",
                            "docker run --rm --network none captured:v1 sh -c 'test ! -e /mount/private && test ! -e /bin/false && test \"$COLOR\" = blue && test \"$ORIGIN\" = writer'",
                            "docker image inspect captured:v1 | jq -e '.[0].Config.Labels.result == \"ok\"'")
            machine.fail("docker commit -c 'RUN false' writer forbidden:v1", "docker image inspect forbidden:v1")
        with subtest("E51 - export from live and exited snapshots and import tar via stdin"):
            machine.succeed("docker export -o /tmp/live.tar writer", "tar -tf /tmp/live.tar >/tmp/paths",
                            "grep -x payload /tmp/paths", "docker stop -t 0 writer")
            machine.fail("grep -x mount/private /tmp/paths")
            assert changes()["/payload"] == 1
            machine.succeed("docker export writer >/tmp/exited.tar", "tar -xOf /tmp/exited.tar payload | grep -x persistent",
                            "docker import -m restored -c 'CMD [\"cat\",\"/payload\"]' - restored:v1 </tmp/exited.tar",
                            "docker run --rm --network none restored:v1 | grep -x persistent",
                            "docker run --rm --network none restored:v1 cat /manifest.json | grep -x application",
                            "docker run --rm --network none restored:v1 sh -c 'test ! -e /mount/private && test ! -e /bin/false'",
                            "docker commit writer captured:stopped", "docker run --rm --network none captured:stopped cat /payload | grep -x persistent")
            machine.succeed("docker rm writer", "docker volume rm isolated", "docker image rm captured:v1 captured:stopped restored:v1")
        with subtest("E52 - history preserves image identity and commit metadata"):
            api_get = "curl -fsS --unix-socket /run/nucleus/docker.sock http://localhost"
            machine.succeed("docker volume create measured",
                            "docker run -d --network none --name sample -v measured:/data test sleep 600",
                            "docker exec sample sh -c 'dd if=/dev/zero of=/data/volume bs=4096 count=32; dd if=/dev/zero of=/snapshot bs=4096 count=16'",
                            "docker commit -m recorded sample local/report:v2 >/tmp/report-id",
                            "docker history --no-trunc --format '{{.Comment}}' local/report:v2 | grep -x recorded",
                            api_get + "/v1.52/images/local/report:v2/history | jq -e --arg id \"$(cat /tmp/report-id)\" '.[0] | .Id == $id and .Created > 0 and .Comment == \"recorded\" and .Size > 0'")
            machine.fail("docker history missing-image")
        with subtest("E53 - detailed, summary and legacy disk usage"):
            machine.succeed("docker system df >/tmp/summary", "grep -F Images /tmp/summary",
                            "docker system df -v >/tmp/detail", "grep -F sample /tmp/detail", "grep -F measured /tmp/detail",
                            api_get + "/v1.52/system/df | jq -e '.ImageUsage.TotalCount >= 2 and .ContainerUsage.ActiveCount >= 1 and .VolumeUsage.TotalSize >= 131072 and (.ImageUsage | has(\"Items\") | not)'",
                            api_get + "/v1.52/system/df?type=volume | jq -e 'keys == [\"VolumeUsage\"]'",
                            api_get + "/v1.52/system/df?verbose=1 >/tmp/verbose.json",
                            "jq -e '.VolumeUsage.Items[] | select(.Name == \"measured\") | .UsageData.RefCount == 1 and .UsageData.Size >= 131072' /tmp/verbose.json",
                            "jq -e '.ContainerUsage.Items[] | select(.Names[0] == \"/sample\") | .SizeRw >= 65536' /tmp/verbose.json",
                            api_get + "/v1.51/system/df | jq -e '.LayersSize > 0 and (.Images|length) >= 2 and (.Containers|length) >= 1 and (.Volumes|length) >= 1'",
                            "DOCKER_API_VERSION=1.51 docker system df -v | grep -F measured",
                            "docker rm -f sample", "docker volume rm measured", "docker image rm local/report:v2")
            machine.fail(api_get + "/v1.52/system/df?type=typo")
        ${jobs}
        with subtest("E59 - replay transitions to live events and honors deadlines"):
            machine.succeed("${pkgs.python3}/bin/python3 ${./engine-events.py}", timeout=65)
        ${deviceChecks}
        with subtest("Nucleus runtime policy for privilege and devices"):
            machine.fail("docker create --device /dev/missing test true",
                         "docker create --device /etc/passwd test true",
                         "docker create --runtime nucleus-hardened --privileged test true",
                         "docker create --runtime nucleus-hardened --device /dev/null test true")
        with subtest("E62 - CDI and GPU selection through the stock CLI"):
            spec = {"cdiVersion":"0.5.0", "kind":"nvidia.com/gpu", "devices":[
                {"name":n, "containerEdits":{"env":["GPU_SELECTION="+n],
                 "deviceNodes":[{"path":"/dev/fixture-gpu","hostPath":"/dev/zero","permissions":"r"}]}} for n in ["0","1","all"]]}
            machine.succeed("mkdir -p /etc/cdi", f"echo '{json.dumps(spec)}' >/etc/cdi/fixture.json")
            for option, expected in [("--device nvidia.com/gpu=1","1"), ("--gpus all","all"), ("--gpus 1","0"), ("--gpus device=1","1")]:
                output = machine.succeed(f"docker run --rm --network none {option} test sh -c 'test -c /dev/fixture-gpu && echo \"$GPU_SELECTION\"'")
                assert output.strip() == expected, (option,output)
            machine.fail("docker create --name missing --gpus device=4 test true","docker container inspect missing",
                         "docker create --runtime nucleus-hardened --gpus all test true")
        with subtest("E63 - Compose device reservations and privileged service"):
            jobs = {"services": {
                "reader": {"image":"test", "network_mode":"none", "command":["sleep","600"],
                           "devices":["/dev/ram0:/dev/reader:r"],
                           "deploy":{"resources":{"reservations":{"devices":[
                               {"driver":"nvidia","device_ids":["1"],"capabilities":["gpu"]}]}}}},
                "admin": {"image":"test","network_mode":"none","command":["sleep","600"],"privileged":True}
            }}
            devices = "docker compose -p devices -f /tmp/devices.json"
            machine.succeed(f"echo '{json.dumps(jobs)}' >/tmp/devices.json",devices + " up -d",
                            devices + " exec -T reader sh -c 'test -b /dev/reader && test -c /dev/fixture-gpu && test \"$GPU_SELECTION\" = 1' </dev/null",
                            devices + " exec -T admin test -b /dev/ram0 </dev/null",
                            "docker inspect devices-reader-1 | jq -e '.[0].HostConfig.DeviceRequests[0].DeviceIDs == [\"1\"]'",
                            devices + " down -t 1")
        with subtest("E54 - default client socket ownership and conflict recovery"):
            machine.succeed("test ! -v DOCKER_HOST && test ! -v DOCKER_CONTEXT",
                            "test /var/run/docker.sock -ef /run/nucleus/docker.sock",
                            "test $(stat -Lc %a /var/run/docker.sock) = 600",
                            "docker compose ls", "DOCKER_HOST=unix:///run/nucleus/docker.sock docker version",
                            "systemctl stop nucleusd", "test ! -L /run/docker.sock")
            for fixture in [
                "echo occupied >/run/docker.sock",
                "ln -s /run/foreign.sock /run/docker.sock",
                "${pkgs.python3}/bin/python3 -c 'import socket; socket.socket(socket.AF_UNIX).bind(\"/run/docker.sock\")'",
            ]:
                machine.succeed(fixture, "stat /run/docker.sock -c '%d:%i:%F:%N' >/tmp/before")
                machine.fail("systemctl start nucleusd")
                machine.succeed("systemctl stop nucleusd", "stat /run/docker.sock -c '%d:%i:%F:%N' | cmp - /tmp/before",
                                "unlink /run/docker.sock", "systemctl reset-failed")
            machine.succeed("systemctl start nucleusd")
            machine.wait_until_succeeds("docker version", timeout=30)
    finally:
        print(machine.succeed("journalctl -u nucleusd -u containerd -u nucleus-buildkit -n 90 --no-pager"))
    # This guest has no disk image. Stop the services and flush the engine
    # filesystems explicitly. A guest-wide sync also flushes the builder's
    # shared virtiofs mounts and can wait on unrelated host writeback.
    machine.succeed("systemctl stop nucleusd.service nucleus-buildkit.service",
                    "sync -f /var/lib/nucleusd", "sync -f /var/lib/containerd")
    machine.crash()
  '';
}
