# Build only the driver. Each invocation runs fresh, uncached VMs.
{ pkgs, engine, baseline ? null, postgres ? false, pairs ? false, startup ? false, cniBaseline ? null,
  localPg ? false, tcpPg ? false, singleCpu ? false, steady ? false }:
assert steady -> tcpPg && pairs;
assert singleCpu -> tcpPg && pairs;
assert tcpPg -> postgres && !startup && !localPg;
assert localPg -> postgres && !startup && !pairs && baseline == null;
assert pairs -> postgres && baseline != null;
assert startup -> postgres && !pairs;
assert cniBaseline != null -> startup && baseline == null;
let
  prepare = if tcpPg then "tcp-info" else if localPg then "local-info" else "info";
  action = if tcpPg then "tcp" else if localPg then "local" else if startup then "startup"
           else if pairs then "idle" else "run";
  workload = pkgs.writeScriptBin "measure-runtime" ''
    #!${pkgs.python3}/bin/python3
    ${builtins.readFile ../../benches/engine_runtime.py}
  '';
  image = if postgres then import ./engine-pg-image.nix { inherit pkgs; } else pkgs.dockerTools.buildImage {
    name = "engine-bench";
    tag = "latest";
    copyToRoot = pkgs.buildEnv {
      name = "engine-bench-root";
      paths = [
        pkgs.pkgsStatic.busybox pkgs.dockerTools.fakeNss workload
        (pkgs.writeTextDir "www/index.html" "ready")
      ];
      pathsToLink = [ "/bin" "/etc" "/www" ];
    };
    config.Env = [ "PATH=/bin" ];
  };
  common = {
    environment.systemPackages = [ pkgs.docker-compose ];
    virtualisation = {
      diskImage = null;
      memorySize = 4096;
      cores = if singleCpu then 1 else 2;
      sharedDirectories = pkgs.lib.mkForce {
        nix-store = { source = builtins.storeDir; target = "/nix/.ro-store"; cache = "always"; };
      };
    };
  };
  client = "${pkgs.docker-client}/bin/docker";
  scripts = pkgs.runCommand "engine-guest" {} ''
    mkdir -p $out
    cp ${../../benches/engine_guest.py} $out/engine_guest.py
    cp ${../../benches/engine_pg.py} $out/engine_pg.py
    ${pkgs.lib.optionalString localPg "cp ${../../examples/postgres-local.compose.yaml} $out/postgres-local.compose.yaml"}
    ${pkgs.lib.optionalString startup "cp ${../../benches/engine_startup.py} $out/engine_startup.py"}
  '';
  guest = "${pkgs.python3}/bin/python3 ${scripts}/engine_guest.py ${client}"
    + pkgs.lib.optionalString postgres " ${pkgs.postgresql_18}/bin";
  engineNode = package: {
    imports = [ common ../engine-module.nix ];
    # A previous package may resolve "nucleus" to a different store path.
    systemd.services.nucleusd.serviceConfig = pkgs.lib.optionalAttrs startup {
      ExecStart = pkgs.lib.mkForce "${package}/bin/nucleusd --runtime ${engine.runtime}/bin/nucleus";
    };
    services.nucleusd = {
      enable = true;
      inherit package;
      dockerSocket = true;
    };
  };
in
(pkgs.testers.runNixOSTest {
  name = if postgres then "nucleus-engine-pgbench" else "nucleus-engine-benchmark";
  globalTimeout = 1800;
  nodes = {
    candidate = engineNode engine;
  } // pkgs.lib.optionalAttrs (!pairs && cniBaseline == null) {
    control = {
      imports = [ common ];
      virtualisation.docker.enable = true;
      virtualisation.docker.daemon.settings = pkgs.lib.optionalAttrs (startup && baseline == null) {
        runtimes.nucleus.path = "${engine.runtime}/bin/nucleus";
      };
    };
  } // pkgs.lib.optionalAttrs (baseline != null && !pairs) {
    previous = engineNode baseline;
  };
  testScript = if cniBaseline != null then ''
    import json
    import os

    vm = candidate
    vm.wait_for_unit("nucleusd.service")
    vm.wait_until_succeeds("${client} info >/dev/null", timeout=60)
    clock = "/sys/devices/system/clocksource/clocksource0/current_clocksource"
    vm.succeed("echo kvm-clock > " + clock, "grep -qx kvm-clock " + clock,
               "${client} load -i ${image}")
    info = json.loads(vm.succeed("${guest} nucleus info", timeout=120))
    info["workload"] = "PostgreSQL startup, same engine, alternating CNI plugins"
    info["package"] = vm.succeed("readlink -f /proc/$(systemctl show nucleusd -p MainPID --value)/exe").strip()
    info["runtime_path"] = "${engine.runtime}/bin/nucleus"
    old, new = "${cniBaseline}/bin", "${engine.cni}/bin"
    assert old != new
    metadata = {"previous": dict(info, cni=old), "nucleus": dict(info, cni=new)}
    print("BENCH_META " + json.dumps(metadata), flush=True)
    # The read-only bind exists only in the guest. Keep the shim, daemon,
    # containerd and DB seed fixed. Each sample removes every container.
    for i in range(-2, int(os.environ.get("BENCH_ROUNDS", "12"))):
        for name in (list(metadata) if i % 2 == 0 else list(reversed(metadata))):
            if name == "previous":
                vm.succeed(f"mount --bind -o ro {old} {new}")
            try:
                sample = vm.succeed(f"BENCH_ROUND={i} ${guest} {name} startup", timeout=120)
                print("BENCH_RUN " + json.dumps([i, name, json.loads(sample)]), flush=True)
            finally:
                if name == "previous":
                    vm.succeed(f"umount {new}")
    vm.crash()
  '' else if pairs then ''
    import json
    import os

    vm = candidate
    vm.wait_for_unit("nucleusd.service")
    vm.wait_until_succeeds("${client} info >/dev/null", timeout=60)
    clock = "/sys/devices/system/clocksource/clocksource0/current_clocksource"
    vm.succeed("echo kvm-clock > " + clock, "grep -qx kvm-clock " + clock,
               "${client} load -i ${image}")
    info = json.loads(vm.succeed("${guest} nucleus ${prepare}", timeout=120))
    info["workload"] = "${if tcpPg then "Compose TCP" else "idle PostgreSQL"}, same guest"
    ${pkgs.lib.optionalString steady ''
      info["workload"] = "persistent TCP bridges, current exec, same guest"
      info["postgres"]["seconds"] = 1
    ''}
    info["runtime_path"] = "${engine.runtime}/bin/nucleus"
    directory = "/run/systemd/system/nucleusd.service.d"
    vm.succeed("mkdir -p " + directory,
               r"printf '[Service]\nExecStart=\nExecStart=/run/bench-engine --runtime ${engine.runtime}/bin/nucleus\n' > " + directory + "/bench.conf",
               "systemctl daemon-reload")
    packages = {"previous": "${baseline}", "nucleus": "${engine}"}
    metadata = {name: dict(info, package=vm.succeed(f"readlink -f {path}/bin/.nucleusd-wrapped").strip())
                for name, path in packages.items()}
    assert metadata["previous"]["package"] != metadata["nucleus"]["package"]
    def switch(name):
        vm.succeed("systemctl stop nucleusd",
                   f"ln -sfn {packages[name]}/bin/nucleusd /run/bench-engine",
                   "systemctl reset-failed nucleusd", "systemctl start nucleusd")
        vm.wait_until_succeeds("${client} info >/dev/null", timeout=60)
        exe = vm.succeed("readlink -f /proc/$(systemctl show nucleusd -p MainPID --value)/exe")
        assert exe.strip() == metadata[name]["package"], exe

    rounds = int(os.environ.get("BENCH_ROUNDS", "18"))
  '' + (if steady then ''
    def step(name, action):
        return json.loads(vm.succeed(f"${guest} {name} steady-{action}", timeout=120))

    # Keep the previous pair alive through the upgrade. Both clients
    # then use the same exec path and alternate after every interval.
    vm.succeed("mount -o remount,size=3g /mnt/engine-pg")
    for name in packages:
        switch(name)
        step(name, "setup")
    print("BENCH_META " + json.dumps(metadata), flush=True)
    committed = dict.fromkeys(packages, 0)
    for i in range(-2, rounds):
        samples = {name: {} for name in packages}
        order = list(packages) if i % 2 == 0 else list(reversed(packages))
        for mode in ("read", "mixed"):
            for name in order:
                samples[name].update(step(name, mode))
        for name in order:
            committed[name] += samples[name]["tcp_mixed_transactions"]
            print("BENCH_RUN " + json.dumps([i, name, samples[name]]), flush=True)
    for name in packages:
        assert step(name, "finish") == committed[name]
    assert not vm.succeed("${client} ps -aq").strip()
    vm.crash()
  '' else ''
    print("BENCH_META " + json.dumps(metadata), flush=True)
    for i in range(-2, rounds):
        for name in (list(packages) if i % 2 == 0 else list(reversed(packages))):
            switch(name)
            sample = vm.succeed(f"BENCH_ROUND={i} ${guest} {name} ${action}", timeout=120)
            print("BENCH_RUN " + json.dumps([i, name, json.loads(sample)]), flush=True)
    vm.crash()
  '') else ''
    import itertools
    import json
    import os

    start_all()
    engines = {"docker": control, "nucleus": candidate}
    ${pkgs.lib.optionalString (baseline != null) ''engines["previous"] = previous''}
    metadata = {}
    for name, vm in engines.items():
        vm.wait_for_unit("docker.service" if name == "docker" else "nucleusd.service")
        vm.wait_until_succeeds("${client} info >/dev/null", timeout=60)
        # The test driver defaults to an emulated ACPI timer.
        clocksource = "/sys/devices/system/clocksource/clocksource0/current_clocksource"
        vm.succeed("echo kvm-clock > " + clocksource, "grep -qx kvm-clock " + clocksource,
                   "${client} load -i ${image}")
        metadata[name] = json.loads(vm.succeed("${guest} " + name + " ${prepare}", timeout=120))
    candidate.fail("command -v dockerd")
    for field in ["kernel", "client", "compose", "layers", "cpus"${pkgs.lib.optionalString postgres '', "postgres"''}]:
        assert all(info[field] == metadata["docker"][field] for info in metadata.values()), metadata
    for name in engines:
        if name != "docker":
            metadata[name]["package"] = engines[name].succeed("readlink -f /proc/$(systemctl show nucleusd -p MainPID --value)/exe").strip()
    ${pkgs.lib.optionalString (startup && baseline == null) ''
      # Run both OCI runtimes on the same Docker daemon and database seed.
      engines["docker_nucleus"] = control
      metadata["docker_nucleus"] = dict(metadata["docker"], runtime="nucleus")
    ''}
    ${pkgs.lib.optionalString startup ''
      for name in engines:
          if name != "docker":
              metadata[name]["runtime_path"] = "${engine.runtime}/bin/nucleus"
    ''}
    print("BENCH_META " + json.dumps(metadata), flush=True)

    rounds = int(os.environ.get("BENCH_ROUNDS", "16"))
    orders = list(itertools.permutations(engines))
    for i in range(-2, rounds):
        for name in orders[i % len(orders)]:
            sample = engines[name].succeed(f"BENCH_ROUND={i} ${guest} {name} ${action}", timeout=120)
            print("BENCH_RUN " + json.dumps([i, name, json.loads(sample)]), flush=True)
    for vm in [control, candidate${pkgs.lib.optionalString (baseline != null) ", previous"}]:
        vm.crash()
  '';
}).driver
