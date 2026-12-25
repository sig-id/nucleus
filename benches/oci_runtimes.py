#!/usr/bin/env python3
"""Compare OCI runtimes on one bundle, called the way containerd's shim does.

    benches/oci_runtimes.py --rootfs DIR --seccomp docker-default.json \\
        runc=/usr/bin/runc nucleus=/usr/bin/nucleus \\
        hardened="/usr/bin/nucleus --hardened"

The first runtime is the baseline and has to understand `spec`, as runc does.
DIR needs a busybox. Runtimes take turns in random order within a round, so
that load on the machine hits all of them alike. `ms` is the median, followed by
the quartiles; `ratio` is the median of the per-round ratios to the baseline.
CPU time counts everything the runtime and the container's processes used.
"""

import argparse, ctypes, json, os, random, shlex, shutil, statistics, subprocess, sys, tempfile, threading, time

DEVNULL = subprocess.DEVNULL


class Runtime:
    def __init__(self, name, command, work, config, rootfs):
        self.name, self.command = name, shlex.split(command)
        self.root = os.path.join(work, name, "state")
        self.config, self.rootfs, self.work = config, rootfs, os.path.join(work, name)
        self.count = 0
        os.makedirs(self.root)

    def call(self, *args, **kwargs):
        process = subprocess.Popen([*self.command, "--root", self.root, *args], stdin=DEVNULL, **kwargs)
        _, status, usage = os.wait4(process.pid, 0)
        process.returncode = os.waitstatus_to_exitcode(status)
        if process.returncode:
            sys.exit(f"{self.name} {args[0]} failed with {process.returncode}")
        return usage

    def create(self, args):
        """Create and start a container; its stdout is the returned pipe."""
        self.count += 1
        name = f"bench-{self.name}-{os.getpid()}-{self.count}"
        bundle = os.path.join(self.work, name)
        os.mkdir(bundle)
        config = json.loads(json.dumps(self.config))
        config["process"]["args"] = args
        config["root"]["path"] = self.rootfs
        if config["linux"].get("cgroupsPath"):
            config["linux"]["cgroupsPath"] += "/" + name
        with open(os.path.join(bundle, "config.json"), "w") as file:
            json.dump(config, file)
        out, stdout = os.pipe()
        pid_file = os.path.join(bundle, "pid")
        begin = time.perf_counter()
        usages = [self.call("create", "--bundle", bundle, "--pid-file", pid_file, name, stdout=stdout)]
        os.close(stdout)
        # A shim reaps init whenever it exits, possibly while `start` still runs.
        pid, init = int(open(pid_file).read()), []
        reaper = threading.Thread(target=lambda: init.append(os.wait4(pid, 0)[2]))
        reaper.start()
        usages.append(self.call("start", name))
        return name, bundle, out, begin, usages, (reaper, init)

    def finish(self, name, bundle, out, usages, waiting):
        """Wait until init is gone and delete the container."""
        while os.read(out, 65536):
            pass
        os.close(out)
        reaper, init = waiting
        reaper.join()
        usages.extend(init)
        usages.append(self.call("delete", name))
        shutil.rmtree(bundle)


def cpu(usages):
    return sum(u.ru_utime + u.ru_stime for u in usages) * 1000


def lifecycle(runtime):
    begin = time.perf_counter()
    name, bundle, out, created, usages, waiting = runtime.create(["/bin/busybox", "echo", "up"])
    os.read(out, 1)
    started = time.perf_counter()
    runtime.finish(name, bundle, out, usages, waiting)
    return {
        "create to first output": (started - created) * 1000,
        "create, run, delete": (time.perf_counter() - begin) * 1000,
        "create, run, delete: CPU": cpu(usages),
    }


# CPU time of one process doing a single thing often enough to dominate setup.
WORKLOADS = {
    "2M small reads and writes: CPU": "dd if=/dev/zero of=/dev/null bs=1 count=1000000 2>/dev/null",
    "20k file opens: CPU": "for i in $(seq 20000); do : < /etc/passwd; done",
    "1000 processes: CPU": "i=0; while [ $i -lt 1000 ]; do /bin/busybox true; i=$((i+1)); done",
}


def workload(script):
    def run(runtime):
        name, bundle, out, _, usages, waiting = runtime.create(["/bin/busybox", "sh", "-c", script])
        inside = []
        runtime.finish(name, bundle, out, inside, waiting)
        return cpu(inside[:1])

    return run


def compare(runtimes, rounds, measure):
    results = {r.name: [] for r in runtimes}
    for i in range(rounds + 1):
        for runtime in random.sample(runtimes, len(runtimes)):
            result = measure(runtime)
            if i:  # The first round only warms caches.
                results[runtime.name].append(result)
    return results


def report(title, results):
    print(f"\n{title}\n  {'':12}{'median':>9}  {'quartiles':>17}  {'ratio':>6}")
    baseline = next(iter(results.values()))
    for name, values in results.items():
        low, middle, high = statistics.quantiles(values, n=4)
        ratio = statistics.median(v / b for v, b in zip(values, baseline))
        print(f"  {name:12}{middle:9.2f}  {low:8.2f}-{high:<8.2f}  {ratio:6.2f}")


def main():
    sys.stdout.reconfigure(line_buffering=True)
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("runtimes", nargs="+", metavar="NAME=COMMAND")
    parser.add_argument("--rootfs", required=True)
    parser.add_argument("--seccomp", help="profile for all containers, as linux.seccomp in config.json")
    parser.add_argument("--rounds", type=int, default=60)
    parser.add_argument("--workload-rounds", type=int, default=8)
    options = parser.parse_args()

    # Orphaned container processes come to us, as they do to a shim.
    ctypes.CDLL(None).prctl(36, 1, 0, 0, 0)
    work = tempfile.mkdtemp(prefix="oci-bench-")
    commands = [pair.split("=", 1) for pair in options.runtimes]
    rootless = ["--rootless"] if os.geteuid() else []
    subprocess.run([*shlex.split(commands[0][1]), "spec", *rootless], cwd=work, check=True)
    config = json.load(open(os.path.join(work, "config.json")))
    config["process"]["terminal"] = False
    config["root"]["readonly"] = False
    if options.seccomp:
        config["linux"]["seccomp"] = json.load(open(options.seccomp))
    if not rootless:
        config["linux"]["cgroupsPath"] = "/oci-bench"
        config["linux"]["resources"] = {
            **config["linux"].get("resources", {}),
            "memory": {"limit": 512 << 20}, "pids": {"limit": 4096}, "cpu": {"shares": 1024},
        }
    runtimes = [Runtime(n, c, work, config, os.path.abspath(options.rootfs)) for n, c in commands]

    print(f"load before: {os.getloadavg()[0]:.0f} on {os.cpu_count()} CPUs")
    results = compare(runtimes, options.rounds, lifecycle)
    for key in next(iter(results.values()))[0]:
        report(f"{key} (ms)", {n: [r[key] for r in v] for n, v in results.items()})
    for title, script in WORKLOADS.items():
        report(f"{title} (ms)", compare(runtimes, options.workload_rounds, workload(script)))
    print(f"\nload after: {os.getloadavg()[0]:.0f}")
    shutil.rmtree(work)


main()
