#!/usr/bin/env python3
"""Run Docker and nucleusd in matched disposable KVM guests.

    python3 benches/engine.py --rounds 16 --output /tmp/engine.json
    python3 benches/engine.py --pgbench --rounds 6 --output /tmp/pg.json
    python3 benches/engine.py --pg-local --rounds 8 --output /tmp/pg-local.json
    python3 benches/engine.py --pg-tcp --rounds 8 --output /tmp/pg-tcp.json
    python3 benches/engine.py --pg-startup --rounds 12 --output /tmp/pg-startup.json

Use --baseline /nix/store/...-nucleusd-... for a third, previous build.
With --pg-startup or --pg-tcp this replaces the Docker control.
Requires Nix with flakes and local KVM access. The driver and image are
cacheable. The measurements are made anew on each run.
"""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
from statistics import median, quantiles
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
METRICS = ("daemon_ms", "run_detached_ms", "run_rm_ms", "exec_ms",
           "compose_ready_ms", "sha256_ms", "syscalls_ms", "http_rps")
LIFECYCLE = ("create_ms", "start_ms", "remove_force_ms", "run_rm_bridge_ms")
PG_SERVICE = ("pg_ready_ms", "pg_exec_ms", "pg_stop_ms", "pg_remove_ms")
POSTGRES = PG_SERVICE + ("read_tps", "read_ms", "direct_tps", "direct_ms", "mixed_tps", "mixed_ms")
LOCAL_METRICS = tuple(f"{mode}_{metric}" for mode in ("read", "mixed") for metric in ("tps", "ms", "cpu_us"))
LOCAL = tuple(f"{path}_{key}" for path in ("tcp", "socket") for key in LOCAL_METRICS)
STARTUP = tuple(f"{network}_{phase}_ms" for network in ("published", "bridge", "host")
                for phase in ("exec", "sql", "ready", "detach"))


def report(samples, reference, candidate="nucleus"):
    labels = {"docker": "Docker", "nucleus": "Nucleus", "previous": "Previous",
              "tcp": "Compose TCP", "socket": "Unix socket"}
    if "docker_nucleus" in samples[0]:
        labels.update(docker="Docker/runc", docker_nucleus="Docker/Nucleus", nucleus="nucleusd/Nucleus")
    print(f"{labels[candidate]} vs {labels[reference]}")
    print(f"{'metric':<21} {'Reference median [Q1, Q3]':>30} {'Candidate median [Q1, Q3]':>30}"
          f"{'paired ratio [Q1, Q3]':>25}  Candidate wins")
    # Earlier runs and single-guest comparisons cover subsets of the metrics.
    metrics = LOCAL_METRICS if candidate == "socket" else METRICS + LIFECYCLE + POSTGRES + STARTUP + LOCAL
    keys = [key for key in metrics if key in samples[0][candidate]]
    if "pg_remove_ms" in keys:
        keys.append("pg_cleanup_ms")

    def value(observation, key):
        if key == "pg_cleanup_ms":
            return observation["pg_stop_ms"] + observation["pg_remove_ms"]
        return observation[key]

    for key in keys:
        summaries = []
        pairs = [(value(sample[reference], key), value(sample[candidate], key)) for sample in samples]
        for values in zip(*pairs):
            low, mid, high = quantiles(values, n=4, method="inclusive")
            decimals = 3 if key.endswith(("read_ms", "direct_ms", "mixed_ms")) else 1
            summaries.append(f"{mid:.{decimals}f} [{low:.{decimals}f}, {high:.{decimals}f}]")
        ratios = [n / d for d, n in pairs]
        low, mid, high = quantiles(ratios, n=4, method="inclusive")
        wins = sum(r > 1 if key.endswith(("_rps", "_tps")) else r < 1 for r in ratios)
        print(f"{key:<21} {summaries[0]:>30} {summaries[1]:>30}  "
              f"{mid:7.3f} [{low:.3f}, {high:.3f}]  {wins}/{len(pairs)}")


def collect(driver, rounds, metrics):
    # Validate the in-container work independently before timing.
    expected = None
    if "sha256_ms" in metrics:
        digest = hashlib.sha256()
        block = bytes(1024 * 1024)
        for _ in range(512):
            digest.update(block)
        expected = digest.hexdigest()
    metadata = None
    samples = {i: {} for i in range(-2, rounds)}
    with tempfile.TemporaryDirectory(prefix="nucleus-bench-") as work:
        # The NixOS driver prefers XDG_RUNTIME_DIR for virtual switch sockets.
        env = dict(os.environ, TMPDIR=work, XDG_RUNTIME_DIR=work, BENCH_ROUNDS=str(rounds))
        with subprocess.Popen([driver / "bin/nixos-test-driver"], cwd=work, env=env,
                              stdout=subprocess.PIPE, text=True) as process:
            for line in process.stdout:
                if line.startswith("BENCH_META "):
                    metadata = json.loads(line.split(" ", 1)[1])
                if line.startswith("BENCH_RUN "):
                    i, engine, sample = json.loads(line.split(" ", 1)[1])
                    if expected is not None and sample.pop("digest") != expected:
                        raise ValueError("incorrect SHA-256 result")
                    if any(not math.isfinite(sample[k]) or sample[k] <= 0 for k in metrics):
                        raise ValueError(f"invalid measurement {sample}")
                    if engine in samples[i]:
                        raise ValueError(f"duplicate observation {engine} {i}")
                    samples[i][engine] = sample
                    if "published_exec_ms" in sample:
                        detail = f"{sample['published_exec_ms']:.1f} ms to postgres exec"
                    elif "socket_mixed_tps" in sample:
                        detail = (f"TCP {sample['tcp_read_tps']:.0f}/{sample['tcp_mixed_tps']:.0f}, "
                                  f"socket {sample['socket_read_tps']:.0f}/{sample['socket_mixed_tps']:.0f} read/mixed TPS")
                    elif "tcp_read_tps" in sample:
                        detail = (f"{sample['tcp_read_tps']:.0f}/{sample['tcp_mixed_tps']:.0f} read/mixed TPS, "
                                  f"{sample['tcp_read_cpu_us']:.2f}/{sample['tcp_mixed_cpu_us']:.2f} us CPU")
                        if "tcp_app_conntrack" in sample:
                            detail += f", conntrack {sample['tcp_app_conntrack']}/{sample['tcp_db_conntrack']}"
                    elif "mixed_tps" in sample:
                        detail = f"{sample['mixed_tps']:.1f} mixed TPS"
                    elif "pg_stop_ms" in sample:
                        detail = f"{sample['pg_stop_ms']:.1f} ms stop"
                    else:
                        detail = f"{sample['run_detached_ms']:.1f} ms detached"
                    print(f"round {i:2} {engine:8} {detail}", flush=True)
            if process.wait():
                raise SystemExit(f"VM driver exited with {process.returncode}")
    if not metadata or any(set(pair) != set(metadata) for pair in samples.values()):
        raise SystemExit("Incomplete benchmark output")
    return {
        "driver": driver.name,
        "cpu": next(line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                    if line.startswith("model name")),
        "affinity": sorted(os.sched_getaffinity(0)),
        "guests": metadata,
        "warmups": [samples[-2], samples[-1]],
        "rounds": [samples[i] for i in range(rounds)],
    }


def hook_timings(trace):
    """Only for nucleusd. Exclude the long-lived logger and CLI wrappers."""
    create, start = [p["begin"] for p in trace if p["name"] == "nucleus"]
    hook, = [p for p in trace if p["name"] == ".nerdctl-wrapped"
             and create < p["begin"] < p.get("end", float("inf")) < start]
    children = [p for p in trace if hook["begin"] < p["begin"] < hook["end"]]
    commands = [p for p in children if p["name"] in ("iptables", "iptables-legacy", "iptables-nft")]
    restores = [p for p in children if p["name"] == "iptables-restore"]
    result = {"hook_ms": hook["end"] - hook["begin"],
              "iptables_calls": len(commands), "restore_calls": len(restores)}
    # A fresh ID only needs ADD. Older builds also run the reverse DEL
    # chain. Nested host-local and iptables processes are inside these spans.
    chain = ["bridge", "portmap", "firewall", "tuning"]
    plugins = [p for p in children if p["name"] in chain]
    if plugins:
        names = [p["name"] for p in plugins]
        forward = [name for name in chain if name in names]
        if not {"bridge", "firewall"}.issubset(forward) or names not in (forward, forward[::-1] + forward):
            raise ValueError(f"unexpected CNI execution order: {plugins}")
        n = len(forward)
        result["delete_ms"] = plugins[n - 1]["end"] - plugins[0]["begin"] if len(names) > n else 0
        result["add_ms"] = plugins[-1]["end"] - plugins[-n]["begin"]
        for plugin in plugins[-n:]:
            result[f"add_{plugin['name']}_ms"] = plugin["end"] - plugin["begin"]
            result[f"{plugin['name']}_calls"] = sum(
                plugin["begin"] < p["begin"] < plugin["end"] for p in commands + restores)
    return result


def report_hooks(samples, engine):
    print(f"{engine} createRuntime hook, median [Q1, Q3]")
    for network in ("host", "bridge", "published"):
        spans = [hook_timings(s[engine][f"{network}_trace"]) for s in samples]
        if any(("add_ms" in span) != (network != "host") for span in spans):
            raise ValueError(f"incomplete CNI trace for {engine} {network}")
        for key in spans[0]:
            low, mid, high = quantiles((s[key] for s in spans), n=4, method="inclusive")
            print(f"{network:<12}{key:<17}{mid:7.1f} [{low:.1f}, {high:.1f}]")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rounds", type=int, help="measured rounds (default 16, 18 with --baseline, 6 for pgbench)")
    workload = parser.add_mutually_exclusive_group()
    workload.add_argument("--pgbench", action="store_true", help="benchmark a PostgreSQL 18 service")
    workload.add_argument("--pg-tcp", action="store_true",
                          help="benchmark Compose TCP without an overlay, optionally pairing builds in one guest")
    parser.add_argument("--single-vcpu", action="store_true",
                        help="control for cross-vCPU scheduling in a --pg-tcp --baseline comparison")
    parser.add_argument("--steady", action="store_true",
                        help="alternate one-second pgbench intervals on two persistent bridges (--pg-tcp --baseline)")
    workload.add_argument("--pg-local", action="store_true",
                          help="compare Compose TCP and Unix socket pgbench clients (default 8 rounds)")
    workload.add_argument("--pg-startup", action="store_true",
                          help="compare PostgreSQL startup across runtimes and network modes (default 12 rounds)")
    workload.add_argument("--pg-pairs", action="store_true",
                          help="alternate idle PostgreSQL service timings in one VM (requires --baseline)")
    parser.add_argument("--output", type=Path)
    baseline = parser.add_mutually_exclusive_group()
    baseline.add_argument("--baseline", type=Path, help="previous nucleusd package in the Nix store")
    baseline.add_argument("--cni-baseline", type=Path,
                          help="alternate CNI packages in one running guest (requires --pg-startup)")
    parser.add_argument("--report", type=Path, nargs="+",
                        help="summarize one run or pool rounds from matching repeat runs")
    args = parser.parse_args()
    if args.report:
        results = json.loads(args.report[0].read_text())
        for path in args.report[1:]:
            repeat = json.loads(path.read_text())
            for key in ("driver", "cpu", "affinity", "guests", "metric"):
                if repeat.get(key) != results.get(key):
                    parser.error(f"{path} has a different {key}")
            results["rounds"].extend(repeat["rounds"])
    else:
        if args.pg_pairs and not args.baseline:
            parser.error("--pg-pairs requires --baseline")
        if args.single_vcpu and not (args.pg_tcp and args.baseline):
            parser.error("--single-vcpu requires --pg-tcp and --baseline")
        if args.steady and not (args.pg_tcp and args.baseline):
            parser.error("--steady requires --pg-tcp and --baseline")
        if args.pg_local and args.baseline:
            parser.error("--pg-local compares transports on Docker and Nucleus without --baseline")
        if args.cni_baseline and not args.pg_startup:
            parser.error("--cni-baseline requires --pg-startup")
        paired = args.pg_pairs or (args.pg_tcp and args.baseline is not None)
        cycle = 6 if args.pg_startup or (args.baseline and not paired) else 2
        if args.pg_local:
            cycle = 4
        if args.rounds is None:
            args.rounds = 18 if args.baseline else 16
            if args.pg_startup:
                args.rounds = 12
            elif args.pgbench:
                args.rounds = 6
            elif args.pg_local or args.pg_tcp:
                args.rounds = 8
        if args.rounds < cycle or args.rounds % cycle:
            parser.error(f"use a positive multiple of {cycle} rounds to balance engine order")
        build = ["nix", "build", "--no-link", "--print-out-paths"]
        env = os.environ.copy()
        if args.baseline or args.cni_baseline:
            path = (args.baseline or args.cni_baseline).resolve()
            tools = ("bridge", "host-local", "portmap", "firewall") if args.cni_baseline else ("nucleusd",)
            if path.parent != Path("/nix/store") or not all((path / "bin" / t).is_file() for t in tools):
                parser.error("expected a Nix store package containing " + ", ".join(tools))
            env["BENCH_BASELINE"] = str(path)
            env["BENCH_CNI"] = "1" if args.cni_baseline else "0"
            env["BENCH_POSTGRES"] = "1" if args.pgbench or paired or args.pg_startup else "0"
            env["BENCH_TCP"] = "1" if args.pg_tcp else "0"
            env["BENCH_SINGLE_CPU"] = "1" if args.single_vcpu else "0"
            env["BENCH_STEADY"] = "1" if args.steady else "0"
            env["BENCH_STARTUP"] = "1" if args.pg_startup else "0"
            env["BENCH_PAIRS"] = "1" if paired else "0"
            build += ["--impure", "--expr", """
                let
                  flake = builtins.getFlake ("git+file://" + toString ./.);
                  system = builtins.currentSystem;
                  pkgs = flake.inputs.nixpkgs.legacyPackages.${system};
                  old = builtins.storePath (builtins.getEnv "BENCH_BASELINE");
                  cni = builtins.getEnv "BENCH_CNI" == "1";
                in import (flake.outPath + "/nix/tests/engine-benchmark.nix") {
                  inherit pkgs;
                  engine = flake.packages.${system}.nucleusd;
                  postgres = builtins.getEnv "BENCH_POSTGRES" == "1";
                  tcpPg = builtins.getEnv "BENCH_TCP" == "1";
                  singleCpu = builtins.getEnv "BENCH_SINGLE_CPU" == "1";
                  steady = builtins.getEnv "BENCH_STEADY" == "1";
                  startup = builtins.getEnv "BENCH_STARTUP" == "1";
                  pairs = builtins.getEnv "BENCH_PAIRS" == "1";
                  cniBaseline = if cni then old else null;
                  baseline = if cni then null else pkgs.runCommand "bench-baseline" {} "ln -s ${old} $out";
                }
            """]
        elif args.pg_startup:
            build.append(".#engine-pg-startup")
        elif args.pg_local:
            build.append(".#engine-pg-local")
        elif args.pg_tcp:
            build.append(".#engine-pg-tcp")
        else:
            build.append(".#engine-pgbench" if args.pgbench else ".#engine-benchmark")
        driver = subprocess.check_output(build, text=True, cwd=ROOT, env=env).strip()
        metrics = METRICS + LIFECYCLE
        if args.pg_pairs:
            metrics = PG_SERVICE
        elif args.pgbench:
            metrics = POSTGRES
        elif args.pg_startup:
            metrics = STARTUP
        elif args.pg_local:
            metrics = LOCAL
        elif args.pg_tcp:
            metrics = tuple(f"tcp_{key}" for key in LOCAL_METRICS)
        results = collect(Path(driver), args.rounds, metrics)
        if args.output:
            args.output.write_text(json.dumps(results, indent=2) + "\n")
    samples = results["rounds"]
    if "metric" in results:  # Single-metric runs stored scalar measurements.
        samples = [{name: {results["metric"]: value} for name, value in row.items()}
                   for row in samples]
    if "socket_read_tps" in samples[0].get("nucleus", {}):
        for engine in ("nucleus", "docker"):
            print(engine)
            rows = [{path: {key: sample[engine][f"{path}_{key}"] for key in LOCAL_METRICS}
                     for path in ("tcp", "socket")} for sample in samples]
            report(rows, "tcp", "socket")
    for engine in ("nucleus", "previous"):
        if "published_trace" in samples[0].get(engine, {}):
            report_hooks(samples, engine)
    if "docker_nucleus" in samples[0]:
        report(samples, "docker", "docker_nucleus")
    if "tcp_app_conntrack" in samples[0].get("nucleus", {}):
        print("Median connection-tracking entries after pgbench (app / server)")
        for name in results["guests"]:
            counts = [median(row[name][f"tcp_{role}_conntrack"] for row in samples) for role in ("app", "db")]
            print(f"{name:<10} {counts[0]:g} / {counts[1]:g}")
    for reference in ("docker", "docker_nucleus", "previous"):
        if reference in samples[0]:
            report(samples, reference)


if __name__ == "__main__":
    main()
