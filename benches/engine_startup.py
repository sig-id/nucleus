"""Trace only process lifetimes during startup in the disposable benchmark VM."""

import itertools
import json
from pathlib import Path
import re
import tempfile
import time


def clock():
    return time.monotonic_ns() / 1e6


def timeline(trace, before, binary):
    # Match by PID, since the logger and the OCI hook can run concurrently.
    running = {}
    rows = []
    for line in trace.splitlines():
        event = re.search(r" (\d+\.\d+): sched_process_(exec|exit): (.*) pid=(\d+) ", line)
        if not event:
            continue
        stamp, kind, detail, pid = event.groups()
        offset = float(stamp) * 1000 - before
        if offset < 0:
            continue
        if pid in running:
            running.pop(pid)["end"] = offset
        if kind == "exec":
            name = detail.removeprefix("filename=")
            if name == binary or Path(name).name in {
                    "docker", "nucleus", "runc", "containerd-shim-runc-v2", "nerdctl",
                    ".nerdctl-wrapped", "bridge", "host-local", "portmap", "firewall",
                    "tuning", "iptables", "iptables-restore", "iptables-legacy", "iptables-nft", "psql"}:
                row = {"name": Path(name).name, "begin": offset}
                rows.append(row)
                running[pid] = row
    return rows


def profile(pg, engine, index):
    runtime = "runc" if engine == "docker" else "nucleus"
    tracing = Path("/sys/kernel/tracing")
    if not (tracing / "instances").is_dir():
        pg.call("mount", "-t", "tracefs", "tracefs", str(tracing))
    instance = tracing / "instances/pg-startup"
    instance.mkdir()
    result = {}
    try:
        switch = instance / "tracing_on"
        switch.write_text("0")
        (instance / "trace_clock").write_text("mono")
        for event in ("exec", "exit"):
            (instance / f"events/sched/sched_process_{event}/enable").write_text("1")
        orders = list(itertools.permutations(("published", "bridge", "host")))
        for network in orders[index % len(orders)]:
            with tempfile.TemporaryDirectory(dir=pg.root) as work:
                data = Path(work) / "data"
                pg.call("cp", "-a", str(pg.seed), str(data))
                options = ["--runtime", runtime]
                if network == "published":
                    options += ["-p", "127.0.0.1:15432:5432"]
                    endpoint = pg.endpoint
                else:
                    options += ["--network", network]
                    endpoint = ("-h", str(data), *pg.database)
                (instance / "trace").write_text("\n")
                switch.write_text("1")
                try:
                    before = clock()
                    ident = pg.launch(data, options, "127.0.0.1" if network == "host" else "*")
                    detached = clock()
                    attempts = pg.wait_sql(ident, endpoint)
                    ready = clock()
                finally:
                    switch.write_text("0")
                rows = timeline((instance / "trace").read_text(), before, pg.binaries + "/postgres")
                config = json.loads(pg.docker("inspect", ident))[0]["HostConfig"]
                if config["Runtime"] != runtime:
                    raise ValueError(f"wrong runtime: {config['Runtime']}")
                pg.stop(ident)
                processes = [r for r in rows if r["name"] == "postgres"]
                if len(processes) != 1 or processes[0]["begin"] >= ready - before:
                    raise ValueError(f"invalid PostgreSQL trace: {rows}")
                launched = processes[0]["begin"]
                result.update({
                    f"{network}_exec_ms": launched,
                    f"{network}_sql_ms": ready - before - launched,
                    f"{network}_ready_ms": ready - before,
                    f"{network}_detach_ms": detached - before,
                    f"{network}_attempts": attempts,
                    f"{network}_trace": rows,
                })
    finally:
        instance.rmdir()
    return result
