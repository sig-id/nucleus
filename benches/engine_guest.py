"""One untimed setup or one measured round. For disposable benchmark guests only."""

from http.client import HTTPConnection
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time


client, *pg_args, engine, action = sys.argv[1:]
image = "engine-pg:latest" if pg_args else "engine-bench:latest"
compose = ("compose", "-p", "bench", "-f", "/tmp/compose.json")
clock = time.perf_counter_ns


def call(*args):
    p = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                       timeout=45)
    if p.returncode:
        raise RuntimeError(f"{args}: {p.returncode} {p.stdout} {p.stderr}")
    return p.stdout.strip()


def docker(*args):
    return call(client, *args)


def elapsed(start):
    return (clock() - start) / 1e6


def initialize():
    Path("/tmp/compose.json").write_text(json.dumps({"services": {
        "web": {"image": image, "command": ["httpd", "-f", "-p", "80", "-h", "/www"],
                "ports": ["127.0.0.1:18080:80"], "stop_signal": "SIGKILL"},
        "worker": {"image": image, "command": ["sleep", "600"], "stop_signal": "SIGKILL"},
    }}))
    return {
        "kernel": platform.release(),
        "cpus": os.cpu_count(),
        "client": docker("--version"),
        "compose": docker("compose", "version"),
        "server": docker("version", "--format", "{{.Server.Version}}"),
        "runtime": docker("info", "--format", "{{.DefaultRuntime}}"),
        "image": docker("image", "inspect", "-f", "{{.Id}}", image),
        "layers": json.loads(docker("image", "inspect", "-f", "{{json .RootFS.Layers}}", image)),
    }


def get_page():
    connection = HTTPConnection("127.0.0.1", 18080, timeout=2)
    try:
        connection.request("GET", "/")
        response = connection.getresponse()
        if response.status != 200 or response.read() != b"ready":
            raise RuntimeError("unexpected HTTP response")
    finally:
        connection.close()


def measure():
    if docker("ps", "-aq"):
        raise RuntimeError("benchmark requires an empty, disposable engine")
    result = {}
    # No running workloads. Restart both the engine and its containerd.
    units = (["docker.service", "docker.socket"] if engine == "docker"
             else ["nucleusd.service", "containerd.service"])
    call("systemctl", "stop", *units)
    # Repeated intentional starts hit the service's restart rate limit.
    # Reset the counters outside the measurement in both disposable VMs.
    call("systemctl", "reset-failed", *units)
    start = clock()
    call("systemctl", "start", units[0])
    while True:
        try:
            docker("version", "--format", "{{.Server.Version}}")
            break
        except RuntimeError:
            if elapsed(start) > 10_000:
                raise
            time.sleep(.01)
    result["daemon_ms"] = elapsed(start)
    time.sleep(.25)

    start = clock()
    ident = docker("run", "-d", "--network", "none", image, "sleep", "600")
    result["run_detached_ms"] = elapsed(start)
    try:
        start = clock()
        docker("exec", ident, "true")
        result["exec_ms"] = elapsed(start)
        result.update(json.loads(docker("exec", ident, "measure-runtime")))
    finally:
        docker("rm", "-f", ident)

    start = clock()
    docker("run", "--rm", "--network", "none", image, "true")
    result["run_rm_ms"] = elapsed(start)

    try:
        start = clock()
        docker(*compose, "up", "--pull", "never", "--wait", "--wait-timeout", "30")
        while True:
            try:
                get_page()
                break
            except OSError:
                if elapsed(start) > 30_000:
                    raise
                time.sleep(.005)
        result["compose_ready_ms"] = elapsed(start)
        for _ in range(20):
            get_page()
        requests = 300
        start = clock()
        for _ in range(requests):
            get_page()
        result["http_rps"] = requests * 1e9 / (clock() - start)
    finally:
        docker(*compose, "down", "-t", "1")

    # Measure warm lifecycle calls independently after the original workloads.
    start = clock()
    ident = docker("create", "--network", "none", image, "sleep", "600")
    result["create_ms"] = elapsed(start)
    try:
        start = clock()
        docker("start", ident)
        result["start_ms"] = elapsed(start)
        if docker("inspect", "-f", "{{.State.Running}}", ident) != "true":
            raise RuntimeError("start did not produce a running container")
    finally:
        start = clock()
        docker("rm", "-f", ident)
        result["remove_force_ms"] = elapsed(start)
    if docker("ps", "-aq"):
        raise RuntimeError("unexpected container after forced removal")

    # Include networking setup and teardown in a second short job.
    start = clock()
    docker("run", "--rm", image, "true")
    result["run_rm_bridge_ms"] = elapsed(start)
    return result


if pg_args:
    from engine_pg import Postgres

    pg = Postgres(call, docker, image, *pg_args)
    if action in ("info", "local-info", "tcp-info"):
        result = initialize()
        result["postgres"] = pg.prepare(local=action != "info", tcp_only=action == "tcp-info")
    elif action in ("local", "tcp"):
        result = pg.measure_local(int(os.environ["BENCH_ROUND"]), tcp_only=action == "tcp")
    elif action.startswith("steady-"):
        result = pg.steady(engine, action.removeprefix("steady-"))
    elif action == "startup":
        from engine_startup import profile
        result = profile(pg, engine, int(os.environ["BENCH_ROUND"]))
    else:
        result = pg.measure(int(os.environ["BENCH_ROUND"]), idle=action == "idle")
else:
    result = initialize() if action == "info" else measure()
print(json.dumps(result))
