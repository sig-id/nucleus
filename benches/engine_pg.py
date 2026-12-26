"""PostgreSQL workload for the isolated, disposable engine benchmark guests."""

from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import re
import tempfile
import time


def clock_ms():
    return time.monotonic_ns() / 1e6


def guest_cpu_us():
    # Aggregate user, nice, system, irq and softirq across all vCPUs.
    with open("/proc/stat") as stats:
        cpu = stats.readline().split()
    return sum(int(cpu[i]) for i in (1, 2, 3, 6, 7)) * 1e6 / os.sysconf("SC_CLK_TCK")


class Postgres:
    scale = 10
    clients = 8
    threads = 2
    seconds = 5
    database = ("-U", "postgres", "postgres")
    endpoint = ("-h", "127.0.0.1", "-p", "15432", *database)
    user = "1000:1000"

    def __init__(self, call, docker, image, binaries):
        self.call = call
        self.docker = docker
        self.image = image
        self.binaries = binaries
        self.pgbench = binaries + "/pgbench"
        self.psql = binaries + "/psql"
        self.root = Path("/mnt/engine-pg")
        self.seed = self.root / "seed"

    def sql(self, query):
        return self.call(self.psql, "-XAt", "-v", "ON_ERROR_STOP=1", "-c", query, *self.endpoint)

    def start(self, path):
        ident = self.launch(path, ("-p", "127.0.0.1:15432:5432"))
        self.wait_sql(ident, self.endpoint)
        return ident

    def server(self, socket_dir, listen="*"):
        return [self.binaries + "/postgres", "-D", "/data", "-k", socket_dir,
                "-h", listen, "-c", "shared_buffers=256MB", "-c", "jit=off",
                "-c", "fsync=on", "-c", "synchronous_commit=on", "-c", "full_page_writes=on"]

    def launch(self, path, options, listen="*"):
        return self.docker("run", "-d", "--user", self.user, "--stop-signal=SIGINT",
                           *options, "-v", f"{path}:/data", self.image, *self.server("/data", listen))

    def wait_sql(self, ident, endpoint, run=None):
        run = run or self.call
        deadline = time.monotonic() + 15
        attempts = 0
        while True:
            attempts += 1
            try:
                if run(self.psql, "-XAt", "-v", "ON_ERROR_STOP=1", "-c", "select 1", *endpoint) != "1":
                    raise ValueError("unexpected SQL result")
                return attempts
            except RuntimeError:
                if time.monotonic() >= deadline:
                    running = self.docker("inspect", "-f", "{{json .State}}", ident)
                    raise RuntimeError(f"PostgreSQL failed to start: {running} {self.docker('logs', ident)}")
                time.sleep(.01)

    def stop(self, ident):
        before = clock_ms()
        self.docker("stop", "-t", "20", ident)
        stopped = clock_ms()
        if self.docker("inspect", "-f", "{{.State.ExitCode}}", ident) != "0":
            raise RuntimeError("unclean PostgreSQL shutdown")
        before_rm = clock_ms()
        self.docker("rm", ident)
        removed = clock_ms()
        if self.docker("ps", "-aq"):
            raise RuntimeError("unexpected container after removal")
        return {"pg_stop_ms": stopped - before, "pg_remove_ms": removed - before_rm}

    def prepare(self, local=False, tcp_only=False):
        if self.docker("ps", "-aq"):
            raise RuntimeError("benchmark requires an empty engine")
        self.root.mkdir(parents=True)
        self.call("mount", "-t", "tmpfs", "-o", "size=1536m", "tmpfs", str(self.root))
        self.seed.mkdir(mode=0o700)
        self.call("chown", self.user, str(self.seed))
        # The server locates its share and library directories relative to argv[0].
        self.docker("run", "--rm", "--network", "none", "--user", self.user,
                    "-v", f"{self.seed}:/data", self.image, self.binaries + "/initdb", "--no-locale",
                    "-E", "UTF8", "-U", "postgres", "-D", "/data")
        # Only the disposable guest's bridge gateway needs access.
        with (self.seed / "pg_hba.conf").open("a") as rules:
            rules.write("host postgres postgres samenet trust\n")
        ident = self.start(self.seed)
        version = self.sql("show server_version")
        self.call(self.pgbench, "-i", "-s", str(self.scale), *self.endpoint)
        if self.sql("select count(*) from pgbench_accounts") != str(100000 * self.scale):
            raise ValueError("wrong account count")
        if local:
            # Both transports use SCRAM. These credentials exist only in the test guest.
            self.sql("ALTER ROLE postgres PASSWORD 'disposable-pgbench'")
        self.stop(ident)
        if local:
            (self.seed / "pg_hba.conf").write_text(
                "local postgres postgres scram-sha-256\nhost postgres postgres samenet scram-sha-256\n")
        info = dict(server=version, client=self.call(self.pgbench, "--version"), scale=self.scale,
                    clients=self.clients, threads=self.threads, seconds=self.seconds, storage="tmpfs",
                    protocol="prepared", shared_buffers="256MB", fsync=True, synchronous_commit=True,
                    full_page_writes=True, jit=False)
        if local:
            info.update(authentication="scram-sha-256", transports=["compose TCP", "Unix socket"],
                        cpu="guest user+nice+system+irq+softirq per transaction")
            if tcp_only:
                info["transports"] = ["compose TCP"]
        return info

    def transactions(self, mode, endpoint, run=None, warm=True):
        client = run or self.call
        args = (self.pgbench, "-n", "-M", "prepared", "-c", str(self.clients), "-j", str(self.threads))
        if warm and mode != "mixed":
            client(*args, "-T", "1", "-S", *endpoint)
        if run:
            before = guest_cpu_us()
        output = client(*args, "-T", str(self.seconds), "--random-seed=42",
                        "-b", "tpcb-like" if mode == "mixed" else "select-only", *endpoint)
        if run:
            cpu = guest_cpu_us() - before

        def field(label):
            match = re.search(r"^" + label + r"\s*[:=]\s*(\d+(?:\.\d+)?)", output, re.MULTILINE)
            if not match:
                raise ValueError(output)
            return match[1]

        count = int(field("number of transactions actually processed"))
        if count <= 0 or int(field("number of failed transactions")):
            raise ValueError(output)
        result = {f"{mode}_tps": float(field("tps")), f"{mode}_ms": float(field("latency average")),
                  f"{mode}_transactions": count}
        if run:
            result[f"{mode}_cpu_us"] = cpu / count
        return result

    def local_client(self, app, db, transport, tcp_only):
        def run(*args):
            return self.docker("exec", app, *args)

        # Use the overlay's PGHOST for the socket and override only the host for TCP.
        endpoint = self.database if transport == "socket" else ("-h", "postgres", *self.database)
        self.wait_sql(db, endpoint, run)
        if not tcp_only:
            run("sh", "-c", "test -S /run/pg-local/.s.PGSQL.5432 && ! touch /run/pg-local/unexpected")
        try:
            self.docker("exec", "-e", "PGPASSWORD=incorrect", app, self.psql, "-w", "-XAt",
                        "-c", "select 1", *endpoint)
        except RuntimeError as error:
            if "password authentication failed" not in str(error):
                raise
        else:
            raise ValueError("PostgreSQL accepted an invalid password")

        def sql(query):
            return run(self.psql, "-XAt", "-v", "ON_ERROR_STOP=1", "-c", query, *endpoint)

        settings = sql("select inet_client_addr() is null, current_setting('shared_buffers'), "
                       "current_setting('jit'), current_setting('fsync'), current_setting('synchronous_commit'), "
                       "current_setting('full_page_writes'), (select count(*) from pgbench_history)")
        if settings != ("t" if transport == "socket" else "f") + "|256MB|off|on|on|on|0":
            raise ValueError(f"unexpected {transport} connection or initial state: {settings}")
        result = self.transactions("read", endpoint, run)
        result.update(self.transactions("mixed", endpoint, run))
        if int(sql("select count(*) from pgbench_history")) != result["mixed_transactions"]:
            raise ValueError("history does not match committed transactions")
        if tcp_only:
            for role, ident in (("app", app), ("db", db)):
                pid = self.docker("inspect", "-f", "{{.State.Pid}}", ident)
                result[f"{role}_conntrack"] = int(self.call("nsenter", "-t", pid, "-n", "cat",
                                                           "/proc/sys/net/netfilter/nf_conntrack_count"))
        return result

    def steady(self, name, action):
        # Both stacks stay up. Only the engine that creates the network
        # namespace matters for this comparison. Exec uses the final build.
        work = self.root / name
        data = work / "data"
        app, db = "app-" + name, "pg-" + name
        endpoint = ("-h", "postgres", *self.database)

        def run(*args):
            return self.docker("exec", app, *args)

        if action == "setup":
            work.mkdir()
            self.call("cp", "-a", str(self.seed), str(data))
            self.docker("network", "create", name)
            self.launch(data, ("--network", name, "--network-alias", "postgres", "--name", db))
            self.docker("run", "-d", "--name", app, "--user", self.user, "--network", name,
                        "-e", "PGPASSWORD=disposable-pgbench", self.image, "sleep", "1800")
            self.wait_sql(db, endpoint, run)
            return
        if action == "finish":
            history = run(self.psql, "-XAt", "-c", "select count(*) from pgbench_history", *endpoint)
            self.docker("stop", "-t", "20", db)
            if self.docker("inspect", "-f", "{{.State.ExitCode}}", db) != "0":
                raise RuntimeError("unclean PostgreSQL shutdown")
            self.docker("rm", "-f", app, db)
            self.docker("network", "rm", name)
            return int(history)
        self.seconds = 1
        stats = self.transactions(action, endpoint, run, warm=False)
        return {f"tcp_{key}": value for key, value in stats.items()}

    def measure_local(self, index, tcp_only=False):
        # Engine order flips every round. Cross it with transport order over four rounds.
        order = ["tcp"] if tcp_only else ["tcp", "socket"]
        if index // 2 % 2:
            order.reverse()
        result = {"order": order}
        overlay = () if tcp_only else ("-f", str(Path(__file__).with_name("postgres-local.compose.yaml")))
        socket_dir = "/data" if tcp_only else "/var/run/postgresql"
        for transport in order:
            with tempfile.TemporaryDirectory(dir=self.root) as work:
                data = Path(work) / "data"
                self.call("cp", "-a", str(self.seed), str(data))
                base = Path(work) / "compose.json"
                base.write_text(json.dumps({"services": {
                    "postgres": {"image": self.image, "user": self.user, "stop_signal": "SIGINT",
                                 "command": self.server(socket_dir), "volumes": [f"{data}:/data"]},
                    "app": {"image": self.image, "user": self.user, "command": ["sleep", "300"],
                            "environment": {"PGPASSWORD": "disposable-pgbench"}},
                }}))

                def project(*args):
                    return self.docker("compose", "-p", "pglocal", "-f", str(base), *overlay, *args)

                try:
                    # The benchmark image has no entrypoint to initialize the volume.
                    if not tcp_only:
                        project("run", "--rm", "--no-deps", "-T", "--user", "0:0", "postgres",
                                "/bin/chown", self.user, "/var/run/postgresql")
                    project("up", "--pull", "never", "-d")
                    db = project("ps", "-q", "postgres")
                    sample = self.local_client(project("ps", "-q", "app"), db, transport, tcp_only)
                    result.update({f"{transport}_{key}": value for key, value in sample.items()})
                    self.docker("stop", "-t", "20", db)
                    if self.docker("inspect", "-f", "{{.State.ExitCode}}", db) != "0":
                        raise RuntimeError("unclean PostgreSQL shutdown")
                finally:
                    project("down", "-t", "1", "-v")
                if self.docker("ps", "-aq"):
                    raise RuntimeError("unexpected container after Compose teardown")
        return result

    def measure(self, index, idle=False):
        # Preserve owner, mode and the exact dataset after a clean shutdown.
        with tempfile.TemporaryDirectory(dir=self.root) as work:
            data = Path(work) / "data"
            self.call("cp", "-a", str(self.seed), str(data))
            before = clock_ms()
            ident = self.start(data)
            result = {"pg_ready_ms": clock_ms() - before}
            before = clock_ms()
            if self.docker("exec", ident, self.psql, "-XAt", "-h", "/data", "-U", "postgres",
                           "-c", "select 1", "postgres") != "1":
                raise ValueError("exec returned the wrong result")
            result["pg_exec_ms"] = clock_ms() - before
            settings = self.sql("select current_setting('shared_buffers'), current_setting('jit'), "
                                "current_setting('fsync'), current_setting('synchronous_commit'), "
                                "current_setting('full_page_writes'), (select count(*) from pgbench_history)")
            if settings != "256MB|off|on|on|on|0":
                raise ValueError(f"unexpected PostgreSQL settings or initial state: {settings}")
            if idle:
                result.update(self.stop(ident))
                return result
            # Keep the client in the guest for both paths. Alternate read order,
            # and run the write workload last to keep both read datasets equal.
            networks = json.loads(self.docker("inspect", ident))[0]["NetworkSettings"]["Networks"]
            network, = networks.values()
            address = IPv4Address(network["IPAddress"])
            direct = ("-h", str(address), "-p", "5432", *self.database)
            reads = [("read", self.endpoint), ("direct", direct)]
            if index % 2:
                reads.reverse()
            for mode, endpoint in reads:
                result.update(self.transactions(mode, endpoint))
            result.update(self.transactions("mixed", self.endpoint))
            if int(self.sql("select count(*) from pgbench_history")) != result["mixed_transactions"]:
                raise ValueError("history does not match committed transactions")
            result.update(self.stop(ident))
            return result
