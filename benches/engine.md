# Docker and Nucleus engine performance

## PostgreSQL over Compose TCP

The [embedded DNS resolver](../spec/docker-engine.md#embedded-dns)
listens on a private high port so applications can bind port 53. Its
original redirect required connection tracking in each task network
namespace, including for PostgreSQL connections that never use the
DNS port. The new rules translate the two DNS ports on loopback with a
fixed mapping. The host's firewall, network isolation and published
ports retain their existing behavior. The client continues to connect
to `postgres:5432` without any Compose changes.

### TCP results

The new build recorded zero connection-tracking entries in each task
after every fresh-project run. The previous package recorded 32 in the
client and 32 in the server. Docker's medians were 63 and 32.

In the [eight-round Docker comparison](engine-pg-tcp-docker.json),
both engines ran PostgreSQL 18.7 with one million accounts on tmpfs,
eight sessions and two vCPUs. The first two numeric columns are medians.
Changes are medians of within-round percentages.

| Metric | Docker | Nucleus | Paired change | Nucleus wins |
|---|---:|---:|---:|---:|
| Read TPS | 124,551 | 131,734 | +7.0% | 5/8 |
| Mixed TPS | 16,174 | 19,195 | +16.5% | 6/8 |
| Guest CPU per read, µs | 16.1 | 15.0 | −8.1% | 6/8 |
| Guest CPU per mixed transaction, µs | 122.5 | 104.3 | −13.7% | 7/8 |

To isolate the DNS change, the following experiments compare Nucleus
with its previous package in the same guest. Each percentage compares
the current build to the previous one, paired by round.

| Comparison | Read TPS change | Mixed TPS change | Read wins | Mixed wins |
|---|---:|---:|---:|---:|
| [Fresh projects, 2 vCPUs](engine-pg-tcp-pairs.json) | −7.0% | −3.1% | 4/10 | 5/10 |
| [Fresh projects, 1 vCPU](engine-pg-tcp-single.json) | −16.8% | −21.2% | 3/8 | 3/8 |
| [Persistent bridges, 2 vCPUs](engine-pg-tcp-steady.json) | +0.9% | +6.8% | 17/32 | 24/32 |

On persistent bridges, mixed transaction latency and CPU time per
transaction both fell 6.4% by median paired ratio. The middle half
of the mixed TPS ratios ran from 1.000 to 1.144. Read results were
close to even. Both fresh-project runs were slower by median paired
throughput, particularly on one vCPU. The shared host was busy, with
other VM tests running during parts of the comparison. All rounds
are included. The evidence for a throughput gain is limited to the
persistent mixed workload. The Docker comparison alone cannot measure
the effect of the DNS change.

### Reproducing the TCP tests

```sh
python3 benches/engine.py --pg-tcp --rounds 8 --output /tmp/pg-tcp.json
# Set baseline to the previous nucleusd package directory in /nix/store.
python3 benches/engine.py --pg-tcp --baseline "$baseline" --rounds 10 --output /tmp/pg-pairs.json
python3 benches/engine.py --pg-tcp --baseline "$baseline" --single-vcpu --rounds 8 --output /tmp/pg-single.json
python3 benches/engine.py --pg-tcp --baseline "$baseline" --steady --rounds 32 --output /tmp/pg-steady.json
```

The default TCP run starts one guest per engine. With a baseline, both
builds share one guest, database seed, containerd and OCI runtime.
Each observation starts a fresh Compose project with a non-root
PostgreSQL server and a separate client, with no socket overlay. The
client checks the transport, SCRAM rejection of an incorrect password,
database settings and transaction history. It runs the same five-second
read and mixed workloads as the [socket comparison](#same-host-postgresql).
The guest reads `nf_conntrack_count` in each container's network namespace
after the workload. These are snapshots of all tracked connections in
that namespace, including recently closed connections. The host has a
separate tracking table.

The `--steady` control creates two persistent user-defined bridges with
one client and one server each. The previous build creates the first
pair. The current build creates the second and runs all subsequent exec
calls. After two warm-up rounds, one-second intervals alternate between
servers for each workload. The first server switches each round. Each
database retains its own writes. The runner checks cumulative history
including warm-ups before clean shutdown. Short intervals include more
client invocation overhead in the CPU measurement. Compare within each
experiment, as host load, CPU affinity and duration vary across runs.

## Same-host PostgreSQL

When the application and server share a Linux host, a Unix socket lets
the kernel pass each query and reply between processes without TCP,
the virtual Ethernet interfaces or the bridge. Both services can keep
their own network namespaces. The
[Compose overlay](../examples/postgres-local.compose.yaml) mounts one
project volume at the server's socket directory and mounts it read-only
in the client. The database files stay private to PostgreSQL. This is
an explicit application setting and works on both engines.

### Results

In [eight paired rounds](engine-pg-local.json) with PostgreSQL 18.7,
the socket improved Nucleus read throughput in all eight pairs and
mixed throughput in seven. Guest CPU time per transaction fell in
the same number of pairs. Both engines used eight persistent sessions,
prepared statements and a million accounts on tmpfs.

| Engine and workload | TCP median TPS | Socket median TPS | Paired TPS change | Paired mean latency change | Paired CPU per transaction change | Socket TPS wins |
|---|---:|---:|---:|---:|---:|---:|
| Nucleus read | 108,948 | 150,877 | +30.2% | −22.9% | −23.0% | 8/8 |
| Nucleus mixed | 13,840 | 21,320 | +38.8% | −27.9% | −30.3% | 7/8 |
| Docker read | 112,520 | 136,739 | +38.3% | −28.3% | −27.6% | 6/8 |
| Docker mixed | 16,177 | 16,864 | +14.8% | −12.8% | −29.7% | 6/8 |

Each percentage is the median of the eight within-round changes from
TCP to socket. Computing a percentage from the two column medians
can give a different result. The middle half of Nucleus throughput
ratios spanned 1.21–1.60 for reads and 1.27–1.59 for mixed transactions.
All 2,590,742 measured mixed transactions matched database history.
The host was busy. On identical TCP transports each engine won four
of eight rounds for both workloads. The strongest evidence here is
for changing the transport on the same host.

### Using the overlay

1. Check authentication **before** sharing the socket. PostgreSQL uses
   the first matching `local` rule in `pg_hba.conf`. A local `trust`
   rule can let the app connect as a database administrator even through
   a read-only mount. Check all roles the app could request, including
   `postgres`. Require authentication such as `scram-sha-256` and use a
   dedicated application role. Check that maintenance and health probes
   still have credentials. Keep TCP for clients that require TLS or
   depend on IP-based access controls.
2. The base file needs services named `postgres` and `app`. Adjust the
   overlay keys to match your project. Check `SHOW unix_socket_directories`
   and `SHOW port`. The server must be able to write to
   `/var/run/postgresql`, the client must have permission to connect to
   the socket, and port 5432 must match the socket suffix. Use a separate
   volume per server. Avoid overwriting an existing mount at either target.
3. Use a client that supports Unix sockets. The overlay sets libpq's
   `PGHOST=/run/pg-local` and `PGPORT=5432`. Remove any explicit TCP
   host or address from the client's connection options, including a
   host in a database URL. Keep the existing database, role and credentials.
4. Review the merged configuration and apply it during a maintenance
   window. Changing the mounts can recreate the containers.

```sh
docker compose -f compose.yaml -f examples/postgres-local.compose.yaml config --quiet
docker compose -f compose.yaml -f examples/postgres-local.compose.yaml up -d
```

From the application's connection, run
`SELECT inet_client_addr() IS NULL`. Expect true. Check that a wrong
password fails. To revert, restore the original client connection
options and run `docker compose -f compose.yaml up -d`. Leave the
database volume in place.

### Reproducing the transport comparison

```sh
python3 benches/engine.py --pg-local --rounds 8 --output /tmp/pg-local.json
python3 benches/engine.py --report /tmp/pg-local.json
python3 benches/engine.py --report benches/engine-pg-local.json
```

The harness applies the shipped overlay to a two-service project in
each guest. Both arms have the same mounts and use the same Compose
network. Only the TCP arm passes `-h postgres` to override the socket.
Each arm gets a fresh copy of the same stopped database within its
guest. The server accepts both transports with SCRAM. The harness
requires the expected transport, a rejected bad password, a visible
socket and a failed file creation through the client mount.

The [PostgreSQL workload](#postgresql-workload) runs inside the app
container, with one second of read warm-up, five seconds of reads and
five seconds of mixed transactions per arm. Each arm must commit exactly
as many history rows as pgbench reports for the mixed run. The two
warm-up rounds are excluded. Engine order alternates each round and
transport order reverses every two rounds. Use a multiple of four
measured rounds to cover all combinations.

TPS and mean latency come from pgbench. CPU per transaction uses the
change in the guest's aggregate user, nice, system, IRQ and softirq
ticks over the measured pgbench invocation divided by its transaction
count. This includes client, server, engine exec and background work.
The database resides on tmpfs with fsync, synchronous commit and
full-page writes enabled. Disk-bound workloads and remote clients
need separate measurements.

### Published port and direct bridge control

In a separate [six-round run](engine-pg-runtime.json) with `--pgbench`,
the client ran on the guest host. These are medians in transactions
per second. Both engines ran the same PostgreSQL 18.7 image.

| Path | Docker | Nucleus |
|---|---:|---:|
| Published port, read | 49,808 | 97,837 |
| Bridge IP, read | 117,897 | 110,836 |
| Published port, mixed | 7,239 | 14,549 |

Nucleus had higher published-port rates in six of six rounds for both
workloads and higher direct read rates in two. The median within-round
ratio of published to direct read TPS was 0.52 on Docker and 1.00 on
Nucleus. These results vary on the shared host. For example, Nucleus
mixed rates ranged from 7,183 to 16,888 TPS. This control uses a
different client location from the Compose comparison. Use the paired
Compose runs to estimate the effect of the overlay.

## Where PostgreSQL startup time goes

The [OCI benchmark](oci_runtimes.py) starts its clock at runtime
`create` with the bundle already prepared and waits for BusyBox to
write one byte. The PostgreSQL benchmark starts before the Docker
client runs. It includes the Engine API, snapshot and task setup,
network configuration, PostgreSQL startup and the first successful
SQL query.

### Engine startup changes

#### Docker comparison after batching shared firewall checks

In the [18-round release comparison](engine-pg-firewall.json), both
engine builds used identical daemon, nerdctl and Nucleus binaries.
The new package changed the private CNI plugins. Docker used runc.
Each engine ran in a separate guest. All medians below are milliseconds.

| PostgreSQL startup | Docker | Previous engine | New engine |
|---|---:|---:|---:|
| Published port, CLI to server exec | 119.4 | 199.4 | 150.4 |
| Published port, exec to SQL | 36.1 | 35.9 | 35.1 |
| Published port, CLI to SQL | 154.2 | 231.2 | 186.1 |
| Plain bridge, CLI to SQL | 150.8 | 197.1 | 169.3 |
| Host network, CLI to SQL | 116.7 | 130.3 | 129.5 |

With a published port the new engine reached SQL sooner than the
previous release in 14 of 18 rounds. The median paired saving was
37.8 ms (17.6% by paired ratio). The network hook fell from 102.2
to 61.1 ms. Bridge setup was its largest measured plugin at 22.3 ms,
including host-local IP allocation. The other two plugins took 9.4 ms
for port mapping and 10.9 ms for forwarding and isolation.

Docker still reached SQL sooner in 17 of 18 rounds, with a median
paired lead of 37.7 ms. Most of the gap appeared before PostgreSQL
exec. The median paired gap to exec was 40.2 ms with a published
port and 14.4 ms on the host network. Medians of paired differences
can differ from differences between column medians.

#### Shared firewall rules

In the [18-pair plugin comparison](engine-pg-plugins.json), only the
CNI binaries changed between samples. The engine, containerd, Nucleus
runtime and VM stayed running. With a published port, the new plugins
reached SQL sooner in 15 pairs. The median paired saving was **43.4 ms**
and the median time ratio was **0.826** [0.802–0.922 between quartiles].

| Published TCP port, median ms | Previous plugins | New plugins | Faster pairs |
|---|---:|---:|---:|
| Port mapping ADD | 31.1 | 9.4 | 17/18 |
| Firewall ADD | 34.9 | 12.4 | 18/18 |
| Complete createRuntime hook | 119.6 | 69.3 | 17/18 |
| CLI to PostgreSQL exec | 221.7 | 173.2 | 16/18 |
| PostgreSQL exec to SQL | 39.0 | 35.1 | 9/18 |
| CLI to SQL | 258.6 | 210.9 | 15/18 |

Plugin timings are part of the hook, which runs before PostgreSQL
exec. The plain bridge reached SQL sooner in 11 of 18 pairs. Host
networking bypasses these plugins and still varied by 10.9% in median
paired readiness time. The host was busy, including VM acceptance tests
during the repeat. Treat the timings as estimates for this environment.

On a warm bridge the new plugins check the shared rules in the
same restore input that adds the endpoint. The [fallback rules](../spec/docker-engine.md#network-membership)
keep ordinary setup for a cold system, a missing shared rule or
an address that may already have forwarding rules.

The [18-pair pilot](engine-pg-plugins-pilot.json) used a temporary
driver script that kept the earlier engine running and alternated
only the plugin directory inside the guest. The published-port hook
finished sooner in 16 pairs and SQL
was ready sooner in 12. Median hook time fell from 105.6 to 64.1 ms.
The plain bridge hook fell from 76.9 to 58.0 ms but the plain bridge
SQL result was mixed (8 wins).

| Published port, IPv4 commands inside ADD | Previous | New |
|---|---:|---:|
| Bridge | 3 | 3 |
| Port mapping | 12 | 3 |
| Firewall | 17 | 3 |
| Total | 32 | 9 |

These counts include `iptables` and `iptables-restore` processes during
each plugin's ADD. They exclude IPv6 tools, teardown and commands
outside the hook. The plain bridge skips port mapping and went from
20 to 6. Each new plugin used two individual commands and one restore.

#### Earlier first-start and private NAT changes

In [36 alternating pairs in one VM](engine-pg-network-pairs.json)
the optimized engine reached SQL through the published port first
in **29 of 36 pairs**. Median paired time fell 32.3%. It won 15 of 18
pairs when the previous build ran first and 14 of 18 in the reverse
order. The median paired savings differed substantially by order
(24.0% and 49.1%). Stop and removal showed no consistent improvement.

This control restarts the daemon before each observation, keeps
containerd running and uses the same runtime binary, dataset and
guest without tracing. It measures the first launch after daemon
restart. Under heavy host load the previous median was 1,026.7 ms
[581.4–1,306.1] and the optimized median was 576.1 ms [431.2–869.9].
Brackets show quartiles. Compare these builds within this test.
The warm Docker comparison below used a separate experiment.

#### Warm engine comparison

The [12-round profile](engine-pg-network.json) and [24-round
repeat](engine-pg-network-repeat.json) used the same Nucleus executable
with the previous and optimized engines. Docker ran runc. Each stack
had a separate VM. All observations are included.

| CLI to first SQL response, median ms | Docker | Previous | Optimized | Optimized / previous, paired median [Q1, Q3] | Wins vs previous |
|---|---:|---:|---:|---:|---:|
| Published TCP port | 175.9 | 277.8 | 282.5 | 0.862 [0.707, 1.120] | 24/36 |
| Bridge, Unix socket | 144.7 | 239.3 | 330.7 | 1.019 [0.800, 1.369] | 18/36 |
| Host, Unix socket | 127.7 | 138.0 | 163.5 | 1.021 [0.831, 1.458] | 16/36 |

With the published port, the first run favored the new engine in
11 of 12 rounds and the repeat in 13 of 24. The median saving
within a round was 41.0 ms. The separate medians put the optimized
build 4.7 ms behind. These statistics can differ because each round
has its own baseline. On this busy host even the interval from
PostgreSQL exec to SQL response varied between guests. Neither
unpublished mode showed a consistent improvement.

Docker reached SQL sooner in 31 of 36 published-port rounds. The
median paired gap was 85.0 ms. Nearly all of it arose before PostgreSQL
exec (87.2 ms paired gap). The remaining interval had medians of
40.1 ms on Docker and 38.9 ms on the optimized engine.

The [first-start rules](../spec/docker-engine.md#network-membership) let a
newly allocated container ID skip the recovery DEL once. The standard
bridge now runs bridge and firewall, plus portmap when publishing.
The private plugins batch IPv4 masquerade and single-port forwarding
with `iptables-restore`. The engine also checks local tags directly
before create. This comparison measures those changes together.

| Median per createRuntime hook, 36 rounds | Previous | Optimized |
|---|---:|---:|
| Bridge, ms | 116.4 | 122.2 |
| Bridge, iptables + restore invocations | 33 + 0 | 19 + 1 |
| Published, ms | 154.7 | 136.0 |
| Published, iptables + restore invocations | 56 + 0 | 30 + 2 |
| Published, preliminary DEL, ms | 34.7 | 0 |

All 36 fresh published-port starts ran bridge, portmap and firewall
in that order, with no preliminary DEL. The respective median plugin
times were 32.9, 33.3 and 37.3 ms. These include child processes.
This was the baseline for the subsequent shared firewall changes.

To reproduce the pooled report, run

```sh
python3 benches/engine.py --report benches/engine-pg-network.json benches/engine-pg-network-repeat.json
python3 benches/engine.py --report benches/engine-pg-network-pairs.json
```

### Original runtime comparison

I repeated the startup test with three configurations on the same
host. Docker ran both runc and Nucleus in one VM. A second VM ran
`nucleusd` with the same Nucleus executable. The previous six-round
run's 444 ms versus 198 ms gap varied in size on this busy host.
The original [12-round run](engine-pg-startup.json) locates the gap
before the server begins executing.

| Published loopback port, median ms | Docker + runc | Docker + Nucleus | nucleusd + Nucleus |
|---|---:|---:|---:|
| CLI launch to PostgreSQL exec | 126.6 | 111.0 | 269.4 |
| PostgreSQL exec to first successful SQL response | 43.5 | 38.7 | 32.0 |
| CLI launch to first successful SQL response | 173.8 | 146.5 | 303.8 |

With Docker held fixed, switching to Nucleus saved a median 20.2 ms
to first SQL response across paired rounds, with a gain in 9 of 12.
With the Nucleus runtime held fixed, switching from Docker to
`nucleusd` added a median 138.5 ms to first SQL response and 140.2 ms
to process launch. Both were slower in all 12 rounds. These are medians
of paired differences. Individual column medians need not add up.

### Network setup

| CLI launch to PostgreSQL exec, median ms | Docker + runc | Docker + Nucleus | nucleusd + Nucleus | nerdctl hook within nucleusd startup |
|---|---:|---:|---:|---:|
| Host networking | 112.4 | 65.5 | 103.7 | 12.4 |
| Default bridge | 134.4 | 95.4 | 216.3 | 117.3 |
| Default bridge and published port | 126.6 | 111.0 | 269.4 | 170.6 |

The dominant measured cost was the `nerdctl` createRuntime hook that
the runtime waits for. Its published-port median was 170.6 ms
[149.3–185.5 ms between quartiles]. It invoked `iptables` 56 times
at the median. The CNI plugins first ran in reverse order to delete
stale networking (36.3 ms), then in forward order to add the new
networking (109.8 ms). This also happened on newly created IDs. The
pinned backend performs this defensive cleanup to recover stale
leases after a containerd restart.

The hook includes nested plugin and firewall operations. Adding their
times to the hook duration would double count them. Docker has its own
network setup costs. The full hook duration therefore overstates the
potential savings. With host networking, `nucleusd` still took a median
40.9 ms longer to launch the process than Docker with Nucleus in
paired rounds. This experiment cannot assign that remainder to a
specific component.

### Reproducing the startup profile

```sh
python3 benches/engine.py --pg-startup --rounds 12 --output /tmp/pg-startup.json 2>/tmp/pg-startup.log
python3 benches/engine.py --report /tmp/pg-startup.json
```

For a same-VM plugin comparison, save the earlier plugin package before
changing the checkout. The driver alternates the two builds using a
read-only bind mount inside the disposable guest. Both samples use
the same running daemon and containerd. The mount changes between
samples, after the prior container has been removed.

```sh
old_cni=$(nix build --print-out-paths --out-link /tmp/nucleusd-old-cni .#nucleusd.cni)
# After switching to the new checkout
python3 benches/engine.py --pg-startup --cni-baseline "$old_cni" --rounds 18 \
    --output /tmp/pg-cni.json 2>/tmp/pg-cni.log
python3 benches/engine.py --report /tmp/pg-cni.json
```

To compare engine builds, [save the previous package](#reproducing-the-comparison)
in `$baseline` first. This variant runs Docker with runc and two
`nucleusd` guests. Both releases use the candidate's Nucleus executable.

```sh
python3 benches/engine.py --pg-startup --baseline "$baseline" --rounds 12 \
    --output /tmp/pg-startup-ab.json 2>/tmp/pg-startup-ab.log
python3 benches/engine.py --report /tmp/pg-startup-ab.json
python3 benches/engine.py --pg-pairs --baseline "$baseline" --rounds 36 \
    --output /tmp/pg-pairs-ab.json 2>/tmp/pg-pairs-ab.log
```

The [guest profiler](engine_startup.py) uses a private tracefs instance
with the guest monotonic clock. It records process exec and exit times
from just before `docker run -d` through the first successful `SELECT 1`.
It retains executable names and relative millisecond offsets. A missing
end means no exit was observed in the interval. The two runtime
invocations bracket the short-lived nerdctl hook. The logger runs
separately. The SQL interval includes any remaining wait for CLI return,
psql startup and retries. Detach time overlaps the other intervals.

The test used the [PostgreSQL seed and settings](#postgresql-workload)
below. Each stack ran all three network modes in each round. After two
warm-ups, all six stack orders and all six network orders ran twice.
Each observation used a fresh database copy. Published mode used TCP
through the forwarded port. Both unpublished modes used the Unix socket
in the bind mount, so comparisons across modes use the earlier process
exec timestamp. Host mode listened only on guest loopback. No transaction
load ran during this test. Timing includes tracing overhead.

## PostgreSQL 18.7 on 2026-12-26

The new build [reuses the lifecycle helper](../nix/nerdctl/lifecycle.go)
for stops with explicit timeouts of 0–60 seconds. The rootful engine
[records successful network cleanup](../nix/nerdctl/slots.go) so the
post-stop hook can skip a duplicate CNI deletion for the same task.
Final firewall, host record and port cleanup still run. The previous
build is the short-job optimization below.

### After a transaction workload

Removal was faster than in the previous build in five of six rounds.
The median paired reduction was 34.8%. Combined stop and removal
improved in three rounds. PostgreSQL shutdown includes its checkpoint.
Docker reached the first SQL response and completed the exec query
sooner in all six rounds.

The [recorded rounds](engine-pgbench.json) include 17,021,669 transactions
across three engines, excluding warm-ups. Each of the six possible
engine orders ran once. The first three numeric columns are medians.
The paired ratio is new divided
by previous in each round, summarized as median [Q1–Q3]. The count is
the number of rounds where the new build had a lower time or higher
transaction rate than the previous build.

| Measurement | Docker | Previous Nucleus | New Nucleus | Paired ratio [Q1–Q3] | New faster |
|---|---:|---:|---:|---:|---:|
| First SQL response, ms | 198.0 | 324.1 | 443.5 | 1.387 [0.954–3.525] | 3/6 |
| Exec query, ms | 50.6 | 78.3 | 89.7 | 1.108 [0.982–2.334] | 2/6 |
| Stop, ms | 201.3 | 319.1 | 272.7 | 0.915 [0.482–1.206] | 3/6 |
| Remove, ms | 21.6 | 111.3 | 71.3 | 0.652 [0.514–0.792] | 5/6 |
| Stop + remove, ms | 222.7 | 430.4 | 341.5 | 0.849 [0.487–1.080] | 3/6 |
| Published read, TPS | 66,451.8 | 97,028.1 | 71,273.2 | 0.837 [0.748–0.973] | 2/6 |
| Direct read, TPS | 109,873.4 | 94,031.4 | 91,689.8 | 1.144 [0.806–1.455] | 3/6 |
| Published mixed, TPS | 10,702.9 | 11,725.7 | 10,528.9 | 0.780 [0.529–1.685] | 3/6 |
| Published read, ms | 0.120 | 0.083 | 0.113 | 1.200 [1.038–1.338] | 2/6 |
| Direct read, ms | 0.074 | 0.085 | 0.087 | 0.933 [0.685–1.249] | 3/6 |
| Published mixed, ms | 0.748 | 0.682 | 0.776 | 1.400 [0.641–1.893] | 3/6 |

The shared host was busy and the first part of the run overlapped
compatibility checks. No measurements were discarded. Mixed throughput
ranged from 4,522 to 21,092 TPS for the new build. The published read
rate was lower than the previous build in four rounds, while direct
reads split three each. The median ratio of published to direct read
throughput was 0.57 for Docker, 1.23 for previous Nucleus and 0.75 for
new Nucleus. These short tests do not establish a reliable transaction
throughput advantage. The optimization changes shutdown and cleanup.

The [PostgreSQL method](#postgresql-workload) uses a million accounts,
eight sessions and a memory-backed data directory. It measures read
and mixed workloads through the published port and includes a separate
direct read control. To inspect both comparisons and all quartiles,
run `python3 benches/engine.py --report benches/engine-pgbench.json`.

### Idle PostgreSQL in one guest

In [18 alternating pairs](engine-pg-pairs.json), the new build reduced
combined stop and removal time in every pair. The median paired
reduction was 20.9%. Removing the stopped container was faster in
18 pairs and stopping the service was faster in 17. Readiness and
exec differences were less consistent across the two experiments.
The comparison reused the same containerd, database seed and VM, and
verified the running executable after each daemon switch. It measures
idle service operations without the mixed workload's checkpoint cost.

| Measurement | Previous median | New median | Paired ratio [Q1–Q3] | New faster |
|---|---:|---:|---:|---:|
| First SQL response, ms | 315.4 | 303.0 | 0.929 [0.849–1.030] | 13/18 |
| Exec query, ms | 82.4 | 78.9 | 0.941 [0.814–1.079] | 11/18 |
| Stop, ms | 176.8 | 152.5 | 0.847 [0.764–0.894] | 17/18 |
| Remove, ms | 110.6 | 72.6 | 0.673 [0.536–0.752] | 18/18 |
| Stop + remove, ms | 287.4 | 226.2 | 0.791 [0.615–0.828] | 18/18 |

Run `python3 benches/engine.py --report benches/engine-pg-pairs.json`
to inspect these paired timings.

## Short jobs and forced removal on 2026-12-26

The [backend changes](../nix/nerdctl/tasks.patch) let the logger find
new tasks sooner and avoid a redundant wait on detached starts. Eligible
`none` and `host` containers keep their name until removal and skip a
stop hook that has no network to release. Bridge containers still run
that hook. The [lifecycle helper](../nix/nerdctl/lifecycle.go) now loads
the resolved container ID directly on start and removal.

Short jobs with networking disabled finished sooner in 16 of 18
rounds, with a median paired time reduction of 29.5%. Forced removal
also improved in 16 rounds, by 26.2% on the paired measure. A separate
same-guest comparison reproduced both gains. Compose returned its
first response sooner in 14 rounds. Short jobs on the default bridge
showed little change and still took 2.27 times as long as Docker on
the paired measure.

### Three guests

The [18 recorded rounds](engine-jobs.json) compare stock Docker, the
lifecycle build from the preceding optimization and the new build.
Each of the six orders ran three times after two warm-ups. The first
three columns are medians in milliseconds except for HTTP requests/s.
Ratios are medians of within-round ratios with the new build as numerator.
Lower times and higher throughput are better.

| Measurement | Docker | Lifecycle build | New build | vs lifecycle | vs Docker |
|---|---:|---:|---:|---:|---:|
| Short job, no network | 117.9 | 221.2 | 160.9 | 0.705 | 1.296 |
| Short job, default bridge | 165.5 | 393.3 | 386.5 | 0.987 | 2.274 |
| Forced removal | 50.1 | 77.5 | 55.7 | 0.738 | 1.083 |
| Warm create | 24.1 | 30.7 | 29.4 | 0.916 | 1.197 |
| Warm start | 78.3 | 88.3 | 82.5 | 0.938 | 1.133 |
| Compose to first HTTP response | 860.7 | 1,221.4 | 1,149.8 | 0.946 | 1.366 |
| Daemon ready | 781.4 | 209.0 | 215.3 | 0.975 | 0.281 |
| First detached launch | 132.9 | 182.7 | 202.0 | 1.134 | 1.422 |
| Exec | 52.2 | 82.4 | 87.0 | 1.149 | 1.518 |
| SHA-256 of 512 MiB | 319.8 | 320.2 | 322.9 | 0.998 | 1.010 |
| 250,000 read/write pairs | 73.9 | 73.8 | 74.1 | 0.993 | 1.004 |
| HTTP requests/s | 2,332.1 | 3,217.3 | 3,511.2 | 0.967 | 1.219 |

The same host, CPU set and image were used as in the lifecycle test.
The host was under substantial I/O pressure. Compatibility tests and
model checks overlapped parts of the run. All measured rounds are
included. First detached launch and exec were slower on the paired
measure, with wide interquartile ranges of 0.785–1.484 and 0.765–1.317
relative to the previous build. HTTP throughput was also variable.
The in-container CPU and small I/O timings stayed close to Docker.
Daemon readiness includes Docker's embedded BuildKit while the
optional standalone Nucleus BuildKit worker was disabled.

### Isolating the backend in one guest

The [paired test](engine-jobs-pairs.json) held the Rust executable,
running containerd and guest fixed. It alternated which backend ran
first, with two warm-up pairs and 18 measured pairs. For each observation
it restarted the daemon with the selected nerdctl package, checked that
the engine was empty, launched a detached sleep with networking disabled
and verified both resident helpers used the expected package. It timed
forced removal of the sleeper, then a short job with networking disabled
and another with the default bridge. It checked for an empty engine again.

| Measurement | Lifecycle median, ms | New median, ms | Median paired ratio [Q1–Q3] | New faster |
|---|---:|---:|---:|---:|
| Short job, no network | 225.8 | 144.9 | 0.703 [0.617–0.880] | 15/18 |
| Forced removal | 83.2 | 66.0 | 0.780 [0.674–1.022] | 13/18 |
| Short job, default bridge | 409.0 | 414.7 | 1.010 [0.957–1.070] | 9/18 |

To see the quartiles and paired counts for each measurement, run

```sh
python3 benches/engine.py --report benches/engine-jobs.json
python3 benches/engine.py --report benches/engine-jobs-pairs.json
```

## Lifecycle optimization on 2026-12-26

The [lifecycle helper](../nix/nerdctl/lifecycle.go) reuses one additional
process and containerd connection for local creates, detached starts,
removals and network cleanup. The first write launches the helper.
It stays available for later requests, separate from the read helper.
The baseline here is the optimized reader build in the next section.

In [18 balanced rounds](engine-lifecycle.json), warm create and forced
removal were faster in all 18, warm start in 15 and short jobs in 16.
Compose reached its first HTTP response sooner in 12. Docker still
finished short jobs more quickly. The first detached launch and exec
took longer on the paired measure. Neither exec nor in-container
processing uses the new write helper.

Times are CLI medians in milliseconds except for the in-container
timers and HTTP throughput. Each ratio is the median of the within-round
ratios, with the lifecycle build as numerator. Lower times and higher
throughput are better.

| Measurement | Docker | Reader build | Lifecycle build | vs reader | vs Docker |
|---|---:|---:|---:|---:|---:|
| Warm create | 24.9 | 46.8 | 29.8 | 0.580 | 1.149 |
| Warm start | 80.1 | 96.0 | 79.4 | 0.842 | 1.044 |
| Forced removal | 50.2 | 91.6 | 70.1 | 0.710 | 1.303 |
| Short job | 118.2 | 282.3 | 213.2 | 0.752 | 1.824 |
| Compose to first HTTP response | 908.8 | 1,252.6 | 1,164.8 | 0.945 | 1.297 |
| Daemon ready | 874.7 | 195.2 | 189.0 | 1.031 | 0.224 |
| First detached launch | 134.7 | 200.1 | 201.2 | 1.118 | 1.454 |
| Exec | 60.0 | 87.5 | 98.4 | 1.145 | 1.624 |
| SHA-256 of 512 MiB | 321.5 | 321.5 | 323.4 | 1.007 | 1.005 |
| 250,000 read/write pairs | 74.6 | 73.5 | 74.5 | 1.014 | 1.001 |
| HTTP requests/s | 2,610.1 | 2,156.6 | 2,903.9 | 1.245 | 1.094 |

This run used the same hardware, CPU set and image as the earlier
comparisons. The compatibility VMs overlapped part of the run on a
busy host. Warm create had a narrow interquartile range of 27.3–32.8 ms
versus 44.5–50.3 ms for the reader build. HTTP throughput varied by
more than 1,400 requests/s between quartiles on each Nucleus build.
The lifecycle change leaves the HTTP data path unchanged. Run
`python3 benches/engine.py --report benches/engine-lifecycle.json`
to see all quartiles.

### First launch and exec in one guest

The first-launch and exec slowdowns did not repeat in a
[24-pair follow-up](engine-lifecycle-pairs.json). After two warm-ups,
the candidate VM alternated which package ran first. It switched
packages and checked the running executable as in the same-guest
startup check below. After each restart and version query it waited
250 ms, timed the first detached launch and `exec ID true` separately,
removed the container and confirmed the engine was empty.

| Measurement | Reader median, ms | Lifecycle median, ms | Median paired ratio [Q1–Q3] | Lifecycle faster |
|---|---:|---:|---:|---:|
| Daemon ready | 235.6 | 236.2 | 0.869 [0.735–1.183] | 14/24 |
| First detached launch | 257.3 | 206.0 | 0.760 [0.601–1.089] | 15/24 |
| Exec | 91.0 | 94.7 | 0.996 [0.742–1.320] | 13/24 |

The direction of the paired differences changed across experiments.
These runs do not establish a consistent change in any of these three
timings.

## Read optimization on 2026-12-26

The packaged daemon now reuses a single nerdctl process and containerd
connection for routine reads. It still queries live state on every call.
It waits for task exits directly through containerd. With four idle
containers, a separate VM check counted four direct `nerdctl wait`
children on the previous build and one shared reader on the new one.

Across 18 rounds, the optimized build reached the first Compose response
sooner in 16 rounds, finished exec sooner in 17, detached sooner in 13
and finished the short job sooner in 15. Daemon readiness took longer
in 15 rounds. Docker remained quicker on container operations, especially
short jobs. The two Nucleus builds had similar in-container CPU and
small I/O timings. HTTP throughput varied widely, with each build ahead
in nine rounds.

The first three columns are medians. Each ratio is the median of the
18 within-round ratios, with optimized Nucleus as the numerator. Lower
times and higher throughput are better.

| Measurement | Docker | Previous Nucleus | Optimized Nucleus | vs previous | vs Docker |
|---|---:|---:|---:|---:|---:|
| Daemon ready, ms | 848.7 | 190.7 | 275.8 | 1.321 | 0.278 |
| Detached launch, ms | 187.5 | 279.8 | 192.2 | 0.699 | 1.190 |
| Short job, ms | 110.0 | 326.2 | 295.2 | 0.873 | 2.433 |
| Exec, ms | 59.2 | 119.5 | 84.8 | 0.642 | 1.290 |
| Compose to first HTTP response, ms | 877.9 | 1,833.7 | 1,333.2 | 0.734 | 1.413 |
| SHA-256 of 512 MiB, ms | 326.6 | 320.7 | 320.5 | 1.001 | 0.991 |
| 250,000 read/write pairs, ms | 79.8 | 75.9 | 77.6 | 1.013 | 0.998 |
| HTTP requests/s | 1,975.8 | 3,122.3 | 2,455.9 | 0.945 | 1.035 |

The [three-guest data](engine-optimized.json) include both executable
paths, warm-ups and all measurements. The host, CPU set, guest kernel,
client and image match the original comparison below. Background load
was high and the VM compatibility suite overlapped part of this run.
For example, the middle 50% of Compose times spanned 1,217–1,459 ms
on optimized Nucleus and 1,688–2,648 ms on the previous package.
Use `python3 benches/engine.py --report benches/engine-optimized.json`
for all quartiles.

### Same-guest startup check

The slowdown in daemon readiness did not repeat in [24 additional
pairs](engine-restarts.json). The previous median was 207.8 ms and
the optimized median was 200.6 ms. The optimized build finished first
in 16 pairs. Its median paired ratio was 0.936 [0.870–1.157]. The
direction changed across experiments, so the effect on daemon startup
is inconclusive.

This check used the candidate VM alone with the same image loaded,
the KVM clock and no running containers. It alternated which package
ran first and discarded two warm-up pairs. Before each start the guest
stopped both services, selected the package with a temporary systemd
`ExecStart` override, reloaded systemd and reset the restart counters.
The timer ran from starting `nucleusd` and its containerd dependency
through the first successful Docker version query, retrying after
10 ms on failure. After each measurement the driver verified the
running executable through `/proc`. No other workloads ran between
starts in this check.

## Original comparison on 2026-12-26

Nucleus started its daemon stack faster in all 16 pairs. Docker took
less time to run the two-service project in all 16 and to finish the
short job in 15. Once running, both engines produced similar CPU and
small I/O times. Nucleus served more HTTP requests per second in 9 of
16 pairs. The HTTP results were too variable to establish a clear lead.

Each cell gives the median and the middle 50% of the observations
[Q1–Q3]. The last column is the median of the 16 within-round ratios
(Nucleus divided by Docker). That can differ from dividing the two
column medians. Lower times and higher requests per second are better.

| Measurement | Docker | Nucleus | Paired ratio |
|---|---:|---:|---:|
| Daemon ready, ms | 907.1 [764.2–1,253.7] | 240.0 [208.0–340.4] | 0.262 |
| Detached launch, ms | 217.5 [170.3–283.1] | 293.1 [245.1–407.0] | 1.605 |
| Short job, ms | 163.1 [121.8–219.1] | 438.5 [351.7–582.1] | 2.897 |
| Exec, ms | 85.6 [60.5–92.9] | 129.6 [110.0–207.3] | 1.824 |
| Compose to first HTTP response, ms | 987.6 [903.2–1,311.0] | 1,928.3 [1,776.6–2,279.9] | 1.982 |
| SHA-256 of 512 MiB, ms | 327.6 [321.6–356.8] | 327.5 [323.4–364.6] | 1.003 |
| 250,000 read/write pairs, ms | 74.2 [73.8–79.0] | 75.5 [74.6–87.6] | 1.017 |
| HTTP requests/s | 1,616.8 [1,098.3–2,084.6] | 1,938.5 [1,479.6–3,149.6] | 1.156 |

The [raw measurements](engine-results.json) include the two discarded
warm-up pairs, image identifiers and driver build ID. The host was an
Intel Core Ultra 7 265K under substantial background I/O pressure. The
guests ran Linux 6.18.66 with Docker CLI 29.10.1 and Compose 5.8.0.
Docker Engine 29.10.1 used runc. Nucleus used nucleusd 0.1.0 with
Nucleus 0.10.0. The startup comparison reflects different default
services. Docker initialized its embedded BuildKit. The optional
standalone Nucleus BuildKit worker was disabled. The two engines
reported different image IDs for the same archive with identical
root filesystem layer digests.

## Reproducing the comparison

Run from the repository root on x86-64 Linux with Nix flakes and KVM.
The [runner](engine.py) builds the [NixOS driver](../nix/tests/engine-benchmark.nix)
and starts two disposable guests. No host engine or registry is needed.
Nix may download build dependencies. Each invocation starts fresh guests
even if the driver is cached.

```sh
python3 benches/engine.py --rounds 16 --output /tmp/engine.json 2>/tmp/engine-vms.log
python3 benches/engine.py --report /tmp/engine.json
```

The recorded run used `taskset -c 1,3,4,6,7` before the first command
to keep both guests on the same pool of performance cores on a hybrid
processor. Choose an appropriate CPU set on other hosts.

To measure changes to Nucleus, keep the old package in the Nix store
before editing. Build the baseline in the old checkout and run the
benchmark in the new checkout, using the same shell.

```sh
baseline=$(nix build --print-out-paths --out-link /tmp/nucleusd-baseline .#nucleusd)
# After switching to the new checkout
python3 benches/engine.py --baseline "$baseline" --rounds 18 \
    --output /tmp/engine-ab.json 2>/tmp/engine-ab-vms.log
python3 benches/engine.py --report /tmp/engine-ab.json
```

The third guest uses the previous package with the same service
configuration. With three engines, the driver rotates through all six
orders. The two warm-up rounds are discarded. The runner prints one
table per reference engine, including quartiles, paired ratios and
the count of rounds with lower latency or higher throughput for
Nucleus. Ties do not count as wins. The report command also accepts
the single-guest comparison files.

### PostgreSQL workload

Use `--pgbench` for a separate database run. For a two-engine comparison
omit `--baseline "$baseline"`. The same CPU affinity guidance applies.

```sh
python3 benches/engine.py --pgbench --baseline "$baseline" --rounds 6 \
    --output /tmp/pg.json 2>/tmp/pg-vms.log
python3 benches/engine.py --report /tmp/pg.json
python3 benches/engine.py --pg-pairs --baseline "$baseline" --rounds 18 \
    --output /tmp/pg-pairs.json 2>/tmp/pg-pairs-vm.log
python3 benches/engine.py --report /tmp/pg-pairs.json
```

The [image](../nix/tests/engine-pg-image.nix) and guest client use
the same pinned PostgreSQL 18 package. Each disposable guest initializes
an independent scale-10 database with 1,000,000 accounts, stops the
server cleanly and copies that seed before each observation. The
[guest workload](engine_pg.py) runs the container as UID and GID 1000
with a bind mount on a dedicated tmpfs. It checks 256 MiB shared
buffers, JIT off, fsync on, synchronous commit on and full-page writes
on. This exercises the database, WAL generation and networking in
memory. It cannot establish storage durability or disk throughput.

The client runs outside the container on the same two-vCPU guest as
the server. It uses eight concurrent sessions, two pgbench threads,
prepared statements and seed 42 for measured transactions. Each
read-only test has a one-second untimed warm-up. The read tests swap
order on alternate rounds. Mixed transactions run last. The driver
rejects a failed transaction, a nonempty initial history, a mismatch
between committed transactions and final history rows, a nonzero
server exit or a container left behind.

| Metric | Timed interval |
|---|---|
| PostgreSQL ready | From `docker run -d` through the first successful `SELECT 1` via the published loopback port. Includes client startup and retries at 10 ms intervals. |
| PostgreSQL exec | A separate `docker exec` running psql over a Unix socket for `SELECT 1`. |
| Published read | Five seconds of pgbench `select-only` via the published port. |
| Direct read | Five seconds of the same queries via the container's bridge IPv4 address. |
| Published mixed | Five seconds of pgbench `tpcb-like` via the published port. |
| Stop | `docker stop -t 20` with SIGINT, including PostgreSQL's shutdown checkpoint. |
| Remove | `docker rm` on the stopped container, excluding the intervening exit-code check. |
| Stop + remove | Sum of the two timings for each observation before computing medians or paired ratios. |

The runner records pgbench's transactions per second and average
transaction latency in milliseconds for each path. It excludes image
loading, dataset preparation, initial connection time from TPS and
the two full warm-up rounds. The direct path still crosses the bridge.
Compare it with the published path before attributing a throughput
difference to the database itself.

Use `--pg-pairs` with a baseline for a separate idle-service control.
It boots a single Nucleus guest, prepares the database once and keeps
containerd running. Each observation restarts the selected daemon,
checks its executable path and queries the engine before timing. The
previous build goes first in even rounds and the new build in odd
rounds. Both use the same seed. Each PostgreSQL instance handles the
readiness, exec and settings queries and then shuts down without the
transaction workload. This reduces variation in shutdown checkpoints.

## Method

All guests have two virtual CPUs, 4 GiB of RAM, a memory-backed root
filesystem and the KVM clock. Each runs one rootful stack. Docker uses
its default runtime and Nucleus uses the release build of `nucleusd`
with containerd, the packaged nerdctl and the Nucleus OCI runtime.
The driver verifies matching kernels, Docker clients, Compose versions
and image layers. All engines load the same local image before timing.

Two full warm-up rounds precede the recorded rounds. Only one guest runs
a workload at a time. In two-guest mode Docker runs first in even rounds
and Nucleus runs first in odd rounds. No outliers are dropped. Each [guest](engine_guest.py)
uses its own monotonic clock. Timings exclude VM boot, image loading,
rate-limit counter resets and the test driver's RPCs.

### Default workload

The following measurements use the small service image and exclude
daemon shutdown. The PostgreSQL workload keeps the engine running.

| Metric | Timed interval |
|---|---|
| Daemon | Start the stopped engine and its containerd with systemd until the first successful Docker client version query. Both retain cached images and filesystem state. |
| Detached | Start the Docker CLI through return of the ID for `run -d --network none … sleep 600`. This is the first launch after daemon startup. |
| Short job | CLI round trip for `run --rm --network none … true`. Background cleanup can outlast the CLI. |
| Short job with bridge | CLI round trip for `run --rm … true` with the default bridge, after the warm lifecycle timings. |
| Exec | CLI round trip for `exec ID true` in the detached container. |
| Compose | Start `compose up --pull never --wait` with a web service and a worker on a new bridge, then fetch the expected page through the published loopback port. Includes client startup and the first successful response. |
| SHA-256 | Hash a 1 MiB buffer 512 times in the running container. The runner verifies the digest. |
| Small I/O | Python loop with 250,000 one-byte reads from `/dev/zero` and writes to `/dev/null`. Includes interpreter overhead. |
| HTTP | Sequential requests per second for 300 validated five-byte responses from BusyBox httpd after 20 warm-ups. Each request opens a new connection. The client runs in the guest outside the container. |
| Warm create | CLI round trip for `create --network none … sleep 600` after Compose teardown. |
| Warm start | CLI round trip for `start ID` on the just-created container. Verify the running state outside the timer. |
| Forced removal | CLI round trip for `rm -f ID` on the running container. Check for an empty engine outside the timer. |

The [in-container timers](engine_runtime.py) exclude exec and Python
startup. HTTP throughput includes the client, network forwarding, web
server and connection setup. It measures one sequential client and
does not estimate peak concurrent throughput. Shared-host scheduling
and cache effects can affect the results. These measurements cover
rootful engines, local images and warm caches. They do not cover
rootless mode, privileged tasks, GPUs, builds or disk-intensive workloads.
