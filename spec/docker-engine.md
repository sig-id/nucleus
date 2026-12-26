# Nucleus Engine contract

The compatibility boundary is the Linux Engine HTTP API over a local Unix
stream socket. Clients can use DOCKER_HOST, a Docker context or the opt-in
default socket. Compose owns YAML parsing, dependency ordering, convergence and
scaling. No request may require a running Docker daemon. Standalone Nucleus
commands retain their own storage, defaults and CLI.

## Acceptance conditions

| ID | Required observation |
|---|---|
| E01 | With Docker service absent, a stock client negotiates the engine version. An unsupported API version fails before side effects. |
| E02 | Successful create reserves a unique name and returns a stable ID. Concurrent creates for the same name have at most one winner. A conflicting create cannot modify the winner. |
| E03 | A created container has no running process. Start uses Nucleus. No request selects an arbitrary host runtime. A successful wait reports the workload exit code, including nonzero exits. Removing a running container requires force. |
| E04 | Project and service labels survive list and inspect, including conjunctions of label filters. Repeating unchanged compose up preserves the IDs. Two projects using the same YAML own disjoint resources. |
| E05 | In the shared fixture, the client resolves web, reads its response through the private network and writes it to the shared volume. The published host port returns the same content. Health gates startup. The client's root is read-only and its memory.max is 67108864 bytes. |
| E06 | Three consecutive restarts of web each preserve its identity and restore healthy status. Scaling client to two creates a second container. Exec stdout, stderr and exit status remain distinguishable in non-TTY mode. |
| E07 | Engine restart preserves container identity and named volume contents. Ordinary compose down preserves named volumes. Down with -v removes the project's nonexternal volumes and leaves other projects intact. |
| E08 | A Dockerfile built with BuildKit produces an image that can be inspected and run through the same endpoint. |
| E09 | A failed operation produces a non-success status and JSON message before the response has started, or a stream error after it has started. A missing resource is distinct from backend unavailability. |
| E10 | Only trusted local principals can connect. Access to a rootful socket grants host administration including arbitrary bind mounts. The endpoint is never exposed over TCP. |
| E11 | Push a tag to a local registry, remove the local reference, pull it and run it. |
| E12 | A protected registry rejects anonymous push and incorrect login. Login allows push and pull. An independent empty client config and the logged-out client both fail to pull. No request config remains after completion. |
| E13 | Saving an image, deleting the tag and loading the archive restores a runnable image with that tag. |
| E14 | Copy a 256 KiB binary and its directory to and from a running container without changing any bytes. Tar pipes work in both directions. A missing source and a write to a read-only root fail. |
| E15 | Top lists the service process. Stats reports a nonzero process count, a prior CPU sample for a two-sample request and the kernel's 64 MiB memory limit. |
| E16 | Updating memory leaves the PID limit unchanged. Changing CPU and PID limits preserves memory. Restart retains the updated limits. |
| E17 | Three consecutive pairs of 5,000,000-byte stdin round trips must match byte for byte. Each pair tests stdout on success and stderr with empty stdout on exit 5. EOF reaches the process. Separate text streams retain their contents and status 5. A failed launch unblocks the client with status 125. |
| E18 | A detached stdin reader accepts a later attach. A running terminal observes a requested 41 by 103 window and a 35 by 82 window after container restart. A zero height is rejected. |
| E19 | Piped exec returns the input exactly. Run and exec with a terminal read a line, see a 38 by 97 window and return status 7. |
| E20 | Compose exec with a terminal reads user input from the stock CLI and returns the service process's output. |
| E21 | Reject a misspelled prune filter. Preserve a recent container under an age cutoff. Positive and negative label filters remove the selected exited ID and preserve a running peer, an excluded peer and an unrelated project. |
| E22 | A never-started container protects its network from both explicit removal and prune. The protection of that network and both kinds of volumes persists after workload exit and daemon restart. Preserve the three built-in networks. Remove an unused network once it meets the age and label conditions. |
| E23 | Default volume prune removes unused anonymous volumes from both volume create and a container mount. Preserve even a 64-digit hexadecimal named volume. With all enabled, remove only matching unused volumes. |
| E24 | Default image prune preserves a tagged build. A nonmatching label also protects the build. Pruning all unused images removes it and leaves every alias of the image referenced by a created container runnable. |
| E25 | System prune with a 24-hour cutoff preserves a recent container. System prune with volumes removes it and an unused anonymous volume, keeps a named volume and a tagged image, and succeeds again on the remaining state. |
| E26 | Before first start, copy a directory containing a 1 MiB binary file and a relative symlink. Compare bytes, file mode and link target. Copy directory contents using `/.` and require 404 for the same suffix on a file. Reject missing paths, malformed tar and a later entry under a nested mount before applying the first entry. Start and exit with 17. Round-trip tar via stdout and stdin, retaining the exit status. |
| E27 | Refuse writes to a read-only root and read-only directory bind. Copy from that bind to a writable named volume. Restart the daemon, compare the data, then start the container and compare inside it. |
| E28 | Pause PUT during upload. Starting the target must succeed before upload completion and the PUT must return 409. Repeat with removal and creation under the same name. PUT must return 404. Neither target may contain the uploaded file. |
| E29 | Connect a running client to a second bridge by full IDs. Require name-based HTTP, reciprocal host entries and consistent container and network inspection. Restart the daemon, attach a third network, disconnect the middle network, verify loss of reachability and reuse the gap. Preserve the client PID, primary address and unrelated interfaces. |
| E30 | Stop with eth1 absent and eth2 still attached. Verify release of the host-local address and removal of the task's NAT rules. Preserve the assignment across prune. On restart find the secondary on eth1, then disconnect and remove it. |
| E31 | Connect before first start, protect the assignment from prune and check the new interface on start. Disconnect after exit, delete the network and start without that interface. |
| E32 | Exhaust the allocatable range of a /30 bridge. A failed connect must leave the primary as the sole reported network and no eth1. Release the occupied address, retry and verify the address on eth1. |
| E33 | The stock Compose client reaches the web service by its configured network alias `store-api`. |
| E34 | Inspect two aliases before first start. Verify HTTP lookup on both primary and newly attached bridges, no cross-network alias entries, persistence across engine and task restarts, withdrawal on stop and disconnect, and fresh aliases on reconnect. |
| E35 | Replace a secondary alias while stopped and resolve it after start. Two containers sharing a primary alias produce two hosts entries. Removing one preserves the other. Removing the last withdraws both its primary and secondary aliases. |
| E36 | Stop the engine, let a container exit, then start the engine. Its alias must disappear from the remaining peer. Starting the container again republishes it. |
| E37 | Join a bridge by name and its full ID from different containers. Verify reciprocal name and alias visibility and inspect the canonical network key and ID. |
| E38 | Reject unusable and off-subnet addresses without creating a container. Inspect a fixed address before and after start, then compare the kernel interface, network inspect and a peer's alias entry. |
| E39 | Reject an occupied address with 409 and an off-subnet request with 400. Verify the current owner, interface list and peer records. Stop the owner, claim the address, demonstrate a failed restart and retry after disconnect. A dynamic reconnect must clear the request. |
| E40 | Connect a second fixed address live, restart the daemon and task, replace the secondary address while stopped and verify the new kernel address. |
| E41 | Run stock Compose with two explicit subnets and different `ipv4_address` values. Confirm both inside the service and in inspect before teardown. |
| E42 | Configure two addresses before start with a competing owner on the secondary bridge. After a failed start verify the primary lease is free and the competing lease survives. Remove the owner and retry successfully. |
| E43 | Let a process exit on its own, wait for lease withdrawal and start another container on its address. Sending SIGCONT must preserve the lease, the interface and the conflict on restart of the old owner. |
| E44 | Reject a custom gateway and an address outside the allocation range. Let the owner exit with the engine offline. After startup another container can acquire its lease. Removing the original owner must not release the new lease. |
| E45 | Query the embedded resolver directly over UDP and TCP. Verify case-insensitive aliases and container names, NXDOMAIN on an unrelated bridge, live secondary publication and withdrawal. |
| E46 | Two live replicas contribute distinct answers. Stop one and observe only the other. Restart the engine and the reader, checking the resolver unit and the resulting answers. |
| E47 | Attach the first custom bridge to a running container. Preserve search and ndots, forward to a test server binding wildcard port 53, then restore the original resolver on disconnect and verify unit cleanup. |
| E48 | A stock Compose client resolves both the service name and alias through 127.0.0.11 and gets the inspected web address. |
| E49 | Report added, changed and deleted paths, including spaces and a newline. Omit a mounted volume's file. Missing containers fail before a successful archive or changes response. |
| E50 | Commit a running container, verify its ID and continued execution, then run the resulting image. Preserve file changes and environment, apply command and label changes and exclude volume contents. Reject RUN. |
| E51 | Export running and stopped snapshots. Reimport stdin with a command, verify ordinary manifest.json content, file deletion and volume isolation. Commit an exited container and run the result. |
| E52 | Commit to a nested repository. Verify the newest history row's message, image identity, creation time and nonzero size with the CLI and HTTP. |
| E53 | Measure a volume and a writable layer with known data. Verify references, summary and verbose output, filter selection, legacy layout and invalid type rejection. |
| E54 | Run stock Docker and Compose with no endpoint overrides and no dockerd. Both socket paths resolve to the same mode 0600 inode. Stop removes the alias. A file, unrelated symlink or stale socket at the default path blocks startup and retains its identity. Startup succeeds after clearing the conflict. |
| E55 | Override and unset environment entries for one piped exec. Verify the working directory, exact output, stderr and status 42. A second exec sees the original environment. Reject exec while paused. A Compose exec with an override exits 24. |
| E56 | Request stdout and stderr separately from logs and exec. Each exec drains 1 MiB on the unwanted pipe, returns only the selected frames and reports status 37. Reject replay, malformed commands and empty log selections. Both kinds of nonterminal attach hide unrequested stderr and preserve status 9. |
| E57 | Start the unprofiled service with Compose up --wait. Read its file-backed config and secret and reject writes to both. Run a profiled job with piped input and an environment override, verify status 18 and automatic removal. Read logs and preserve the service ID through stop and start. |
| E58 | A foreground Compose project prints its output and returns status 23 via --exit-code-from. Use the daemon clock to replay its create, start, die and destroy events after teardown. Further filter by action, container name and project label. |
| E59 | Subscribe after create and before start. Read one historical create and live start, die and destroy records through the same connection. Verify exitCode, inclusive nanosecond boundaries and an idle subscription that terminates at its deadline. |
| E60 | Verify CAP_SYS_ADMIN is absent from ordinary exec, present for a privileged exec and absent again afterward. Verify privileged launch sees the VM RAM disk before and after restart. Reject hardened privileged creation and explicit rootless startup as host root. |
| E61 | Map a character device and a read-only block device. Require successful reads and a refused write on the block device. A bind of that disk requires a separate cgroup grant to read it. Reject missing nodes, ordinary files and hardened device mappings. |
| E62 | Select a synthetic CDI device by qualified name, GPU ID, count and all. Check the injected character node and selector environment. Reject a missing ID without leaving the container name occupied. |
| E63 | Compose maps a read-only device and selects a specific GPU via a deploy reservation. Verify the injected node, selection and recorded IDs. A separate privileged service sees the VM RAM disk. |
| E64 | Without a system containerd or dockerd, the chosen account can load and run images. The private socket is owned by that account with mode 0600. A second account cannot connect. Info reports rootless mode. |
| E65 | A privileged workload has CAP_SYS_ADMIN in its user namespace and maps UID 0 to the account's host UID. Privileged exec creates an account-owned file. Run and exec as UID 1 work. The privileged workload cannot see the VM RAM disk or read a visible root-only bind-mounted file. Reject device mappings, GPU requests and cgroup rules on the user endpoint. |
| E66 | Read the effective 64 MiB memory limit. Restart only the user engine, then verify the running container ID and named volume data are unchanged. |
| E67 | Run the Compose fixture through the user endpoint. Check shared storage, the user health timer, recovery after web restart, DNS alias resolution and the published HTTP port. Teardown removes the timer and forwarding. |
| E68 | Build from scratch with a local binary and a RUN step in the user BuildKit worker. Run the tagged image on the same private endpoint and verify the resulting file. |
| E69 | A PostgreSQL service and a client in separate containers share a project volume. The server creates its socket. The client can connect through the read-only mount and cannot create a file there. Both the socket and the Compose service name support authenticated queries. Each must reject an incorrect password. |

The reference workload is [engine-compose.yaml](../nix/tests/engine-compose.yaml),
shared with the existing Docker-backed OCI test. A mock server or a successful
YAML parse alone cannot establish E03–E08. Check the runtime independently of
client-visible metadata. The model below describes one container identity,
so recreating a removed name creates a new instance of the model.

The [Compose job checks](../nix/tests/engine-jobs.py) for E57 and E58
and the [privilege and device checks](../nix/tests/engine-devices.py)
for E60 and E61 run unchanged in two isolated VMs. Additional checks
for the Nucleus-specific runtime policies run only in the engine VM.
The engine VM provides the Nucleus service
and no dockerd. The [reference VM](../nix/tests/engine-reference.nix)
uses Docker with its default runtime. Both load the same local image
and use Compose from the pinned package set. Compare the required CLI
observations across the two systems. Container IDs and event times need
only be consistent within a run. This comparison covers those specific
workflows and does not imply parity for other client or server versions.

The [same-host PostgreSQL comparison](../benches/engine.md#same-host-postgresql)
checks E69 with `python3 benches/engine.py --pg-local --rounds 4`.
Only the server mounts the data directory. The application selects the
socket using the [overlay](../examples/postgres-local.compose.yaml) and
selects TCP with an explicit host. The engine must preserve both choices.
For the same application role, `inet_client_addr() IS NULL` must be true
on the socket and false on TCP. Both runs require zero failed pgbench
transactions, one new history row per committed mixed transaction and
a successful server exit. Throughput varies with host load and is
reported separately from these acceptance conditions.

## Scope and authority

The engine targets a single Linux machine with cgroup v2,
systemd, containerd, nerdctl 2.4 and the CNI bridge plugins. The optional
BuildKit worker must share the `nucleus` containerd namespace. Reserve that
namespace for this service. The CLI adapter receives a fixed namespace,
configured containerd address, private CNI configuration and nerdctl data
root. Container commands carry the selected OCI runtime as a fixed argument.
The service does not invoke Docker, shell-expand client arguments or listen
on the Docker socket by default.

### Reading live state

The packaged engine keeps a [read-only helper](../nix/nerdctl/query.go)
on private pipes and reuses its containerd connection. The daemon fixes
the executable, namespace, socket, CNI paths and data root at launch.
Ordinary requests specify one of container, image, volume or network and
either a string identifier for inspect or null for list. Size queries
still use a separate command. There is no response cache. Every read
observes the backend and container inspection still overlays the saved
Docker options by full ID.

Before create, `image-exists` may return `present` only after a current
containerd lookup of a normalized local tag, including implicit latest.
Digest references, missing tags, unrecognized replies and helper failures
fall back to ordinary image inspection, including short-ID resolution and
the missing-image 404. Creation still resolves its own image with pulling
disabled. Neither lookup grants a lease on the tag.

The [caller](../engine/src/query.rs) leases the helper for one complete
exchange. A cancelled exchange drops the process and the pipes. The
next reader cannot consume a previous reader's response. If the lease
is busy for 50 ms, perform an independent CLI read. On EOF, invalid
framing, a reply larger than 32 MiB, or a 12-second exchange timeout,
discard the connection and retry the read through the CLI. These limits
apply to the helper exchange only. Network and volume lookup errors
also retry via the CLI to preserve the individual diagnostics that
nerdctl otherwise writes to stderr. Never submit a mutation to this
retry path. An explicit alternate nerdctl executable uses the CLI.

Monitor each started task with containerd Tasks/Wait in the reserved
namespace using the full container ID and no exec ID. Require a
successful gRPC status before consuming the exit code. Fall back to
nerdctl wait on RPC failure. Both paths use the same event publication,
log drainage and automatic removal sequence.

### Container lifecycle writes

The packaged daemon starts one [lifecycle helper](../nix/nerdctl/lifecycle.go)
on the first eligible write. It owns a separate containerd client and
separate pipes from the read helper. Only the daemon's mutation queue
may submit one of the following operations. No HTTP field selects a
backend command, an executable or a connection.

| Operation | Input | Successful acknowledgement |
|---|---|---|
| Create | Validated local create plan, including `--pull=never`, a `--` boundary, image and argument vector | Newly allocated full container ID |
| Start | Full ID for a detached start | Same full ID |
| Stop | Full ID and explicit grace period of 0 through 60 seconds | Same full ID after stop and cleanup |
| Remove | Full ID and independent force and anonymous volume flags | Same full ID |
| Release | Full ID for the stopped-task network cleanup check | Same full ID |

Every create uses fresh flags. Parse the plan before adding the daemon's
inherited flags. Discard the per-request context after each operation.
Interactive launches retain their dedicated stream process. An explicit
alternate nerdctl binary uses the existing command path.

After resolving a name or prefix under the mutation lock, load the
container by its full ID for start, bounded stop and removal. Do not match it against
another container's name. Forced removal must report a backend failure
before the daemon drops its saved create options or publishes a destroy
event. Detached starts use the daemon's exit monitor. Only attached
starts need the additional wait channel in the start command.

An explicit stop with a grace period of at most 60 seconds reserves the
rest of the helper's 120-second budget for cleanup. Preserve zero as
immediate termination. For a positive grace period, use the configured
stop signal and escalate only when necessary. Remove the health timer
before signalling, wait for task termination, then release the stopped
task's networks and port reservation. Other timeout forms and stops
without an explicit timeout use the standalone command, preserving the
container's own timeout. Never retry a submitted stop after a lost reply.

The [packaged hooks](../nix/nerdctl/tasks.patch) retain createRuntime
for all network modes. For containers in the engine namespace with
exactly one `none` or `host` network, no port mappings and no backend
auto-removal, omit nerdctl's postStop hook. Such containers cannot add
bridge endpoints. The container owns its name across task exit and
restart. Container removal releases it through the ordinary name store
and still performs snapshot, volume, hosts and health timer cleanup.
The engine implements Docker's `--rm` through this same removal path
after foreground readers finish or the 30-second deadline expires.
Bridge networks retain postStop.

The daemon submits each write at most once. After a create body is
received, or a start or removal is accepted, a disconnected HTTP peer
does not cancel the operation or its metadata updates. Validate the
response before reusing the helper. On a broken pipe, mismatched ID,
invalid framing, or 120-second timeout, discard the helper and fail the
request. Never retry the write through either backend. A lost reply
leaves the outcome uncertain. Clients should inspect state before
issuing a new request. The next independent operation may start a new
helper. Reads remain available while a write is in progress.

| State | Owner | Recovery rule |
|---|---|---|
| Images, snapshot references, tasks and exit codes | containerd | Enumerate live resources on startup. No import from the native snapshot store. |
| Mount data, port mappings, networks, IPAM, logs and health timers | nerdctl, CNI and systemd | Reinspect the backend for every read. No second allocator. |
| Original create options | engine.db, SQLite WAL under the data root | Key by full container ID. Overlay the request on inspect to recover Docker fields absent in backend output. |
| Waiters, exec handles and event streams | nucleusd process | Disconnect on restart. A client must inspect and resubscribe. |
| Interactive console and its readers | nucleusd process | A container restart allocates a new console. A daemon restart loses live console attachment state. |
| Project definition, dependency order and desired replica count | Compose client | Reconcile by project labels and configuration hashes. |

The state lock and socket lock are exclusive for the lifetime of the process.
Only reclaim a socket that has refused connection. Symlinks, regular files
and live listeners must not be replaced. The endpoint is created with a
restrictive umask and mode 0600. Use trusted, service-owned parent directories.
A process with this access can manage all projects. The hardened runtime
option applies to newly created containers. Changing the default does not
retrofit existing containers. BuildKit is a separate service with
its own policy.

The NixOS module defaults both `installClient` and `dockerSocket` to false.
The former installs Docker CLI and Compose. The latter requires exclusive
use of `/run/docker.sock` and conflicts with the Docker service and Podman's
Docker socket. Before launch, create a symlink to `/run/nucleus/docker.sock`
without replacement. Only an existing symlink with exactly that target
can be reused. On stop or startup failure remove only that same alias.
The parent directory must be writable only by trusted administrators.
The two paths share credentials, API state and permissions. This does
not import data from other engines or change client context selection.

### Rootless service

With `services.nucleusd.rootlessUser` set, the NixOS module installs user
units for one configured normal account. It does not enable a system
containerd, a system engine, the default socket alias or global IP forwarding.
The user needs an active systemd user session, delegated cgroup v2,
unprivileged user namespaces, newuidmap and newgidmap with subordinate
UID and GID ranges. The test account has 65,536 of each, as in the
[Docker rootless prerequisites](https://docs.docker.com/engine/security/rootless/).
The module loads the networking kernel modules.

The [launcher](../nix/engine-rootless.sh) starts a private containerd
under RootlessKit. Copy-up mounts separate runtime and CNI paths.
The API process and optional BuildKit worker enter the same user,
mount and network namespaces. The rootless worker disables CDI.
The launcher requires a nonzero parent
UID. The engine rejects explicit `--rootless` startup unless the kernel
maps namespace UID zero to a nonzero owner. GET /info includes
`name=rootless` in SecurityOptions. Namespace root is the selected host
account. File access, including bind mounts, remains subject to its
host permissions. Access to the socket grants that account's authority.

Runtime files are under `$XDG_RUNTIME_DIR/nucleusd`, including
`docker.sock`, `containerd.sock` and optionally `buildkit.sock`.
Persistent state is under `$XDG_DATA_HOME/nucleusd`, defaulting to
`$HOME/.local/share/nucleusd`. The API service can restart independently
of its backend. The contract makes no live-restore guarantee across
loss of the user manager or RootlessKit namespace. Networking uses
slirp4netns and RootlessKit's builtin port driver with host loopback
access disabled. E67 exercises an unprivileged host port.

### Privilege and device requests

| Request | Rootful | Rootless | Hardened |
|---|---|---|---|
| Privileged create | Backend privileged mode including host devices | Namespace privilege without enumeration of host devices | Refuse |
| Privileged exec | Request expanded capabilities for that process | Same operation within the user namespace | Refuse |
| Devices, DeviceCgroupRules, DeviceRequests | Translate as below | Refuse | Refuse |

Privileged mode is for trusted workloads. [Docker's run documentation](https://docs.docker.com/reference/cli/docker/container/run/#privileged)
describes the host authority it can grant. An exec does not change the
saved launch policy or grant access to new device nodes. The service
default and the requested runtime can each enforce hardening. Persist
service-enforced hardening at create so changing the default cannot
authorize a privileged exec on that container. Require a known ordinary
runtime for privileged exec. A backend runtime that cannot be identified
as `nucleus` is insufficient.

Privileged must be a JSON boolean when supplied. The three device fields
must be arrays. Omitted or null fields request no additional authority.
Return 400 for malformed field types and 501 for disallowed grants.
Validate before invoking backend create. An accepted privileged exec
reports `ProcessConfig.privileged` as true on exec inspect.

- Devices maps existing character or block nodes between absolute paths.
  This engine checks the source during create and returns 400 for a
  missing node. The pinned Docker reference accepts create for a missing
  node and fails on start. Both reject a run using a missing node or
  ordinary file. Make the device available before creating the container.
  Reject traversal components, separators that could introduce extra
  backend options and duplicate targets. CgroupPermissions is a nonempty
  subset of `rwm`, each letter at most once. Device access rules apply to
  major and minor numbers. They do not restrict a broader preexisting
  grant, including that of a privileged container.
- DeviceCgroupRules accepts a type, major:minor pair and access mask.
  Types b and c accept decimal numbers or wildcards. Type a requires
  two wildcards. A cgroup rule alone does not create a device node.
- A DeviceRequests entry with Driver `cdi` takes explicit
  `vendor/class=device` IDs without counts or capabilities. Each
  component and each GPU ID starts with an ASCII letter or digit.
  The remaining characters can also include dots, hyphens and underscores.
  Each request accepts at most 256 distinct IDs. Only
  administrator-provided CDI definitions are trusted. Those definitions
  may include other OCI edits, including mounts and hooks.
- For GPUs require Capabilities `[["gpu"]]` and either distinct IDs or
  count -1 (all) or 1 through 256. A count selects IDs starting at zero.
  Empty Driver uses nerdctl vendor detection. Explicit `nvidia` and `amd`
  select the corresponding vendor's CDI gpu class without substitution.
  Missing CDI devices fail creation. Driver options, additional capability
  combinations and legacy vendor runtimes are outside this contract.
  See [Compose GPU reservations](https://docs.docker.com/compose/how-tos/gpu-support/).
  The VM fixture uses synthetic selectors and /dev/zero. It verifies OCI
  injection and CLI translation. Hardware acceleration remains untested.

The [authority model](EngineAuthority.tla) checks 51 states across both
owners, launch and exec requests, saved hardening and changes to the
service default. It abstracts user namespace enforcement and device
injection. The [negative checks](../nix/tests/engine-authority.py) run
three temporary model variants. Removing the host-only device guard must
violate LocalOnly. Removing `frozen` from the exec guard must violate
Hardened. Retaining the grant on return must violate NoLeak. Each run
must report the named invariant. E60 through E67 independently check
effective Linux behavior.

## Lifecycle and failures

The [ownership model](EngineOwnership.tla) checks two writers competing
for one name over three distinct IDs, including compensation and crashes
between the backend and metadata writes. It models the lock as a single
writer, assumes durable atomic writes in each store, and allows a crash at
every step. It checks exclusivity, absence of resurrected IDs, correct owner
visibility and durability of acknowledged creates until deletion. It permits
orphaned metadata. It makes no claim that an in-flight request is retried.

The [Intent model](../intent/engine.intent) generates the
[Apalache module](../formal/tla/NucleusEngine_Engine_Lifecycle.tla).
An identity is a full container ID. A name can be reused after deletion.

| Source | Operation | Target | Observation |
|---|---|---|---|
| absent | create | created | 201, ID, no process |
| created or exited | start | running | 204, or an immediate exit observable through wait |
| running | exit | exited | workload status available |
| created or exited | remove | removed | 204, subsequent inspect returns 404 |

Pause is a substate of running. Restart expands to exit and start. Forced
removal expands to exit and remove. A rejected request has no successful
transition. A duplicate start or stop of an already stopped container
returns 304. Conflicting operations return 409. The lifecycle abstraction
does not require eventual exit. The environment can keep a workload alive
indefinitely.

All create, name change, start, stop, restart and deletion operations share
one writer lock. Stopped-container archive operations also hold it during
local filesystem access. Other reads, event streams, exec and wait do not
acquire it.
Creation checks name and image, uses pull policy never, then inserts metadata
before acknowledging. A failed metadata insert triggers compensating removal.
The backend and SQLite cannot commit atomically. A crash between the two
writes can leave a backend container without supplemental metadata or an
unused metadata row. An inspect must never use stored metadata alone as
evidence that a container exists.

For a running container with a command health check and no completed
probe, inspect reports starting. Only the backend can transition it to healthy
or unhealthy. Before restarting a health-checked workload, the engine stops
the old task, then stops its transient systemd timer and probe service. This
lets the next probe reuse the unit name derived from the container ID.
The packaged backend schedules rootless probes with the account's
systemd user manager. Each timer carries the private RootlessKit state
directory so the probe enters the same namespaces as the backend.
Stopping, restarting and removing the container use that user manager.
When no hostname is supplied, the Compose service name becomes the
container hostname. The packaged nerdctl updates the hosts file for
peers on each shared bridge, including [network aliases](#network-aliases).

## Wire protocol

Accept unversioned paths and the v1.44 through v1.52 path prefixes for the
subset below. Version headers indicate negotiation bounds. They do not imply
full endpoint or field parity. JSON control bodies are limited to 4 MiB.
Load streams image bytes to the backend. Unknown operations return 501.
Disk usage varies by negotiated API version as described below.

### Request and result rules

- Create requires a locally available image. A client can issue a separate
  pull and retry. The server passes the image and command after the option
  terminator. It accepts only the default runtime, `nucleus` and
  `nucleus-hardened`. A client cannot disable a service-wide hardened default.
- Client labels use string values. The prefixes `nerdctl/`, `containerd.io/`
  and `dev.nucleus.` are reserved. Label filters combine by logical AND.
  A bare key tests presence and a key with a value tests exact equality.
  Values in each other filter group combine by OR. Unknown filter keys
  match nothing. Container lists omit stopped containers unless all is set.
- Create returns 201 with a full 64-digit hexadecimal Id and a Warnings
  array. Successful lifecycle mutations return 204 without a body. A wait
  returns 200 and an integer StatusCode. A workload exiting nonzero is a
  successful wait. An exec ID is single-use and scoped to the daemon process.
- Invalid control JSON or a rejected API version returns 400. A missing
  resource returns 404, a name collision returns 409, and an unsupported
  operation returns 501. A recognized connection failure returns 503.
  Unclassified backend errors return 500. The JSON error object contains
  a message string. Backend error classification depends on nerdctl
  library errors and CLI diagnostics.
- Creation and removal are serialized, including across projects. In the
  two-project test only the first project publishes port 8081. The second
  uses the same file with a port override. Writes to one project's named
  volume must remain invisible to the other. Deleting the first project
  must preserve the second project's web ID and stored marker.

### Implemented routes

| Resource | Methods and paths |
|---|---|
| Engine | HEAD and GET /_ping, GET /version, /info, /events, /system/df |
| Containers | GET /containers/json, /containers/{id}/{json,logs,stats,top,changes,export}, POST /containers/create, POST /containers/{id}/update, DELETE /containers/{id} |
| File copy | HEAD, GET and PUT /containers/{id}/archive |
| Lifecycle | POST /containers/{id}/{start,stop,restart,pause,unpause,kill,rename,wait,attach,resize} |
| Exec | POST /containers/{id}/exec, POST /exec/{id}/{start,resize}, GET /exec/{id}/json |
| Images | GET /images/json, /images/get and /images/{ref}/{json,history}, POST /auth, /commit, /images/{create,load}, /images/{ref}/{tag,push}, DELETE /images/{ref} |
| Networks and volumes | GET collection, GET member, POST collection/create, DELETE member |
| Network membership | POST /networks/{id}/connect and /networks/{id}/disconnect |
| Cleanup | POST /{containers,networks,volumes,images,build}/prune |
| Buildx | POST /grpc and /session with h2c upgrade |

Non-TTY output frames contain a one-byte stream number (1 stdout, 2 stderr),
three zero bytes, a four-byte unsigned big-endian payload length and the
payload. TTY frames omit the header. A wait must flush HTTP headers before
blocking because a client can subscribe before starting the container.
When a start fails the start request returns the backend error and
pre-start waiters are released with status 125. Automatic removal waits up
to 30 seconds for attached readers to drain.

Buildx uses a bidirectional session to transfer the build context, credentials
and other client resources. The adapter maps the HTTP upgrade to BuildKit's
Control.Session messages and forwards the control RPCs to the local worker.
It translates the Docker driver's moby exporter to the image exporter and
canonicalizes the tag for lookup in containerd. Solve accepts a single
uncompressed gRPC message of up to 16 MiB. Context files travel separately.

### Events

GET /info and /version report SystemTime as a UTC RFC 3339 timestamp.
Compose can sample this clock before attaching and subscribing. GET /events
returns newline-delimited JSON. Each record carries the resource type,
action, actor ID and attributes, local scope, Unix seconds and nanoseconds.
Container death includes the workload exit code as a string attribute.
This is a stream of engine observations. It omits changes made directly
in containerd and does not synthesize every Docker event type.

The server accepts optional `since` and `until` bounds as RFC 3339 or
nonnegative Unix seconds with up to nine fractional digits. Invalid
bounds return 400. Apply both bounds inclusively to the record timestamp.
Without `since`, subscribe only to new events. With `since`, send matching
retained records first, in publication order. Select the replay window and
subscribe to live events under the same lock as publication, then release
it before network I/O. Apply the same type, scope, event, container and
label filters in both phases. An idle stream ends at `until`.

Retain at most 256 records and 8 MiB of encoded history per daemon.
Evict the oldest records first. A request predating the retained window
receives the available suffix. The live broadcast queue holds 512 records.
If a reader falls behind that queue, terminate its body with an error.
After daemon restart, inspect the current state and subscribe again.

The [event model](EngineEvents.tla) checks every selection of five
publications with capacity two. At any snapshot point the delivered
prefix and remaining queue must concatenate to the selected history at
that point followed by selected live publications. This checks ordering,
omission and duplication across the subscription boundary. The finite
progress property assumes weak fairness, a connected reader and no
live queue overflow. The model abstracts clock values and byte limits.

### Interactive sessions

OpenStdin or Tty selects a live session. A client can subscribe to output
before start and queue input while Docker is waiting for the start response.
Each start owns its backend process. An attach request that supplies stdin
can send input when the container has OpenStdin. The daemon does not signal
the container on reader disconnect. An attach to a live session observes
new output. It does not replay historical logs.

Each nonterminal attach or logs request selects stdout and stderr separately
with the corresponding query flags. Logs requires at least one selection.
Exec takes its selection from AttachStdout and AttachStderr at creation.
Read both pipes to EOF even when dropping unselected output. Terminal
streams are already merged, so either selection returns the combined bytes.

Create and exec take environment strings in client order. A bare key
removes the inherited entry, `KEY=` sets an empty value and `KEY=x=y`
sets the value `x=y`. The packaged helper never resolves a bare key
against the daemon environment. Exec overrides apply only to that
process. A working directory override must be absolute. Store the
immutable target ID, executable, arguments and stream choices on the
exec handle. Reject a second start with 409. Inspect reports the process
configuration and the exit status without exposing environment overrides.
For a successful backend launch preserve the workload's exact exit status.
Backend failures can still yield status 1.

The [exec model](EngineExec.tla) checks an uninterrupted nonterminal
session. Each pipe has one pending chunk. Exit may race with draining
and forwarding those chunks. Check all four selection masks, including
discarding both outputs. Only selected chunks can enter the output queue.
Publish the observed exit status after both pipes and the writer queue
drain, before closing the client connection. Eventual close assumes
the child exits and the reader keeps making progress. The model assumes
weak fairness of the next step and omits transport errors and timeouts.

For nonterminal input, the daemon queries containerd's Tasks.Get in the
nucleus namespace and writes to the task's stdin FIFO. A half-close with
StdinOnce closes that FIFO and calls Tasks.CloseIO. The daemon checks that
the FIFO path still matches under the lifecycle writer lock before sending
CloseIO. A nonterminal reader receives Docker-framed bytes. Workload output
is opaque, including stderr that resembles a backend diagnostic.

Process exit and output EOF are separate events. An attached start must
drain both output FIFOs before the backend exits, even on a nonzero status.
The [packaged backend](../nix/engine.nix) patches nerdctl 2.4.2 to wait for
those readers and preserve the single task's exit code. For a nonterminal
start the daemon passes a dedicated write descriptor in NUCLEUS_STDERR_FD.
The backend consumes this setting and marks the descriptor close-on-exec
before spawning the logger. Only workload stderr enters that pipe. Backend
diagnostics go to the service journal. A logging failure can still leave
historical logs incomplete.

The logging process can start before the task is visible in containerd.
In the engine namespace, retry a missing task every 10 ms for the first
100 ms, then every 100 ms. Register the task wait as soon as lookup
succeeds. Seeing output and a missing task can signal that the task has
already disappeared only after the initial 100 ms grace period. This
change leaves the logger lock and final stream drainage in place.

The [short-job model](EngineShortJob.tla) covers one successful
nonterminal `--rm` launch with two pre-start subscriptions, one for
each stream. The final fragments may be saved before or after exit.
The logger may discover the task after exit. Its lock must remain
held until both fragments are saved. A connected reader can send its
fragment earlier but can finish normally only after that lock opens.
Until the reader deadline, removal requires delivery or disconnect
for each subscription. The name stays reserved until removal on
the `none` and `host` paths described above.

The model represents the deadline as an event. It checks eventual
removal under weak fairness assuming the task eventually exits, the
backend operations succeed and the daemon stays up. It does not bound
wall-clock latency or guarantee delivery to a stalled client. The VM
suite separately checks both byte streams, including fragments without
newlines, status 37, name conflicts after stop and reuse after removal.

A standalone build requires this same backend contract. The flake exposes
the patched helper as `nucleusd.nerdctl`. Stock nerdctl 2.4.2 can truncate
output on process exit and does not implement the separate stderr pipe.

A terminal session uses a Linux pseudoterminal in raw mode for the backend
client. All three workload streams share the container's terminal. The
initial size is ConsoleSize in rows and columns, with a fallback of 24 by
80. Resize accepts h and w in 1 through 65535. It schedules a window
change and returns 200. The latest requested size takes precedence.
The terminal driver delivers SIGWINCH to the backend process group.
An invalid size returns 400. A resize without a live session returns 409.

Input and each output reader have 32 queued chunks apiece. A sender waits
for an output reader to catch up and drops the subscription if its queue
stays full for 30 seconds. A replacement console owns a fresh reader group.
Backend cleanup must compare group identities before removing the entry.

The [console model](EngineConsole.tla) checks three process generations
for the same ID, two subscribers, early attach, detach, EOF, restart and
delayed completion of a previous generation. It assumes fresh FIFO paths
and atomic generation checks. It checks that delayed CloseIO cannot close
the replacement's input and delayed cleanup preserves current readers.
Each process has a separate pending flag per output stream. Exit can
precede the last drain. NoTruncation requires a live or retiring backend
for every unread tail. Removing the drain guard from Finish yields the
counterexample Start, Write, Exit, Finish. This is a safety check. It does
not prove eventual delivery or model byte counts, transport timing or
kernel terminals. E17 through E20 exercise those observable behaviors.

### Registry credentials

POST /auth verifies a username and password with the backend. The password
goes over stdin. The client remains responsible for remembering credentials
and performing logout. A backend login failure returns 401 and a generic
message. This also covers some backend connection errors.

Pull and push decode the URL-safe base64 X-Registry-Auth header. A supplied
server address must match the registry in the image name, including its
port. Docker Hub's conventional host aliases map to the same key. Missing
credentials mean anonymous access. A supplied registry bearer token is
unsupported. The adapter accepts only credential fields and never runs
a client-specified credential helper. The login and transfer operations
each get a fresh DOCKER_CONFIG directory under the service's private
runtime directory. They do not read a previous client's credentials.

The [registry model](EngineRegistry.tla) considers two clients, two
registries and two reusable directories. It allows overlapping requests,
anonymous access, cancellation, completion and service reset. It checks
exclusive use, credential binding to the requesting client and registry,
and cleanup before reuse. The model assumes successful directory removal
on release and a clean runtime directory on service reset. It does not
model registry transport, backend redirects, filesystem failures or memory
erasure. The packaged systemd service owns /run/nucleusd. A standalone
process uses its socket directory when RUNTIME_DIRECTORY is unset. After
an abrupt standalone exit, temporary credentials may require manual cleanup.

### Network membership

Resolve a network name or ID and the JSON `Container` name or ID under
the lifecycle writer. Pass the full container ID and canonical bridge
name to the packaged nerdctl extension. A successful operation returns
200 and publishes one network event with the action, network ID, name,
driver and full container ID. Disconnect accepts boolean `Force`. It
does not override endpoint ownership checks.

| Condition | Result |
|---|---|
| Missing or empty identifier, invalid body shape or nonboolean Force | 400 |
| Unknown network or container | 404 |
| Already connected, already disconnected, paused or transitioning | 409 |
| Primary network removal, shared namespaces, host or none mode, legacy container-wide IP settings, published ports or nondefault endpoint options | 501 |

The supported unit is an additional local bridge with a dynamic or [static IPv4](#static-ipv4) address.
The first configured bridge is primary. Reject requested
IPv6 or MAC addresses on connect, links, driver options and nonzero gateway priorities.
Create resolves hexadecimal network references to canonical names before
handing them to the backend. Exact network names take precedence over
ID prefixes. Reject duplicate endpoint keys resolving to one network.
Use a task
created with this package so that its OCI hooks understand live changes.

1. Read the network label and OCI annotation from containerd and require
   agreement. The ordered list drives the next start. A single containerd
   update writes both fields. Removal and prune consult the label even
   when there is no live task. A create request cannot reinstate a removed
   endpoint during inspect.
2. For a created or exited container, update membership and endpoint annotations in containerd only. Hold the
   CNI hook lock in either case. For a live task, pin its network
   namespace by descriptor and recheck the task PID and running state.
   Invoke ADD or DEL for the affected interface alone. Secondary bridges
   carry directly connected traffic. The primary owns the default route
   and outbound masquerading. Refresh nerdctl hosts metadata
   and peer hosts files before committing the containerd record.
3. Keep the current task's interface names stable. Reuse the lowest free
   index on connect. Record cleanup responsibility before ADD and keep
   it until DEL succeeds. The post-stop hook reads this per-task mapping
   because its original bundle predates live changes. Explicit stop and exit
   cleanup use the same mapping. These paths remove address rules
   during CNI teardown because containerd can defer the post-stop hook
   until task deletion. The hook deletes the chains. Cleanup parses
   iptables rule arguments and executes deletes directly without a shell.
   At next start use the compact ordered list. Secondary indexes and
   dynamic addresses may change.
4. Complete the writer operation after client disconnect. On a reported
   failure after a CNI change, attempt compensation. A reverse ADD reuses the original
   static request. A dynamic address may change. CNI, hosts updates and containerd do not
   share a transaction. A crash, partial plugin failure or ambiguous
   commit can require manual reconciliation. Do not infer continuous
   connectivity or crash atomicity from a successful steady-state test.

**First bridge start.** Only the rootful create path may mark a newly
generated ID as unused. Write its namespaced ID and Linux boot ID to
`nucleus-first-start` in the private state directory before publishing
the container. Under the CNI lock remove the marker before trying ADD.
Only an exact match and successful removal allow skipping the preliminary
DEL. Absence, invalid content, an earlier boot or an unavailable boot ID
require DEL. Failure to remove a present marker aborts setup. Never
reissue the marker for a retry or restart. Retain rollback after failed
ADD and normal cleanup on exit. This assumes private state cannot be
rolled back independently during one boot.

For the standard rootful bridge chain, omit plain tuning only without
a MAC request, and omit the default portmap plugin only without port
mappings. Preserve configured variants, the bridge, IPAM, firewall and
plugin order. The [private CNI build](../nix/cni/restore.patch) can
install the per-container IPv4 masquerade chain and single-port DNAT
chain in separate `iptables-restore --noflush` transactions. Each must
create its own chain and append its parent reference last. Never flush
an existing chain.

**Reusing shared firewall rules.** Evaluate the following conditions
on every eligible ADD under the CNI lock. A prior successful start
provides no evidence about current host firewall state.

* For a single IPv4 port mapping with internal SNAT, check the generated
  mark and masquerade rules, the jump from POSTROUTING and the two
  LOCAL jumps from PREROUTING and OUTPUT. Include all five checks before
  creation of the private DNAT chain in the same restore input. Keep
  upstream setup for external mark chains or custom IPv4 conditions.
* For the iptables backend, a single IPv4 address, the default admin
  chain and `same-bridge` isolation, inspect CNI-FORWARD first. A failed
  read or a possible existing rule for this address requires ordinary
  duplicate checks. Otherwise check both forwarding and administrator
  jumps, the isolation jump, both bridge-specific rules and both
  terminal returns. Only then append the destination conntrack rule
  followed by the source rule in one filter transaction.
* Use `-C` for shared rules and preserve their positions. A missing
  check target, unsupported syntax or failed restore requires ordinary
  plugin setup. Retain backend selection, cold initialization, repair,
  other isolation policies and teardown. Never flush an admin chain.
  Each restore has one table and one commit. The snapshot and restore
  assume CNI writers respect the lock. Independent host firewall edits
  can race a start.

The rootful VM test removes the OUTPUT jump and the second-stage drop
rule, checks that both return and sends HTTP through the published port.
It also checks that an admin rule survives, that a half-installed
address pair becomes exactly one pair and that removal releases both.

**Repeated bridge cleanup.** Explicit stop and the exit monitor can
finish network teardown before containerd runs postStop. Under the
CNI lock, the rootful engine records the namespaced ID and effective
ordered network list, including holes, after CNI DEL and rule cleanup
return success. The record lives in the container's private state
directory. Its only effect is to suppress another DEL for the exact
same ID and network list in postStop. Missing, unreadable or mismatched
records require the normal DEL. A failed record write is therefore
recoverable. Rootless postStop always performs its ordinary cleanup.
Retain final firewall, hosts, name and port cleanup in either case.

Under the same lock, createRuntime must invalidate the record before
adding any interfaces, even when a restart reuses every network and
the same container ID. Failure to clear a present record fails setup.
E30 checks the saved gap, lease release, rule cleanup, restart and
invalidation. These rules assume the private state directory is intact.

The [release model](EngineRelease.tla) checks two successive tasks
using one container ID in both rootful and rootless mode. It permits
missing explicit cleanup, loss of a successful cleanup record and
interruption during ADD with a stale lease. Assume required recovery
and final DEL succeed. Every ADD must begin without a lease or fresh
marker, and postStop must leave no active lease. Progress assumes weak
fairness of the next step and eventual successful ADD if retried
infinitely often. The VM checks the first start, both NAT references,
teardown, restart, failed ADD (E42) and recovery of a stale lease.

The [network model](EngineNetwork.tla) checks two optional bridges in
addition to a fixed primary, including stopped changes, pruning and
successful compensation. It checks that assignments reference existing
bridges, every live interface is covered by cleanup, and a surviving
interface retains its index. It abstracts address allocation, hook
failures and changes made outside the engine.

### Static IPv4

Create reads `NetworkingConfig.EndpointsConfig[network].IPAMConfig.IPv4Address`.
Connect reads `EndpointConfig.IPAMConfig.IPv4Address`. An absent, null or
empty address requests dynamic allocation. Require a plain dotted IPv4
address on a user-defined local bridge. Reject malformed addresses,
unspecified, loopback, multicast, link-local, network, broadcast, gateway
and out-of-pool addresses with 400. Use the bridge's inspected subnet,
gateway (default first host) and optional `IPRange`. This subset requires
a fixed address inside the allocator's range. Nonempty link-local lists,
unknown IPAM fields, IPv6 on connect and multi-network static IPv6 return
501. Single-network create retains the backend's `--ip6` passthrough.

The OCI annotation `dev.nucleus.network-ipv4` maps canonical network
names to requests. Limit the serialized map on create to 64 KiB.
Inspect reports the request as `IPAMConfig.IPv4Address` even while stopped.
Only the live interface supplies `IPAddress`. Disconnect deletes the request
in the same record update as membership. Reattaching without an address
must not recover a previous request from the initial create body.

Create and stopped edits acquire no lease. At task start and live connect,
pass each request in `args.cni.ips` to that bridge's host-local allocator.
Never fall back to a dynamic address on conflict. A live conflict returns
409, leaves the owner's lease intact and publishes no new endpoint.
Stop and live disconnect release the lease. Restart asks for the configured
address again and can fail if the address is now occupied. A failed start
must release any other leases obtained during that attempt.

A signal alone does not prove the task exited. Confirm exit under the CNI
hook lock before releasing its addresses. For natural exit the monitor
does this asynchronously. An exited container may still hold a lease when
a wait request returns. Retry cleanup at daemon startup and before editing
an exited container, while the old membership still names every bridge.
Use the task's published hosts metadata to skip redundant cleanup after
successful withdrawal. A late waiter observing a running task skips it.

The [address model](EngineAddresses.tla) covers two tasks, two bridges
and two candidate addresses per bridge. It checks exclusive ownership,
agreement between requests and leases, and isolation of the other task
across stopped edits, live changes, starts, pending exit cleanup and
secondary conflicts.
It abstracts allocation order, successful cleanup and the lifecycle writer.
It does not cover plugin crashes or external changes to CNI state.

### Network aliases

Accept aliases from `NetworkingConfig.EndpointsConfig[network].Aliases`
on create and `EndpointConfig.Aliases` on connect. Require user-defined
bridges. Null or omitted aliases mean an empty list. For arrays, retain
the first occurrence of each string in client order. Require 1–253 ASCII
bytes per name, with nonempty dot-separated components made of letters,
digits, underscores or hyphens. Reject malformed arrays and invalid names
with 400 before mutation. Limit the combined JSON annotation on create
to 64 KiB so it fits in one argument. Reject aliases on built-in networks
or shared namespaces with 501.

**Configuration.** The OCI annotation `dev.nucleus.network-aliases`
maps network names to alias arrays. Container inspect reads the current
endpoint's array from the spec, including when stopped. Disconnect deletes
its entry in the same containerd update as the network assignment. A new
connect replaces it. Never restore aliases from the original SQLite create
request. An absent alias array can be reported as null.

**Publication.** On start or live connect, the hosts store associates the
endpoint's aliases with its address. For each peer sharing the network,
write those aliases on the matching address line in the managed section
of `/etc/hosts`. Do not copy aliases between endpoints on a multi-homed
container. Separate containers sharing a name retain independent records.
Existing hostname, container name and extra-host behavior still applies.
Direct DNS queries use the [embedded resolver](#embedded-dns).

**Withdrawal.** Live disconnect updates peer files during the operation.
A stopped change modifies configuration only. On exit the engine schedules
withdrawal and on engine startup it revisits exited containers. A delayed
worker checks the current task under the CNI hook lock and skips a live
task. Readers can see old entries while exit processing is pending. The
normal post-stop hook and container removal also clean up. Failure to
update a peer file can require a later refresh.

The [alias model](EngineAliases.tla) checks two replicas sharing one
primary alias and independently attaching to a secondary bridge with one
of two other aliases. It covers edits, exits, restarts and deferred
withdrawal. It checks isolation, live and withdrawn records, and independence
between replicas. It assumes successful storage operations. There is no
bound on time to withdrawal.

### Embedded DNS

The packaged backend runs one dnsmasq service per task with at least one
user-defined bridge. It enters the pinned task network namespace and
refuses the host namespace. In rootful mode a dynamic service user
reads its generated zone through a read-only bind mount. In rootless
mode the account's user manager enters the owning user and task network
namespaces and drops the capability bounding set before starting dnsmasq.
The resolver reads the account's generated zone. The process uses a free
high port. Local UDP and TCP output addressed to `127.0.0.11:53` is
redirected in that namespace. An application can still bind its own
wildcard port 53. Resolver startup must complete before enabling the
loopback nameserver. A failed live attach attempts to restore the old
view and CNI membership.

**Port translation.** On supported kernels, create an exclusive IPv4
nftables table in the pinned task namespace. Install both protocols in
one transaction. Only locally generated packets leaving through loopback
qualify. Map requests to `127.0.0.11:53` to the selected high port and
map responses from that address and high port back to source port 53.
The high port is private to the resolver. This fixed mapping must not
require connection state for unrelated application traffic. It leaves
the host's tracking, forwarding and port publishing policy intact.

If the transaction fails, retain the existing pair of namespace-local
DNAT rules. Record the selected backend with the binding. A missing
backend flag denotes DNAT for compatibility with running tasks created
before an upgrade. Live disconnect and rollback must remove only the
selected translation and any address added by the binding.

**Membership.** Construct each reader's zone from private hosts-store
metadata. For each live endpoint on a custom bridge shared with the
reader, publish its address for its container name, hostname and aliases
on that bridge. A peer's other interfaces do not make their aliases
visible. Multiple owners contribute distinct addresses to a shared
alias. Never use a workload's writable hosts file as a source. Local
answers have zero TTL. Record order and client caching are unspecified.

**Updates.** Publish the complete sorted file by rename. The reader may
observe the prior snapshot until dnsmasq consumes the filesystem event.
This also applies to alias withdrawal and changes to the reader's own
membership. A daemon restart preserves an existing task's resolver.
The exit path stops the resolver when withdrawing hosts metadata. An
exit during downtime can leave that service running until reconciliation.
A failed resolver process requires a task restart.

**Upstreams.** Retain the backend's original nameservers outside the
writable mount. Forward nonlocal qualified queries from the task network
namespace. Do not forward unknown single-label names. Preserve search
domains and resolver options, adding `ndots:0` when unspecified. On the
last custom disconnect, remove the DNS translation, stop the service and
restore the saved resolver configuration in place. Containers created
before this feature lack the upstream file and require recreation. The
contract does not cover DNSSEC validation, Swarm service records or
strict round-robin ordering.

The [DNS model](EngineDNS.tla) tracks two publishers sharing one name,
two bridges and one observer. It checks resolution scope at publication,
listener lifetime and agreement after reload. Under weak fairness for
reload, a dirty view eventually becomes current. It assumes successful
I/O, no service failure and serialized endpoint edits. It abstracts the
wire protocol and external DNS responses.

### Files and images

HEAD and GET return X-Docker-Container-Path-Stat with standard base64 JSON
containing name, size, Go FileMode, RFC 3339 mtime and linkTarget. Metadata
lookup uses `openat2` with resolution confined to the selected root and
does not follow a final symlink. Reject parent traversal components,
components beginning with a dash, and special file sources. GET returns
tar. PUT requires an existing destination directory. For running tasks,
look up metadata under the task root and stream through nerdctl. Lookup
and transfer are separate operations.

For created and exited containers, the following rules apply.

1. Resolve the name to a full ID before reading a PUT body. Stage that
   body in an unlinked file under the engine data root. Acquire the writer
   only after reception. HEAD and GET acquire the same writer before
   local access. Inspect the original ID again. Return 404 if gone and
   409 on ID mismatch, restart or any state other than created or exited.
   No operation starts a task or changes its exit status.
2. Read the OCI spec and snapshot key from containerd. Select the deepest
   matching mount destination by path components. A declared volume or
   directory bind must also match the inspected source and destination.
   A read-only mount rejects PUT with 409. A writable mount can accept it
   on a read-only root. Outside a mount, a read-only root or snapshot
   rejects PUT with 409. Runtime-managed mounts such as proc are outside
   the contract and direct access returns 501.
3. Accept a single overlay or directory bind from the overlayfs or native
   snapshotter. Use Linux detached mounts (`fsopen` and `fsmount` for
   overlay, nonrecursive `open_tree` for a directory). The VM exercises
   overlayfs. Require the corresponding kernel interfaces and mount
   privileges. Never publish the mount at a host pathname. Reject symlink
   traversal through parent directories. Pack a final symlink as a link.
   A trailing slash or `/.` requires a directory. With `/.`, GET packs the
   contents relative to that directory.
4. Pin the selected directory and run an engine child rooted there with
   `chroot`. Omit nested mount destinations from directory downloads.
   Before extraction, scan the uncompressed tar for complete file payloads
   and check entry paths and hard link names. Reject absolute paths, parent
   traversal, entries under nested mounts and unsupported entry types.
   Allow ordinary files, directories, symlinks and hard links. Invalid
   archives return 400. Extraction errors can leave partial changes.
5. Reap the worker before releasing the writer, including on client
   disconnect. GET finishes local packing before sending the body.
   Budget temporary disk space for each entire transfer. The kernel
   releases detached mounts and unlinked files on last close. Shared
   volumes and bind sources can change through other writers.

The [archive model](EngineArchive.tla) explores staging, acquiring the
writer, zero or more writes and release across two IDs sharing one name.
It checks that a slow uploader permits start and removal, and that each
write targets the original stopped, writable ID. This abstracts filesystem
contents and assumes all lifecycle changes use this service. Ownership
overrides, file binds, full symlink semantics and atomic rollback are
outside the contract.

GET /images/get accepts repeated names parameters. It checks every image
before sending a tar response. A backend failure after output starts
terminates the body with an error.

### Filesystem snapshots and images

Resolve a container reference to its full ID under the lifecycle writer.
Use containerd snapshot mounts in a private mount namespace. Mounted
volumes and bind source data are excluded. The underlying mount point
and runtime-created files or directories may appear in the snapshot.
Diff and export do not freeze a running task. A workload modifying files
concurrently can produce an inconsistent view.

| Request | Result |
|---|---|
| GET /containers/{id}/changes | An array of `Path` and `Kind` pairs. Modified is 0, added is 1, deleted is 2. Preserve embedded whitespace and newlines by passing structured records. Omit synthetic root changes and duplicate paths. |
| GET /containers/{id}/export | A tar stream of the flattened filesystem. Image history and runtime options are excluded. Validate the container before returning headers. Fail the body on late backend errors. |
| POST /commit | Require `container` and `repo`. Accept `tag`, `pause`, `author`, `comment` and repeated `changes`. Return 201 with the new image Id. |
| POST /images/create with fromSrc=- | Require `repo`. Accept `tag`, `message`, `platform` and repeated `changes`. Stream the request to the backend as a root filesystem, including any ordinary `manifest.json` file. Return a JSON status with the image ID. Paths and URLs are unsupported. |

Commit defaults to pausing a running container during snapshot creation.
The worker continues after client disconnect so the backend can resume
any task it paused. An exited container requires no pause. An empty body,
null or an empty object is allowed. An SDK-supplied replacement Config is
unsupported. The selected image fields include command, entrypoint,
environment, working directory, user, labels, exposed ports, volumes
and stop signal. Committing can persist application environment values
and files. Never copy HostConfig into an image. Import starts with empty
configuration. Apply the following instructions in request order.

- CMD and ENTRYPOINT accept JSON string arrays or use `/bin/sh -c`.
- ENV and LABEL accept one unquoted `NAME=value` each.
- USER accepts a user specification. WORKDIR requires an absolute path.

Reject other instructions before invoking the write operation. Both
operations require a named destination. The import backend buffers
compressed layer contents. There is no guarantee of a bounded memory
footprint for large imports. A client timeout does not imply rollback.

The [commit model](EngineCommit.tla) checks client cancellation before
and after capture, successful and failed publication, two owners of the
same name and running, paused and stopped sources. A request cannot
change owners during capture. A pre-existing pause must be preserved.
Under weak fairness for the worker, it must drain even after the caller
disconnects. This assumes successful backend resume and a live daemon.
It excludes external task exits, ambiguous backend errors and filesystem
consistency during an unpaused commit.

### History and disk usage

GET /images/{ref}/history reads local image history newest first. Return
Unix seconds, command, comment and snapshot usage in bytes. The newest
row uses the inspected image ID and tags. Report unavailable ancestor
IDs as `<missing>` and absent creation times as zero. Local platform only.

GET /system/df accepts repeated `type` parameters from `image`, `container`,
`volume` and `build-cache`. Omission selects all. Unknown types or invalid
verbose flags return 400. Use exact integer bytes from the backend before
human-readable display formatting. Version 1.52 and unversioned requests
return the selected usage sections with total and active counts, total
and reclaimable size, and `Items` when verbose. For 1.44 through 1.51
return the selected item arrays and `LayersSize` for images. The backend
groups image tags by target, uses writable snapshot bytes for containers
and counts references to volumes. An unavailable BuildKit worker yields
an empty cache report. Accounting can change during collection and
reclaimable bytes are estimates.

### Monitoring and updates

Statistics require a running process with a private cgroup v2 path. CPU
times are nanoseconds. Memory values are bytes, with the limit capped by
physical memory. Network counters cover non-loopback interfaces in the
process network namespace. Block I/O uses per-device byte counters when
available. A stream emits a first sample and then a sample approximately
every second until disconnect, process exit, generation change, cgroup
change or read failure. Nonstreaming requests include a previous CPU
sample unless one-shot is set. One-shot with streaming is invalid.
Top uses the backend's process list and groups trailing words into the
final column.

Update accepts nonzero Memory, MemorySwap, MemoryReservation, PidsLimit,
CpuShares, CpuQuota, CpuPeriod and NanoCpus. A swap-only change returns
501 because the backend requires Memory with MemorySwap. A negative Memory
or a combination of NanoCpus with CpuQuota or CpuPeriod returns 400. Zero numbers
in the Docker client's default resource object leave settings unchanged.
The backend applies the patch under the writer lock. SQLite receives the
changed fields after backend success. A crash between these operations
can leave inspect metadata stale. Read kernel counters for effective limits.

### Pruning

The unit of serialization is one POST. The client implements system prune
with several POSTs. A later failure does not undo earlier removals. Each
POST validates the query before taking the writer lock, obtains a fresh
inventory under that lock and holds it through deletion. An inventory
failure must never be treated as an empty set of references. Containerd
unary replies require a complete message and a successful gRPC status.
Resource operations use the reserved nucleus namespace. The build route
targets the configured BuildKit worker and requires it to be available.

| Endpoint | Eligible objects | Report |
|---|---|---|
| containers | Created or exited, with no running, paused or restarting status. Use ordinary removal without force or volume deletion. | ContainersDeleted holds full IDs. SpaceReclaimed sums available writable snapshot sizes. The same measurement is available through inspect with size enabled. |
| networks | Exclude bridge, host, none, unidentified networks and any network assigned to a container, including secondary networks. Explicit network removal uses the same reference check. | NetworksDeleted holds names. |
| volumes | Local volumes with no container mount. Require the anonymous marker unless the all filter is true. Recheck usage in the backend at removal. | VolumesDeleted holds names. SpaceReclaimed sums available volume data sizes. |
| images | Group references by manifest digest. Exclude a whole group if a container uses any of its names or retains that digest. Default to groups containing only digest references. The dangling=false filter also permits tagged groups. | ImagesDeleted contains an Untagged record per removed reference. SpaceReclaimed is zero because shared layer reclamation is unmeasured. |
| build | Ask BuildKit to prune unused cache entries. Accept the all query flag and an until cutoff converted to a retention duration. | CachesDeleted and SpaceReclaimed come from the worker's usage records. |

Size reports are logical estimates. They do not measure filesystem free
space. A backend failure after the first deletion can leave a partially
completed operation. Reinspect before retrying. The API does not force
removal of a resource that the backend reports as in use.

The filters parameter accepts a JSON object with nonempty string arrays
or sets encoded as objects with true values. Unknown options, repeated
query keys, repeated filter terms, unsupported combinations, empty values
and malformed cutoffs return 400. The all and dangling filters each accept
one of true, false, 1 or 0. All endpoints except build accept label and
label! terms. Require every positive test and exclude an object matching
any negative test. A test is either a label key or a key=value pair.
This conservative behavior can select fewer resources than clients that
expect repeated positive tests to combine by OR.

Containers, networks and images must predate the until cutoff strictly.
Keep objects without a usable creation timestamp when filtering by age.
Networks created by this version record UTC creation time in a reserved
label that inspect exposes as Created. A cutoff accepts integer Unix
seconds, RFC3339, a UTC date or UTC timestamp with seconds, or a sequence
of whole duration units such as 1h30m. BuildKit uses time since last use.
Fractional durations and build storage thresholds are unsupported.

The packaged backend marks anonymous volumes at allocation, including
implicit image volumes. The daemon translates Config.Volumes entries such
as `-v /data` while preserving explicit mount destinations. An existing
unmarked volume is treated as named regardless of its spelling. This
also protects anonymous volumes created before the marker was available.

The [prune model](EnginePrune.tla) checks two names, two target digests,
one container and a concurrent publisher. It checks that deleting a name
preserves the container's name and digest and that the deleted target
matches the one selected. The implementation submits that digest in the
containerd Images.Delete target precondition. A changed target is skipped.
Removing the precondition from Commit admits the trace Select, Publish,
Commit. This model covers the per-reference race. It assumes atomic
conditional deletion and does not model filter parsing or garbage collection.

## Compatibility limits

This implementation uses nerdctl libraries and the CLI, including their Docker-compatible
inspection format and error messages. A list costs an enumeration plus an
inspection per resource. There is one mutation queue, including registry
transfers. Interactive registry login flows and credential helper execution
on the server are outside the contract. An attach to an output-only, nonterminal container
reads logs and may include older output. Interactive consoles do not
survive a daemon restart. Custom detach key sequences, detached terminal
execs and replay of historical interactive output are outside
the compatibility contract.

The API has no plugin or Swarm endpoints. It does not emulate all filters,
options or daemon defaults. Custom security options are rejected.
Unsupported fields outside the explicitly
validated subset can be ignored. Do not use an inspect echo of a submitted
field as proof of enforcement. Check the effective kernel state separately.

## Verification

Run these commands from the repository root. The Intent compiler emits
separate modules for TLC and Apalache. Only the Apalache source is checked in.

```sh
work=$(mktemp -d)
mkdir "$work/input"
cp spec/EngineOwnership.* "$work/"
cp spec/EngineAuthority.* "$work/"
cp spec/EngineRegistry.* "$work/"
cp spec/EngineConsole.* "$work/"
cp spec/EngineExec.* "$work/"
cp spec/EngineShortJob.* "$work/"
cp spec/EngineEvents.* "$work/"
cp spec/EnginePrune.* "$work/"
cp spec/EngineArchive.* "$work/"
cp spec/EngineNetwork.* "$work/"
cp spec/EngineRelease.* "$work/"
cp spec/EngineAliases.* "$work/"
cp spec/EngineAddresses.* "$work/"
cp spec/EngineDNS.* "$work/"
cp spec/EngineCommit.* "$work/"
(cd "$work" && tlc EngineOwnership.tla)
(cd "$work" && tlc EngineAuthority.tla)
(cd "$work" && tlc EngineRegistry.tla)
(cd "$work" && tlc EngineConsole.tla)
(cd "$work" && tlc EngineExec.tla)
(cd "$work" && tlc EngineShortJob.tla)
(cd "$work" && tlc EngineEvents.tla)
(cd "$work" && tlc EnginePrune.tla)
(cd "$work" && tlc EngineArchive.tla)
(cd "$work" && tlc EngineNetwork.tla)
(cd "$work" && tlc EngineRelease.tla)
(cd "$work" && tlc EngineAliases.tla)
(cd "$work" && tlc EngineAddresses.tla)
(cd "$work" && tlc EngineDNS.tla)
(cd "$work" && tlc EngineCommit.tla)
cp intent/engine.intent "$work/input/"
intent compile "$work/input" -o "$work/out"
(cd "$work/out" && tlc NucleusEngine_Engine_Lifecycle_TLC.tla)
apalache-mc check --length=10 --inv=TypeOK,HistoryConsistent formal/tla/NucleusEngine_Engine_Lifecycle.tla
cargo test --manifest-path engine/Cargo.toml --locked
cargo test --manifest-path engine/Cargo.toml --locked model_replay -- --ignored
nix build -L .#checks.x86_64-linux.engine-models
nix build -L .#checks.x86_64-linux.engine-socket
nix build -L .#checks.x86_64-linux.engine-reference
nix build -L .#checks.x86_64-linux.engine-rootless
nix build -L .#checks.x86_64-linux.engine
```

TLC bounds the transition counter at 12 and checks the two temporal safety
properties. Apalache checks typing and history consistency to depth 10.
The tla-connect driver replays generated traces against the Rust transition
function. These are bounded checks of the abstract lifecycle.

The exec model has 157 reachable states. In a temporary copy remove the
`queued = {}` guard from `Publish`. TLC must report a `Complete` violation
when the status is published while the last selected chunk is still queued.

The short-job model has 487 reachable states. In a temporary copy
remove the `(readers = {} \/ expired)` guard from `Remove`. TLC must
report a `DrainBeforeRemove` violation after exit, monitor notification
and removal with both readers still attached.

The event model has 1,824 reachable states. Set `listening' = FALSE` in
`Snapshot` in a temporary copy. TLC must report an `Ordered` violation on
the next selected publication.

The archive model has 152 reachable states. To check sensitivity to
name reuse, remove the `id = target` conjunct of `Acquire` in a temporary
copy. TLC must report a violation of `Pinned` after `Replace` and `Acquire`.

The network model has 64 reachable states. In a temporary copy, set
`cleanup' = live` in `Begin` unconditionally. TLC must report a violation
of `CleanupCoversLive` when `Apply` adds the interface.

The release model has 63 reachable states. In separate temporary
copies, change `Begin` to keep `proof' = proof` or to keep
`leased' = leased` unconditionally. TLC must report a `ReadyToAdd`
violation for each change. The former leaves a previous task's
release record intact. The latter skips recovery after an interruption.

The alias model has 324 reachable states. In a temporary copy, replace
the `i \in running` test in `Withdraw` with FALSE. TLC must report a
`LiveBindings` violation after start, exit, start and late withdrawal.

The address model has 380 reachable states. In a temporary copy, replace
the assignment to `first'` in the failure branch of `Finish` with
`UNCHANGED first`. TLC must report a `Consistent` violation when a
secondary conflict leaves the failed task holding its primary lease.
Independently, remove the `i \notin pending` guard from `Edit`. TLC must
report a `Consistent` violation if an endpoint changes before exit cleanup.

The DNS model has 1,568 reachable states. In a temporary copy, replace
`View(next,nets)` in `Publish` with `IF nets = {} THEN {} ELSE next`.
TLC must report a `Scoped` violation for a reader on an unrelated bridge.

The commit model has 186 reachable states. In a temporary copy change
`mode' = original` in `Finish` to `mode' = (IF client THEN original ELSE mode)`.
TLC must report a `PreserveMode` violation after a paused capture loses
its caller and finishes without resuming the source.

The socket check starts the packaged service with an empty backend listing.
It exercises both locks, refused replacements, stale socket recovery, registry credential
rejection, privilege and device input validation, endpoint options and
JSON errors. A backend fixture verifies that an engine restart with
hardening disabled still rejects privileged exec for a previously
hardened container while permitting ordinary exec. It also checks that
an unknown runtime blocks privileged exec and that separate handles
record independent privilege flags on an ordinary container. The VM provides a
separate integration check for backend, protocol and kernel behavior. Neither establishes correctness under arbitrary crashes or
complete compatibility with third-party Docker clients.
