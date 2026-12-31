# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.12.1] - 2026-12-31

### Added
- `caller-owned` volumes accept a single regular file as well as a directory.

### Fixed
- A volume, provider configuration or custom Landlock rule that names a file no
  longer fails in strict mode with "Landlock policy only partially enforced".

## [0.12.0] - 2026-12-31

### Added
- `--volume SOURCE:DEST:ro,exec` lets a workload execute the files of a
  read-only volume. It is refused for a volume that is written.

## [0.11.0] - 2026-12-26

### Added
- Experimental `nucleusd` service for Docker CLI, Compose and Buildx on a
  dedicated Unix socket, with a NixOS module and an offline VM compatibility test.
- Added optional NixOS installation of the stock client and Compose, and
  opt-in use of the default Docker socket when no other engine owns it.
- Added a rootless NixOS user service with a private engine socket,
  containerd, networking and optional BuildKit worker.
- Added privileged launch and exec, rootful device mappings and cgroup
  rules, and CDI-backed GPU requests for Docker CLI and Compose.
- The engine supports password-authenticated registries, image save and
  load, live cgroup statistics, process listings and partial resource updates.
- Added `docker cp` for created, running and exited containers, including
  stopped transfers with named volumes and directory bind mounts.
- Added `docker network connect` and `disconnect` for secondary bridges
  on created, running and exited containers in the packaged engine.
- Added static IPv4 requests per user-defined bridge for Docker and
  Compose, including live attachment, conflict handling and restart.
- Added network-scoped DNS for Docker and Compose services and aliases
  on user-defined bridges, including TCP and UDP queries and forwarding.
- Added filesystem diffs, export, tagged commit and import from stdin,
  plus image history and versioned disk usage reports.
- Added per-network aliases for Docker and Compose through managed
  peer hosts files, including alias changes on live and stopped containers.
- Added interactive run, attach, exec, Compose exec, terminal resizing
  and piped stdin to the experimental Docker-compatible engine.
- Preserved exec exit codes with environment overrides and honored
  individual stdout and stderr requests for nonterminal logs, attach and exec.
- Added daemon clock reporting and bounded event replay for foreground
  Compose, `up --wait` and filtered `docker events` subscriptions.
- Added container, network, volume, image and build cache pruning to
  `nucleusd`, including anonymous volume tracking and protection for
  resources referenced by stopped containers.
- Hardened mode for containers of Docker and Podman, chosen with a runtime
  registered with `--hardened` or the annotation `dev.nucleus.hardened=true`. It
  drops all capabilities, adds Nucleus' syscall allowlist to the engine's
  profile, and uses Landlock and `noexec` mounts so that no path is both writable
  and executable unless a mount asks for `exec`.
- `benches/oci_runtimes.py` compares Nucleus with `runc` and other OCI runtimes.

### Changed
- The packaged `nucleusd` checks local image tags directly, skips redundant
  network cleanup on a fresh bridge start and batches IPv4 NAT and
  forwarding rules with checks for shared firewall state.
  [PostgreSQL startup measurements](benches/engine.md#engine-startup-changes)
  compare the engine builds with the same Nucleus runtime.
- The README compares container start with `runc`, `crun` and `youki`. It used to
  compare Nucleus alone with all of `docker run`.

### Fixed
- An ordinary user can run a bundle from `runc spec --rootless` directly. Bind
  mounts and `exec` failed with `EPERM` unless an engine had set up a user
  namespace first, as rootless Docker and Podman do.

## [0.10.0] - 2026-12-25

### Added
- Nucleus can be the OCI runtime of Docker, containerd and Podman, for example
  with `docker run --runtime nucleus`. It accepts runc's `create`, `start`,
  `state`, `exec`, `kill`, `delete`, `pause`, `resume`, `update`, `ps` and
  `features`, with cgroupfs and systemd cgroups. In this role the engine's
  configuration decides about capabilities, seccomp and mounts; the modes of
  `nucleus run` are unchanged. Settings that cannot be applied are errors.
- That role covers SELinux labels, 32-bit programs under a seccomp profile,
  ID-mapped mounts, seccomp user notification, `checkpoint` and `restore`, time
  namespace offsets, Intel RDT, host network devices, and scheduling settings.

### Changed
- "Container not found" errors end in "does not exist", the wording container
  engines recognize.

### Fixed
- The built-in seccomp profile allows `fork` on x86_64. musl's `fork()` uses that
  syscall, so every shell in an Alpine-based root filesystem that started a
  process was killed with `SIGSYS`. Like `vfork`, which was allowed already, it
  takes no flags and cannot create namespaces.
- Supplementary groups reach gVisor. Its bundles named them `additional_gids`
  instead of `additionalGids`, which `runsc` ignores.
- A launch that fails while its namespaces are created always reports why, for
  example that the host forbids user namespaces. The supervisor could kill the
  failing child before it had logged the cause, leaving only "Child N exited
  before requesting user namespace mappings".
- The README named a `nucleus ps` command that does not exist; the command is
  `nucleus state`.

## [0.9.2] - 2026-12-16

### Fixed
- Workloads and their child processes now see a single `PATH` on both the
  native and OCI runtimes. The last configured value wins, and the container
  default applies when no value is set. This keeps child processes from
  missing tools on a custom search path (#65).

## [0.9.1] - 2026-12-12

### Fixed
- The built-in seccomp profile allows runtimes such as Claude Code 2.1.341
  to query memory-deny-write-execute flags with `prctl(PR_GET_MDWE)` during
  startup. The subsequent `PR_SET_MDWE` request is still denied and now
  returns `EPERM` so startup can continue.

## [0.9.0] - 2026-12-11

### Added
- `nucleus -V` prints the binary version; `nucleus --version` also prints
  the OCI runtime-spec version it implements on a `spec:` line, in the layout
  runc and crun use.
- `container_summary` reports `exit_status.signal` for a workload that died by a
  signal. `code` stays `128 + signal`, but a workload that exits 137 itself has
  no `signal`, so a supervisor can tell the two apart. The PID namespace's
  intermediate process now dies by the workload's signal instead of exiting
  with `128 + signal`.

### Fixed
- Three calls the agent profile denied by killing the workload are now refused
  the way a kernel without the feature refuses them, so runtimes fall back:
  `socket(AF_NETLINK, ...)` gets `EAFNOSUPPORT` (glibc's `getaddrinfo` with
  `AI_ADDRCONFIG` and `getifaddrs` open one), and `preadv2`/`pwritev2` with
  `RWF_*` flags get `EOPNOTSUPP` (Bun reads and writes pipes with
  `RWF_NOWAIT` first). Netlink and the flags stay denied. The read-only
  pseudo-terminal number query `TIOCGPTN` is allowed beside `TCGETS2`. Claude
  Code (a Bun binary) died at its first DNS lookup, at start and at its first
  line of output; it now runs confined.

## [0.8.0] - 2026-12-09

### Added
- `--add-host NAME:IP` (repeatable; `add_hosts` in a launch document) makes a
  container resolve the named hosts and no other name. Its `/etc/hosts` holds
  `localhost` and the entries and its `/etc/nsswitch.conf` is `hosts: files`,
  both bound read-only, on the native and gVisor runtimes. With
  `--network none` each address must be loopback. The `container_started`
  event reports the entries as `container.add_hosts` (#54).
- `lib.mkRootfs` rootfs builds hold `/etc/hosts` and `/etc/nsswitch.conf` as
  regular files, as they do `/etc/resolv.conf`, so host entries can be bound
  over a read-only rootfs. A package's own file keeps its content. A launch
  with `--add-host` on a read-only rootfs that lacks either file is refused
  with an error naming the file.

### Changed
- Lifecycle hooks are noticed sooner after they exit. The runtime used to check
  every 50 ms; it now starts at 1 ms and backs off to 50 ms, and for
  runtime-namespace hooks (`createRuntime`, `poststart`, `poststop`) it wakes
  as the hook's output pipes close (#53).
- A timed-out hook's stderr is now included in the timeout error.
- `createContainer` hooks are now waited on like runtime hooks: their output is
  drained while they run and the runtime wakes as they exit. They run before
  the seccomp filter is installed, so only `startContainer` keeps the
  sleep-only wait.
- A hook `timeout` of 0 is now rejected when the configuration is validated,
  as the OCI runtime spec requires. It used to be accepted and killed the hook
  at the first exit check.
- `nucleus seccomp generate` and trace output now name every syscall a profile
  can name (364 on x86_64, up from 157). Generated profiles therefore include
  syscalls that used to be written as `__NR_<n>` and skipped on load, among
  them ones the built-in filter denies or makes opt-in, such as `mount`, when
  the traced workload made them. The generator logs a warning listing those so
  they can be reviewed before the profile is used.

### Fixed
- A runtime-namespace hook that wrote more than a pipe buffer (about 64 KiB) to
  stdout or stderr blocked until its timeout, because the output was not read
  while the hook ran. Both streams are now drained; stderr is kept up to
  64 KiB for the error message. A failed hook whose descendant kept stderr open
  also no longer holds up the runtime until that descendant exits.
  Container-namespace hooks (`createContainer`, `startContainer`) are still
  read only after they exit (#53).
- Hooks run by an unprivileged caller could not fork on a busy account. The
  hook's process limit (`RLIMIT_NPROC`, 1024) counts every task of the user, so
  once the caller had more than that, a hook's first fork failed with "Resource
  temporarily unavailable". The limit now applies only to hooks that are
  switched to `nobody`, which is the case where it bounds the hook itself.
- `io_pgetevents` resolved to its x86_64 number on every architecture, so
  `--seccomp-allow io_pgetevents` allowed the wrong syscall on aarch64 and
  riscv64. `uretprobe`, which exists only on x86_64, is no longer nameable
  elsewhere.
- Custom seccomp profiles can now name every syscall the built-in filter
  allows. `statfs`, `fstatfs`, `sched_getparam`, `sched_getscheduler` and the
  six read-only extended-attribute calls (`getxattr`, `lgetxattr`, `fgetxattr`,
  `listxattr`, `llistxattr`, `flistxattr`) were allowed by number but unknown
  by name, so a profile listing them logged "Unknown syscall" and denied them;
  `ls -l` on a filesystem with ACLs was one way to hit this. The name resolver
  is now a table, and a test fails if a base-allowed syscall is added without a
  name (#52).

## [0.7.0] - 2026-11-20

### Added
- `--allow-jit` (launch config `allow_jit`): a per-launch JIT allowance
  for the native seccomp filter. JIT runtimes (V8/Node, JVM, PyPy, LuaJIT, .NET)
  manage code ranges that are writable and executable at once; V8 has no
  fallback for a denied RWX range, so under the default W^X policy no
  Node workload gets as far as user code (#46). The allowance
  permits write+execute mappings through `mmap`, `mprotect`, and
  `pkey_mprotect` (no separate `--seccomp-allow pkey_mprotect` needed), keeps
  every other memory guard enforced (executable `shmat` attachments,
  `memfd_create`, device nodes), works with built-in and custom profiles, is
  rejected under gVisor, and is recorded in the audit log and reported as
  `security.allow_jit` in `container_started`/`container_summary` so callers
  can attest the posture. W^X stays the default.
- `--memory-deny-write-execute` (launch config `memory_deny_write_execute`):
  sets `PR_SET_MDWE` on a native workload (#16). The seccomp W^X rule only
  refuses a mapping that is writable and executable in one request, so a
  workload could write a mapping and make it executable afterwards; any
  interpreter with an FFI could run injected native code that way. With the
  flag the kernel refuses that step too. The setting is saved with the
  launch filter so `attach` and probe processes get it, is reported as
  `security.memory_deny_write_execute` in `container_started` and
  `container_summary`, and is recorded in the audit log. Opt-in, because JIT
  runtimes cannot run under it; it conflicts with `--allow-jit`, is rejected
  under gVisor, and needs Linux 6.3 (the launch fails on an older kernel
  instead of starting without the protection).

### Fixed
- Node 26 (V8 14) starts under the built-in seccomp filter. Its startup made
  two calls that ended in `SIGSYS` before user code ran:
  `prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME)`, which V8 and abseil use to name
  every anonymous region they map, is now allowed, argument-filtered to the
  naming subcommand; and `capget`, a read-only query, is allowed by default
  (`capset` stays denied). V8 also needs `--allow-jit`.
- A mapping request that is writable and executable at once now fails with
  `EACCES` instead of killing the process (#46). The rule is unchanged: no
  such mapping can be created without `--allow-jit`. `EACCES` is what the
  kernel returns for the same denial under SELinux `execmem` or
  `PR_SET_MDWE`, so a JIT runtime started without the allowance reports the
  refusal (the JVM prints "Failed to mark memory page as executable") where
  it used to leave only a core dump.
- The strict-agent native seccomp profile no longer kills the workload with
  `SIGSYS` when it probes an opt-in syscall that was not requested with
  `--seccomp-allow` (#45). Un-requested opt-in calls now return `ENOSYS`,
  indistinguishable from a kernel that lacks the call, so runtimes and libc
  fall back or report a normal error: Codex's config watcher (`inotify_init1`),
  Go's and tokio's `pidfd_open`,
  V8's `pkey_alloc`, libuv's `io_uring_setup` probe (Node 22+/26+),
  `sysinfo`, and the `splice`/`tee`/`sendfile` transfers that already
  degraded this way. `SECURITY_CRITICAL_DENIED_SYSCALLS` and
  `PRIVILEGED_SYSCALLS` keep the `KILL_PROCESS` default. The whole-syscall
  `ENOSYS` denials compile into a second bitmap, so the filter's O(1)
  dispatch is unchanged, and a syscall that is both unconditionally allowed
  and unconditionally denied is now rejected at compile time.
- File timestamps work by default (#45). An `ENOSYS` keeps a process alive,
  but `touch`, `tar x`, `cp -p`, `make` and `git` still failed without
  `utimensat`. It and its legacy forms (`utimes`, `utime`, `futimesat`),
  `creat`, `fchmodat2` and the read-only queries `getsid`, `getpriority`,
  `sched_getattr`, `sched_get_priority_max`/`min` and `sched_rr_get_interval`
  moved from the opt-in list to the default allowlist. Each is a read-only
  query or equivalent to a call the default list already allowed.
- `sendto`, `recvfrom`, `sendmsg` and `recvmsg` are argument-filtered in
  every network mode instead of being killed with networking denied
  (#45). Socket creation is already family-filtered per mode, so the
  transfer calls add no reach beyond `read`/`write` on descriptors the
  workload already holds; Unix datagram IPC (Codex's signal thread) keeps
  working under `network = none`. `MSG_OOB` stays denied everywhere and
  `setsockopt` remains network-only.
- `--seccomp-allow sync_file_range` and `--seccomp-allow io_cancel` were
  rejected as unknown syscall names because both were missing from the
  name-to-number table while already being on the opt-in list; production
  mode failed the launch outright (#45).

## [0.6.0] - 2026-11-19

### Added
- `--start-fd FD` (launch config `start_fd`): an opt-in start gate for
  `run`. After setup completes, Nucleus emits `container_started` and the
  container's init blocks reading one byte from the inherited descriptor,
  like the OCI exec FIFO; the workload execs only when the byte arrives, so
  an orchestrator can verify the reported posture first. On EOF without a
  byte the container is torn down and Nucleus exits non-zero without running
  the workload. A `SIGTERM` to the supervisor while the workload is held
  cancels the hold and tears down the same way (exit status 143), so a held
  container is never unkillable (#42).
- `--broker-proxy-listen 127.0.0.1:PORT` (launch config `broker_proxy_listen`)
  runs the broker forwarder in the supervisor. The container init binds the
  listener in its network namespace and hands it over with `SCM_RIGHTS`; the
  supervisor relays each connection to the verified broker socket inode. The
  socket is no longer mounted, the workload needs no forwarder binary, proxy
  variables are injected unless `--no-broker-proxy-env`, and
  `container_started` reports the address (#39).
- `--memory-high SIZE` (launch config `memory_high`) sets an explicit memory
  throttling watermark; it must not exceed `--memory`.
- `container_summary` resource stats include `memory_events` (`high`, `max`,
  `oom`, `oom_kill`) so callers can tell a memory failure from other exits.

### Fixed
- `SIGTERM` to a foreground `nucleus run` supervisor killed the supervisor
  outright instead of being forwarded: glibc's `sigwait` unblocks the waited
  signal set in the calling thread, so the forwarding thread became the one
  thread where the signal's default disposition ran. The forwarded-signal
  set is now blocked before the first helper thread is spawned (every
  thread inherits the mask) and consumed with `sigtimedwait`, which never
  touches the mask. `SIGTERM` now reaches the container's init, which can
  shut the workload down gracefully; a workload that is PID 1 of its PID
  namespace and installs no handler still ignores it (as with any OCI
  runtime) — use `SIGKILL` for a guaranteed teardown.
- `--memory` no longer sets `memory.high` to 90% of the limit. With swap
  disabled that throttled a runaway workload just below the limit almost
  indefinitely; it is now OOM-killed at `memory.max` (#37).
- After a supervisor SIGKILL the reaper also removes the gVisor state and
  bundle directory under `nucleus-gvisor/<id>` (#38).
- Delegated cgroups of the systemd user manager are detected. The user manager
  sets no `delegate` xattr, so for a service or scope under
  `user@<uid>.service` Nucleus reads the unit's `Delegate` property with
  `systemctl --user show`. Strict modes now get resource enforcement under
  `systemd-run --user [--scope] -p Delegate=yes` without `NUCLEUS_CGROUP_ROOT`.
  The strict-mode cgroup error names `Delegate=` and `NUCLEUS_CGROUP_ROOT`, and
  the README documents `NUCLEUS_CGROUP_ROOT` for layouts that are not detected
  (#34).
- A native workload whose command cannot be executed (for example a missing
  binary) fails with `Failed to execute <command>: <errno>` and exit status 1.
  Before, the setup process unwound into a tmpfs unmount after seccomp was
  installed and was killed with `SIGSYS` (exit 159) without an error message.

### Changed
- **Breaking:** `--broker-socket` is refused under gVisor, which could only reach the
  socket with `--host-uds=open` and so let the sandbox connect to every host
  socket in its mounts. Untrusted workloads with a broker need
  `--trust-level trusted --runtime native` (#36).
- The native seccomp filter refuses namespace creation (`unshare` or `clone`
  with `CLONE_NEW*` flags, and `setns`) with `EPERM` instead of killing the
  workload with `SIGSYS`, so nested sandboxes such as bubblewrap report an
  error. The README documents that nested sandboxes do not work under either
  runtime (#35).

## [0.5.3] - 2026-11-19

### Added
- `--quiet` keeps Nucleus off the workload's stdio: the container ID is not
  printed on stdout and stderr logging defaults to errors. `--events-fd` and
  `create --config-fd` imply it; the ID is reported in the event stream.
- `--broker-socket PATH` for rootless brokered egress: one host unix socket is
  mounted at `/run/nucleus/broker.sock` (`NUCLEUS_BROKER_SOCKET`) in a container
  that keeps `--network none`. Loopback is raised and IP sockets are allowed so
  an in-container proxy forwarder can listen on `127.0.0.1`. Under the native
  runtime Landlock confines pathname socket connections to that socket (kernel
  ABI 9 or later); gVisor is started with `--host-uds=open`.
- Bind volumes accept a `caller-owned` option (`SOURCE:DEST:rw,caller-owned`)
  that admits a directory owned by the calling user under `/home`, `/tmp`,
  `/run` or `/var/lib`.
- Container cgroups are created in the caller's delegated subtree when systemd
  marks one (`Delegate=`, optionally `DelegateSubgroup=`), and the needed
  controllers are enabled there, so strict modes get resource enforcement
  without root. `NUCLEUS_CGROUP_ROOT` roots get the same controller setup.

### Changed
- `--events-fd` no longer prints the container ID on stdout, and `--events-fd`
  and `create --config-fd` log only errors to stderr by default. Set `RUST_LOG`
  or `--log` for the previous verbosity.
- The `network_mode` field of control events is `broker-socket` in that mode.

### Fixed
- Killing only the supervisor no longer orphans the workload. Container setup
  processes die with their parent, and a detached reaper kills and removes the
  container cgroup when the supervisor is gone.
- gVisor bind mounts of non-regular files (such as sockets) get a file
  mountpoint instead of a directory.
- OCI hooks run in user-namespaced native containers (rootless, and root-run
  production containers, which are root-remapped). Their trust checks ran
  after entering the user namespace, where host-root-owned binaries and
  directories appear unmapped, so every hook was refused.
  - `createRuntime` hooks resolve in the runtime namespace: they are now
    validated under the host credentials before the namespaces are created,
    and refused at run time if the validated executable was replaced.
  - `createContainer` and `startContainer` hooks resolve inside the
    container. Their owner check now also trusts owners outside the
    container's user namespace, which nothing inside it can act as; the
    group/world-writable and setuid checks still apply. An owner is only
    provably outside when the namespace leaves the overflow UID unmapped.
    Under a mapping that includes it (root remapping and other 65,536-ID
    maps), a host-owned hook is indistinguishable from one owned by a user
    inside the namespace and is still refused.

## [0.5.2] - 2026-11-19

### Fixed
- Rootless gVisor containers start again when `NUCLEUS_RUNSC_DEBUG_DIR` is
  set. 0.5.0 checked the debug directory's ancestors after entering the
  launch's user namespace, where host-root-owned directories such as `/var`
  appear unmapped, so every start failed with `Untrusted directory "/var"
  (uid 65534)`. The directory is now validated under the host credentials
  before the handoff.
- The Nix flake no longer warns that `buildDepsOnly` ignores `src` on every
  evaluation.

### Security
- Trusted-directory and OCI hook owner checks report an owner that is not
  mapped into the current user namespace as such, and reject it. Previously,
  in a namespace without an ID map the caller's own UID was the overflow UID
  too, so every directory appeared caller-owned and passed the check.

## [0.5.1] - 2026-11-19

### Fixed
- The Nix flake package builds again. It no longer runs the test suite, which
  recompiled dependencies the cached artifacts already held; tests run once in
  the `my-crate-nextest` check, which skips the four tests that need host
  semantics the Nix build sandbox withholds (setid `chmod`, a root-owned `/nix`
  for hook trust checks). CI still runs those four, and now also builds the
  package and nextest check so a sandbox-only failure blocks the merge.
- The dependency-only Nix build no longer emits a spurious unused-dependency
  warning for every dependency of its stubbed sources.
- The Nix package version comes from `Cargo.toml` instead of a stale `0.4.0`.

## [0.5.0] - 2026-11-19

### Security
- Enforce the workload cgroup, identity and saved seccomp program for native
  attach and probe helpers, run timed probes in private sessions, and reap
  their descendants.
- Restrict futex operations in the native seccomp filter, denying all
  priority-inheritance commands, and limit `socketpair()` to the Unix domain
  while denying `TCP_ULP` at the TCP level.
- Remap root-launched containers to exclusive, atomically claimed host UID and
  GID blocks instead of the shared fixed range, and strip set-user-ID and
  set-group-ID bits from workspace copy-in and copy-out.
- Require authenticated private snapshots for image imports, open mount
  targets component by component without following image symlinks, and apply
  recursive bind-mount restrictions before the mount tree becomes visible
  (Linux 5.12 or later).
- Deny all bridge traffic by default in every service mode and require
  successful firewall installation before the workload is released.
- Apply write/execute checks to `mmap`, `mprotect` and opt-in `pkey_mprotect`,
  make executable SysV shared-memory attachments read-only, and clear inherited
  `READ_IMPLIES_EXEC`.
- Deny `PR_SET_MM` options, `mknod`, `pidfd_getfd`, `open_by_handle_at`,
  `kcmp`, `syslog` and clock setters in native policies, and require explicit
  opt-in for `splice`, `tee` and `sendfile` in every network mode.
- Preserve legacy terminal ioctls in GPU mode while blocking `TIOCSTI` and
  `TIOCLINUX` on inherited descriptors.
- Bind only `/nix/store` from the host Nix installation in native agent mode
  and enforce the GPU device allowlist with a cgroup-device eBPF program.
- Check bind sources against sensitive directories, verify the selected rootfs
  and its store objects against the host Nix database, and mount native procfs
  with `hidepid=2,subset=pid`.
- Enforce configured minimum Landlock ABIs with ABI 6 scoping for
  host-network workloads, scope abstract Unix sockets and signals, and verify
  all five capability sets against kernel state.
- Isolate bridge ports by default, scope masquerade to traffic leaving the
  bridge, publish ports only on local destinations, and run `slirp4netns` as
  mapped root with mandatory sandbox and seccomp filters.
- Require explicit DNS egress grants, resolve them on the host, reject
  protected answers, and expire permitted resolvers in the kernel.
- Sign image content and metadata with Ed25519, support public-key-only
  verification, and validate OCI hook executables and their ancestors while
  dropping their capabilities and enforcing no-new-privileges.
- Pin checkpoint directories for HMAC verification and CRIU execution,
  enforce supervisor ownership, and scope seccomp trace records by audit PID,
  descendants, cgroup and PID namespace.
- Route state directories through the trusted-directory gate, rejecting
  foreign-owned roots even for host root.
- Resolve `/proc/self` and descriptor links again by removing the mount-wide
  `nosymfollow` flag while keeping execution blocked at the `execveat`,
  Landlock and mount-noexec decision points, and fail closed unless every
  workload proc mount carries `nosuid,nodev,noexec`.
- Mount `/tmp` as a dedicated `noexec,nosuid,nodev` tmpfs reserved against
  volume overrides.
- Allowlist `setsockopt` levels with per-level carve-outs denying `TCP_ULP`
  and `UDP_ENCAP`, and deny `MSG_OOB` on message sends and receives.

### Added
- Per-topology bridge networks with distinct names and configured subnets.
- Ed25519 image signing with cross-host verification instructions.
- NixOS `environmentFile` support for passing private runtime configuration to
  supervisors.

### Changed
- Require Rust 1.100 and refresh the Cargo and Nix dependency graphs.
- Run gVisor bridge networking on the sandbox network stack, pin runsc
  20261116.0 in the flake, and reject unversioned builds or releases older
  than 20260831.0.
- Require nftables and `net.ipv4.ip_forward=1` for the kernel bridge backend;
  unmarked bridges from earlier versions require migration, and DNS egress now
  requires `--egress-dns` with `--dns`.
- Default NixOS supervisors to per-unit dynamic users with bounded
  capabilities, syscall and namespace restrictions; remove the unrestricted
  `extraArgs` option.
- Reject automatically root-remapped containers and legacy namespaces with
  unknown mappings in CRIU checkpoint and restore; recreate existing
  root-remapped containers to receive fresh exclusive ID mappings and preserve
  the reservation registry across upgrades.

### Fixed
- Deny `FICLONE`/`FICLONERANGE` ioctl probes with `EOPNOTSUPP` so coreutils
  `cp` falls back to a read/write copy instead of dying with `SIGSYS` on
  current distributions.
- Fall back to a staging file when the kernel rejects memfd `resolv.conf`
  binds, and keep the staged file readable by non-root workloads.
- Remove deleted workspace directories through the pinned descriptor rather
  than the procfs link.
- Recover from kernel log overruns without discarding seccomp trace records.

## [0.4.0] - 2026-09-09

### Security
- Restrict explicit GPU passthrough to recognized GPU character devices under
  `/dev`, rejecting arbitrary character and block devices.
- Create independent container GPU device nodes with workload ownership and
  mode `0660`, preserving non-root GPU access without changing host ownership
  or permissions. Native setup now fails if device creation or ownership
  assignment is unavailable, or a target inode already exists.

### Changed
- Upgrade Rust dependencies, including `dirs` 7, and refresh all transitive
  dependency versions. Adopt the current Landlock `no_new_privs` API.
- Refresh Nix inputs and the PostgreSQL benchmark lockfile.

### Fixed
- Place native GPU devices at their expected `/dev/...` paths instead of
  `/dev/dev/...`.
- Isolate image-signing keys in unit and integration tests to prevent parallel
  key-creation races on clean systems.
- Satisfy the current stable Clippy byte-string lint.

### Tests
- Add a privileged CI regression test verifying root and non-root access to
  private device nodes while preserving the source inode's metadata.

## [0.3.9] - 2026-06-30

### Added
- **Rootless user-namespace mapping** (`--userns keep-id|auto|nomap`) with
  Docker/Podman-compatible `/etc/subuid` + `/etc/subgid` lookup and explicit
  `--uidmap`/`--gidmap` (`container:host:size`) support. `keep-id` maps the
  calling user's uid to itself so bind-mounted host files keep working, and is
  auto-selected when `--user <non-zero>` is requested — closing the gap that
  prevented euid-0-refusing workloads (e.g. PostgreSQL) from running rootless.
  Multi-entry maps are written through the setuid `newuidmap`/`newgidmap`
  helpers.
- **Rootless gVisor**: the gVisor runtime's artifact-directory security checks
  are now user-namespace-aware, so `--runtime gvisor --userns keep-id` runs
  workloads unprivileged (previously gVisor rootless only worked with the
  identity `nomap` mapping, which cannot run non-root workloads).
- GPU passthrough support.
- Image snapshotting.
- Egress credential broker for untrusted sandboxes that need bearer-token API
  access; the broker runs host-side and Nucleus installs deny-by-default egress
  rules allowing only the broker endpoint.
- PTY console attachment, sandbox lifecycle event streaming, policy mounts, and
  workspace mounts.
- `gVisor-host` network mode (runsc `hostinet`) as the gVisor path to host
  networking, distinct from native `--network host`.
- gVisor variant in the PostgreSQL 18 benchmark (`benches/pg18_io`), now
  runnable fully rootless (`ROOTLESS=1`).

### Fixed
- Numerous gVisor rootless and networking correctness fixes: runsc rootless
  re-exec via `/proc/self/exe`, platform preservation, ptrace-cap retention
  for systrap, NixOS uidmap-wrapper exposure, nested-userns avoidance for
  bridge, and supervisor exec policy.
- File-descriptor sanitization across namespace setup.
- Rootfs assembly writability and Nix store closure mounting.
- gVisor runtime handling for non-root launches and host networking.

## [0.3.6] - 2026-05-06

### Fixed
- Include the gVisor `runsc` executable-path patch in the Nix flake source.

## [0.3.3] - 2026-04-08

### Added
- Detached mode (`-d`/`--detach`) for running containers as systemd transient services.
- `nucleus logs` for detached-container journal access, including follow and tail support.
- Userspace NAT and `slirp4netns` bridge fallback support.
- PostgreSQL 18 benchmark harness and updated performance documentation.
- Opt-in seccomp syscall extensions via `--seccomp-allow`.
- Memlock resource control plumbing.

### Fixed
- gVisor runtime handling and network-mode integration.
- Capability dropping and seccomp filter correctness.
- Audit-path hardening and benchmark reporting polish.

## [0.3.2] - 2026-04-07

### Fixed
- Audit hardening and release polish.

## [0.3.1] - 2026-04-07

### Added
- Volume mounts for workloads.
- Environment-variable injection and benchmark updates.
- Workload identity controls via UID/GID privilege drop.

### Fixed
- gVisor Nix integration.
- A runtime memory leak.
- Audit hardening follow-ups.

## [0.3.0] - 2026-04-06

### Added
- Initial public Nucleus runtime release.
- Native and gVisor runtimes, rootless mode, stats/ps lifecycle commands, cgroup v2 controls, and namespace isolation.
- Landlock, seccomp, capability, and production-mode hardening.
- Multi-tenant container support, integration tests, audit logging, and benchmark tooling.

## [0.2.1] - 2026-04-05

### Fixed
- AArch64 compatibility for release artifacts.

## [0.2.0] - 2026-04-05

### Added
- First tagged crate release with the baseline container runtime functionality.
