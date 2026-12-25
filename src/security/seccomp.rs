use super::seccomp_bpf::{ArgMatch, ErrnoRule};
use crate::container::{ContainerConfig, SeccompMode};
use crate::error::{NucleusError, Result};
#[cfg(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64"
))]
use crate::security::syscall_numbers::{SYS_FADVISE64, SYS_FCHMODAT2, SYS_SENDFILE};
use seccompiler::{BpfProgram, SeccompAction, SeccompCondition, SeccompFilter, SeccompRule};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use tracing::{debug, info, warn};

/// Immutable native filter shared by the workload and subsequent helpers.
/// Persist cBPF fields explicitly so attach uses the launch program even
/// after a profile file or the installed binary changes.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NativeSeccomp {
    instructions: Vec<(u16, u8, u8, u32)>,
    log: bool,
    /// Set `PR_SET_MDWE` before installing the filter. Saved with the filter
    /// so attached processes and probes, which are not descendants of the
    /// container's init and so do not inherit the flag, get the launch's
    /// memory policy as well. Absent in state written by older versions.
    #[serde(default)]
    deny_exec_gain: bool,
}

// uapi/linux/prctl.h. Not every libc version the crate builds against
// exports these, so they are spelled out.
const PR_SET_MDWE: libc::c_int = 65;
const PR_GET_MDWE: libc::c_int = 66;
const PR_MDWE_REFUSE_EXEC_GAIN: libc::c_ulong = 1;

impl NativeSeccomp {
    pub(crate) fn from_config(config: &ContainerConfig) -> Result<Self> {
        let trace = config.seccomp_mode == SeccompMode::Trace;
        let program = if trace {
            SeccompManager::compile_trace_filter()?
        } else if let Some(path) = &config.seccomp_profile {
            SeccompManager::compile_profile(
                path,
                config.seccomp_profile_sha256.as_deref(),
                config.seccomp_allow_jit,
            )?
        } else {
            SeccompManager::compile_builtin(
                config.allows_ip_sockets(),
                &config.seccomp_allow_syscalls,
                config.gpu.is_some(),
                config.seccomp_allow_jit,
            )?
        };
        Ok(Self {
            instructions: program.iter().map(|i| (i.code, i.jt, i.jf, i.k)).collect(),
            log: trace || config.seccomp_log_denied,
            deny_exec_gain: config.memory_deny_write_execute,
        })
    }

    /// The built-in filter for a hardened container of Docker or Podman.
    ///
    /// Images are not written for Nucleus, so opt-in calls that ordinary
    /// servers and runtimes make are allowed. The identity calls grant nothing
    /// without capabilities, and their own error says more than `ENOSYS`.
    /// What `nucleus run` kills for gets an error, as under an engine's profile.
    pub(crate) fn for_engine(allow_jit: bool) -> Result<Self> {
        let extra = Self::ENGINE_SYSCALLS.map(String::from);
        let program = SeccompManager::compile_builtin(true, &extra, false, allow_jit)?;
        const RETURN: u16 = (libc::BPF_RET | libc::BPF_K) as u16;
        let refuse = |errno: i32| libc::SECCOMP_RET_ERRNO | errno as u32;
        let newest = SYSCALL_TABLE.iter().map(|&(_, nr)| nr).max().unwrap_or(0);
        // libc tries new syscalls first and goes without them on ENOSYS only.
        let mut instructions = vec![
            // The syscall number is the first field of seccomp_data.
            ((libc::BPF_LD | libc::BPF_W | libc::BPF_ABS) as u16, 0, 0, 0),
            (
                (libc::BPF_JMP | libc::BPF_JGT | libc::BPF_K) as u16,
                0,
                1,
                newest as u32,
            ),
            (RETURN, 0, 0, refuse(libc::ENOSYS)),
        ];
        instructions.extend(program.iter().map(|i| {
            let kills = i.code == RETURN && i.k == libc::SECCOMP_RET_KILL_PROCESS;
            let k = if kills { refuse(libc::EPERM) } else { i.k };
            (i.code, i.jt, i.jf, k)
        }));
        Ok(Self {
            instructions,
            log: false,
            deny_exec_gain: false,
        })
    }

    const ENGINE_SYSCALLS: [&'static str; 39] = [
        "alarm",
        "epoll_pwait2",
        "futex_waitv",
        "getresgid",
        "getresuid",
        "inotify_add_watch",
        "inotify_init",
        "inotify_init1",
        "inotify_rm_watch",
        "ioprio_get",
        "membarrier",
        "mincore",
        "pause",
        "pidfd_open",
        "pidfd_send_signal",
        "recvmmsg",
        "sendfile",
        "sendmmsg",
        "setfsgid",
        "setfsuid",
        "setgid",
        "setgroups",
        "setpriority",
        "setregid",
        "setresgid",
        "setresuid",
        "setreuid",
        "setuid",
        "sync",
        "syncfs",
        "sysinfo",
        "time",
        "timer_create",
        "timer_delete",
        "timer_getoverrun",
        "timer_gettime",
        "timer_settime",
        "tkill",
        "rt_tgsigqueueinfo",
    ];

    /// Whether the running kernel provides `PR_SET_MDWE` (Linux 6.3).
    pub fn mdwe_supported() -> bool {
        // SAFETY: PR_GET_MDWE reads a flag of the calling process and takes
        // no pointers. Older kernels reject the option with EINVAL.
        unsafe { libc::prctl(PR_GET_MDWE, 0, 0, 0, 0) >= 0 }
    }

    /// Whether the launch asked for `PR_SET_MDWE`.
    pub(crate) fn denies_exec_gain(&self) -> bool {
        self.deny_exec_gain
    }

    /// Make the kernel refuse executable memory this process wrote itself.
    ///
    /// With `PR_MDWE_REFUSE_EXEC_GAIN` the kernel denies a mapping that is
    /// writable and executable at once, and denies adding `PROT_EXEC` to a
    /// mapping that was created without it. The flag is inherited across
    /// fork and exec and cannot be cleared. Loading a library still works:
    /// that maps a file executable from the start.
    ///
    /// A no-op unless the launch asked for it. It has to run before the
    /// filter is installed, because the filter does not let a workload call
    /// this prctl. Failure is never degraded: the caller asked for the
    /// protection by name.
    pub(crate) fn deny_exec_gain(&self) -> Result<()> {
        if !self.deny_exec_gain {
            return Ok(());
        }
        // SAFETY: the prctl takes integer arguments only and affects the
        // calling process, which is about to exec the workload.
        let rc = unsafe { libc::prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN, 0, 0, 0) };
        if rc != 0 {
            return Err(NucleusError::SeccompError(format!(
                "Failed to set PR_SET_MDWE (needs Linux 6.3 or later): {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    /// Apply the saved memory policy and install the saved filter.
    pub(crate) fn apply(&self) -> Result<()> {
        self.deny_exec_gain()?;
        self.install_filter()
    }

    /// Install the saved filter without touching the memory policy. The
    /// launch path calls `deny_exec_gain` separately so that a degraded
    /// launch, which tolerates a filter that cannot be installed, still
    /// fails when the memory policy cannot be set.
    pub(crate) fn install_filter(&self) -> Result<()> {
        if self.instructions.is_empty() || self.instructions.len() > 4096 {
            return Err(NucleusError::SeccompError(
                "Invalid saved seccomp program length".into(),
            ));
        }
        let program = self
            .instructions
            .iter()
            .map(|&(code, jt, jf, k)| seccompiler::sock_filter { code, jt, jf, k })
            .collect();
        SeccompManager::apply_bpf_program(&program, self.log)
    }
}

/// Seccomp filter manager
///
/// Implements syscall whitelisting for the security state machine
/// (NucleusSecurity_Seccomp_SeccompEnforcement.tla)
pub struct SeccompManager {
    applied: bool,
}

const DENIED_CLONE_NAMESPACE_FLAGS: u64 = (libc::CLONE_NEWUSER
    | libc::CLONE_NEWNS
    | libc::CLONE_NEWNET
    | libc::CLONE_NEWIPC
    | libc::CLONE_NEWUTS
    | libc::CLONE_NEWPID
    | libc::CLONE_NEWCGROUP
    | libc::CLONE_NEWTIME) as u64;

// The uapi value is the ASCII magic "SVMA". The libc crate exports it only
// for android and l4re, so the constants live here.
const PR_SET_VMA: i32 = 0x5356_4d41;
const PR_SET_VMA_ANON_NAME: i32 = 0;

// Errno rules test only the low 32 bits of the flag argument.
const _: () = assert!(DENIED_CLONE_NAMESPACE_FLAGS <= u32::MAX as u64);

impl SeccompManager {
    pub fn new() -> Self {
        Self { applied: false }
    }

    fn base_allowed_syscalls() -> Vec<i64> {
        // The vec is only mutated on x86_64, which appends legacy syscalls.
        #[cfg_attr(not(target_arch = "x86_64"), allow(unused_mut))]
        let mut syscalls = vec![
            // File I/O
            libc::SYS_read,
            libc::SYS_write,
            libc::SYS_openat,
            libc::SYS_close,
            libc::SYS_fstat,
            libc::SYS_lseek,
            libc::SYS_fcntl,
            libc::SYS_readv,
            libc::SYS_writev,
            libc::SYS_preadv,
            libc::SYS_pwritev,
            libc::SYS_pread64,
            libc::SYS_pwrite64,
            libc::SYS_readlinkat,
            libc::SYS_newfstatat,
            libc::SYS_statx,
            libc::SYS_faccessat,
            libc::SYS_faccessat2,
            libc::SYS_dup,
            libc::SYS_dup3,
            libc::SYS_pipe2,
            libc::SYS_unlinkat,
            libc::SYS_renameat,
            libc::SYS_renameat2,
            libc::SYS_linkat,
            libc::SYS_symlinkat,
            libc::SYS_fchmod,
            libc::SYS_fchmodat,
            libc::SYS_truncate,
            libc::SYS_ftruncate,
            libc::SYS_fallocate,
            #[cfg(any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "riscv64"
            ))]
            SYS_FADVISE64,
            libc::SYS_fsync,
            libc::SYS_fdatasync,
            libc::SYS_sync_file_range,
            libc::SYS_flock,
            libc::SYS_fstatfs,
            libc::SYS_statfs,
            libc::SYS_copy_file_range,
            // Memory management (mmap and mprotect are argument-filtered below).
            libc::SYS_munmap,
            libc::SYS_brk,
            libc::SYS_mremap,
            libc::SYS_madvise,
            libc::SYS_msync,
            libc::SYS_mlock,
            libc::SYS_munlock,
            libc::SYS_mlock2,
            // SysV shared memory – used by PostgreSQL, Redis, and many databases
            // for shared buffer pools. Safe in PID/IPC namespaces (isolated keyspace).
            libc::SYS_shmget,
            libc::SYS_shmdt,
            libc::SYS_shmctl,
            // POSIX semaphores (used by PostgreSQL for lightweight locking)
            libc::SYS_semget,
            libc::SYS_semop,
            libc::SYS_semctl,
            libc::SYS_semtimedop,
            // Process management
            // fork and vfork take no flags, so unlike clone they cannot create
            // namespaces and need no argument filter. libc issues both as raw
            // syscalls: musl's fork() is SYS_fork on x86_64, so denying it
            // kills every Alpine shell that spawns a process, and dash uses
            // vfork for subshells. Fork bombs stay bounded by the pids cgroup
            // controller. Only x86_64 has these entries in the syscall table.
            #[cfg(target_arch = "x86_64")]
            libc::SYS_fork,
            #[cfg(target_arch = "x86_64")]
            libc::SYS_vfork,
            libc::SYS_execve,
            // execveat is conditionally allowed below (AT_EMPTY_PATH blocked)
            libc::SYS_wait4,
            libc::SYS_waitid,
            libc::SYS_exit,
            libc::SYS_exit_group,
            libc::SYS_getpid,
            libc::SYS_gettid,
            libc::SYS_getuid,
            libc::SYS_getgid,
            libc::SYS_geteuid,
            libc::SYS_getegid,
            libc::SYS_getresuid,
            libc::SYS_getresgid,
            libc::SYS_getppid,
            libc::SYS_setsid,
            libc::SYS_getgroups,
            // Signals
            libc::SYS_rt_sigaction,
            libc::SYS_rt_sigprocmask,
            libc::SYS_rt_sigreturn,
            libc::SYS_rt_sigsuspend,
            libc::SYS_rt_sigtimedwait,
            libc::SYS_rt_sigpending,
            libc::SYS_rt_sigqueueinfo,
            libc::SYS_sigaltstack,
            libc::SYS_restart_syscall,
            // L7: kill/tgkill are safe when PID namespace is active (container
            // can only signal its own processes). If PID namespace creation fails,
            // the runtime aborts, so this is safe.
            libc::SYS_kill,
            libc::SYS_tgkill,
            // Time and timers
            libc::SYS_clock_gettime,
            libc::SYS_clock_getres,
            libc::SYS_clock_nanosleep,
            libc::SYS_gettimeofday,
            libc::SYS_nanosleep,
            libc::SYS_setitimer,
            libc::SYS_getitimer,
            // Directories
            libc::SYS_getcwd,
            libc::SYS_chdir,
            libc::SYS_fchdir,
            libc::SYS_mkdirat,
            libc::SYS_getdents64,
            // Misc
            libc::SYS_uname,
            libc::SYS_getrandom,
            libc::SYS_set_tid_address,
            libc::SYS_set_robust_list,
            libc::SYS_get_robust_list,
            // L8: sysinfo removed – leaks host RAM, uptime, and process count.
            // Applications needing this info should use /proc/meminfo instead.
            libc::SYS_umask,
            // prlimit64 moved to arg-filtered section (M3)
            libc::SYS_getrusage,
            libc::SYS_times,
            libc::SYS_sched_yield,
            libc::SYS_sched_getaffinity,
            libc::SYS_sched_setaffinity,
            libc::SYS_sched_getparam,
            libc::SYS_sched_getscheduler,
            libc::SYS_getcpu,
            // Extended attributes – read-only queries, safe
            libc::SYS_getxattr,
            libc::SYS_lgetxattr,
            libc::SYS_fgetxattr,
            libc::SYS_listxattr,
            libc::SYS_llistxattr,
            libc::SYS_flistxattr,
            libc::SYS_rseq,
            libc::SYS_close_range,
            // Ownership – safe after capability drop (CAP_CHOWN/CAP_FOWNER gone;
            // operations on files not owned by the container UID will EPERM).
            libc::SYS_fchown,
            libc::SYS_fchownat,
            // Legacy AIO – used by databases and storage engines. Operations are
            // bounded by the process's existing fd permissions.
            libc::SYS_io_setup,
            libc::SYS_io_destroy,
            libc::SYS_io_submit,
            libc::SYS_io_getevents,
            // NOTE: io_uring intentionally excluded from defaults – large kernel
            // attack surface with a history of CVEs. Applications needing io_uring
            // (e.g. PostgreSQL 18+ io_method=io_uring) should use a custom seccomp
            // profile that adds io_uring_setup/io_uring_enter/io_uring_register.
            // Process groups – safe in PID namespace (can only affect own pgrp).
            libc::SYS_setpgid,
            libc::SYS_getpgid,
            // NOTE: memfd_create intentionally excluded – combined with execveat
            // it enables fileless code execution bypassing all FS controls (SEC-02).
            // Landlock bootstrap (runtime applies seccomp before Landlock)
            libc::SYS_landlock_create_ruleset,
            libc::SYS_landlock_add_rule,
            libc::SYS_landlock_restrict_self,
            // Socket/Network (safe introspection)
            libc::SYS_getsockname,
            libc::SYS_getpeername,
            libc::SYS_getsockopt,
            // Safe with network mode disabled because socket(AF_INET/AF_INET6)
            // remains blocked; this permits AF_UNIX probes such as nscd.
            libc::SYS_connect,
            // Poll/Select
            libc::SYS_ppoll,
            libc::SYS_pselect6,
            libc::SYS_epoll_create1,
            libc::SYS_epoll_ctl,
            libc::SYS_epoll_pwait,
            libc::SYS_eventfd2,
            libc::SYS_signalfd4,
            libc::SYS_timerfd_create,
            libc::SYS_timerfd_settime,
            libc::SYS_timerfd_gettime,
        ];

        // Legacy syscalls only available on x86_64 (aarch64 only has the *at variants)
        #[cfg(target_arch = "x86_64")]
        syscalls.extend_from_slice(&[
            libc::SYS_open,
            libc::SYS_stat,
            libc::SYS_lstat,
            libc::SYS_access,
            libc::SYS_readlink,
            libc::SYS_dup2,
            libc::SYS_pipe,
            libc::SYS_unlink,
            libc::SYS_rename,
            libc::SYS_link,
            libc::SYS_symlink,
            libc::SYS_chmod,
            libc::SYS_mkdir,
            libc::SYS_rmdir,
            libc::SYS_getdents,
            libc::SYS_getpgrp,
            libc::SYS_chown,
            libc::SYS_fchown,
            libc::SYS_lchown,
            libc::SYS_arch_prctl,
            libc::SYS_getrlimit,
            libc::SYS_poll,
            libc::SYS_select,
            libc::SYS_epoll_create,
            libc::SYS_epoll_wait,
            libc::SYS_eventfd,
            libc::SYS_signalfd,
        ]);

        // Resolved by name because several of these exist only on x86_64.
        syscalls.extend(
            Self::DEFAULT_COMPATIBILITY_SYSCALLS
                .iter()
                .filter_map(|name| syscall_name_to_number(name)),
        );

        syscalls
    }

    /// Former opt-in syscalls that ordinary developer tools need to work, not
    /// merely to survive (#45): an `ENOSYS` keeps the process alive, but
    /// `touch`, `tar x`, `cp -p`, `make` and `git` still fail without the
    /// timestamp calls. Each entry is either a read-only query of the
    /// caller's own namespace or equivalent to a syscall the base list
    /// already allows, so it grants no new reach:
    ///
    /// - `utimensat`/`utimes`/`utime`/`futimesat`: timestamps on files the
    ///   caller may already write (same DAC check as `write`).
    /// - `creat`: `openat(O_CREAT|O_WRONLY|O_TRUNC)`, same LSM hooks.
    /// - `fchmodat2`: `fchmodat` with a flags word (glibc >= 2.39).
    /// - `capget`: reads capability sets, which `/proc/<pid>/status` also
    ///   shows; libuv and V8 call it at startup. `capset` stays denied.
    /// - `getsid`, `getpriority`, `sched_get_priority_*`,
    ///   `sched_rr_get_interval`, `sched_getattr`: read-only, confined to
    ///   the PID namespace, siblings of queries already allowed.
    const DEFAULT_COMPATIBILITY_SYSCALLS: &'static [&'static str] = &[
        "utimensat",
        "utimes",
        "utime",
        "futimesat",
        "creat",
        "fchmodat2",
        "getsid",
        "getpriority",
        "sched_get_priority_max",
        "sched_get_priority_min",
        "sched_rr_get_interval",
        "sched_getattr",
        "capget",
    ];

    // Linux takes these syscall arguments as int, including when a caller
    // supplies nonzero upper bits in the 64-bit seccomp argument slots.
    fn int_rule(conditions: &[(u8, seccompiler::SeccompCmpOp, i32)]) -> Result<SeccompRule> {
        let invalid = |e: seccompiler::BackendError| NucleusError::SeccompError(e.to_string());
        let mut comparisons = Vec::with_capacity(conditions.len());
        for (index, op, value) in conditions {
            comparisons.push(
                SeccompCondition::new(
                    *index,
                    seccompiler::SeccompCmpArgLen::Dword,
                    op.clone(),
                    *value as u32 as u64,
                )
                .map_err(invalid)?,
            );
        }
        SeccompRule::new(comparisons).map_err(invalid)
    }

    fn network_mode_syscalls(allow_network: bool) -> Vec<i64> {
        if allow_network {
            // sendto/recvfrom/sendmsg/recvmsg are argument-filtered above
            // (MSG_OOB denial), not unconditionally allowed.
            vec![
                libc::SYS_shutdown,
                libc::SYS_bind,
                libc::SYS_listen,
                libc::SYS_accept,
                libc::SYS_accept4,
            ]
        } else {
            Vec::new()
        }
    }

    /// Get minimal syscall whitelist for basic container operation
    ///
    /// This is a restrictive whitelist that blocks dangerous syscalls:
    /// - ptrace (process tracing)
    /// - kexec_load (kernel loading)
    /// - add_key, request_key, keyctl (kernel keyring)
    /// - bpf (eBPF programs)
    /// - perf_event_open (performance monitoring)
    /// - userfaultfd (user fault handling)
    fn minimal_filter(
        allow_network: bool,
        extra_syscalls: &[String],
        allow_jit: bool,
    ) -> Result<BTreeMap<i64, Vec<SeccompRule>>> {
        let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();

        // Essential syscalls for basic operation
        let allowed_syscalls = Self::base_allowed_syscalls();

        // Allow all these syscalls unconditionally
        for syscall in allowed_syscalls {
            rules.insert(syscall, Vec::new());
        }

        // Add network-mode-specific syscalls
        for syscall in Self::network_mode_syscalls(allow_network) {
            rules.insert(syscall, Vec::new());
        }

        // Add user-requested extra syscalls (--seccomp-allow).
        // - Already in default/arg-filtered: silently accepted (no-op).
        // - In OPT_IN_SYSCALLS: added to allowlist.
        // - Security-critical denied names: WARN and blocked even if later
        //   accidentally added to OPT_IN_SYSCALLS.
        // - Known but not opt-in: WARN and blocked (defense-in-depth).
        // - Unknown name: WARN and blocked.
        for name in extra_syscalls {
            if Self::arg_filtered_in_mode(name, allow_network) {
                continue;
            }

            if let Some(nr) = syscall_name_to_number(name) {
                if let std::collections::btree_map::Entry::Vacant(entry) = rules.entry(nr) {
                    if Self::SECURITY_CRITICAL_DENIED_SYSCALLS.contains(&name.as_str())
                        || Self::PRIVILEGED_SYSCALLS.contains(&name.as_str())
                    {
                        warn!(
                            "--seccomp-allow: security-critical syscall '{}' is always blocked",
                            name
                        );
                    } else if Self::OPT_IN_SYSCALLS.contains(&name.as_str()) {
                        entry.insert(Vec::new());
                    } else {
                        warn!(
                            "--seccomp-allow: syscall '{}' is not in the opt-in allowlist – blocked",
                            name
                        );
                    }
                }
            } else {
                warn!("--seccomp-allow: unknown syscall '{}' – blocked", name);
            }
        }

        use seccompiler::SeccompCmpOp::{Eq, MaskedEq, Ne};

        // Permit ordinary synchronization, including private and realtime
        // variants. PI operations and unknown commands fall through to deny.
        let cmd_mask = libc::FUTEX_CMD_MASK as u32 as u64;
        let mut futex_rules = Vec::new();
        for op in [
            libc::FUTEX_WAIT,
            libc::FUTEX_WAKE,
            libc::FUTEX_REQUEUE,
            libc::FUTEX_CMP_REQUEUE,
            libc::FUTEX_WAKE_OP,
            libc::FUTEX_WAIT_BITSET,
            libc::FUTEX_WAKE_BITSET,
        ] {
            futex_rules.push(Self::int_rule(&[(1, MaskedEq(cmd_mask), op)])?);
        }
        rules.insert(libc::SYS_futex, futex_rules);

        // Both socket creation paths perform protocol lookup. Local IPC is
        // available in every mode, including Unix sequenced-packet sockets.
        let unix = Self::int_rule(&[(0, Eq, libc::AF_UNIX)])?;
        rules.insert(libc::SYS_socketpair, vec![unix.clone()]);
        let mut socket_rules = vec![unix];
        if allow_network {
            let type_mask = !(libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC) as u32 as u64;
            for domain in [libc::AF_INET, libc::AF_INET6] {
                for (kind, protocol) in [
                    (libc::SOCK_STREAM, libc::IPPROTO_TCP),
                    (libc::SOCK_DGRAM, libc::IPPROTO_UDP),
                ] {
                    // Protocol zero selects the default for this socket type.
                    for proto in [0, protocol] {
                        socket_rules.push(Self::int_rule(&[
                            (0, Eq, domain),
                            (1, MaskedEq(type_mask), kind),
                            (2, Eq, proto),
                        ])?);
                    }
                }
            }
            // Socket options are allowed only at well-known levels. Every
            // other level (IPPROTO_RAW, SOL_NETLINK, SOL_ALG, SOL_XFRM, ...)
            // reaches subsystems a confined workload never needs. Option
            // numbers are level-relative, so the protocol-attachment options
            // are denied per level: TCP_ULP loads upper-layer protocol
            // modules, and UDP_ENCAP routes datagrams into the xfrm
            // ESP-in-UDP input path (the Dirty Frag / Fragnesia bug class).
            // ICMPv6 is deliberately absent: its options are only reachable
            // through raw ICMPv6 sockets, which the socket() filter denies.
            let mut setsockopt_rules = Vec::new();
            for level in [libc::SOL_SOCKET, libc::IPPROTO_IP, libc::IPPROTO_IPV6] {
                setsockopt_rules.push(Self::int_rule(&[(1, Eq, level)])?);
            }
            for (level, option) in [
                (libc::IPPROTO_TCP, libc::TCP_ULP),
                (libc::IPPROTO_UDP, libc::UDP_ENCAP),
            ] {
                setsockopt_rules.push(Self::int_rule(&[(1, Eq, level), (2, Ne, option)])?);
            }
            rules.insert(libc::SYS_setsockopt, setsockopt_rules);
        }

        // Out-of-band data stays denied: MSG_OOB reaches TCP urgent-data
        // handling and, on AF_UNIX, the same descriptor-heavy paths as
        // ordinary data. It is filtered on the flags argument; passing
        // descriptors with SCM_RIGHTS on AF_UNIX is not seccomp-filterable
        // and remains an accepted residual risk.
        //
        // These transfer entry points are argument-filtered in every network
        // mode, not only when networking is enabled (#45). socket() creation
        // is already family-filtered per mode — with networking denied a
        // workload can only hold AF_UNIX descriptors — so sendto/recvfrom/
        // sendmsg/recvmsg add no reach beyond read/write on descriptors the
        // workload already holds, while killing them took down agent
        // tooling that uses Unix datagram sockets under network = none
        // (Codex's signal thread recvfrom'd its notification socket and died
        // with SIGSYS before running any command).
        for (nr, flags_arg) in [
            (libc::SYS_sendto, 3),
            (libc::SYS_recvfrom, 3),
            (libc::SYS_sendmsg, 2),
            (libc::SYS_recvmsg, 2),
        ] {
            rules.insert(
                nr,
                vec![Self::int_rule(&[(
                    flags_arg,
                    MaskedEq(libc::MSG_OOB as u64),
                    0,
                )])?],
            );
        }
        rules.insert(libc::SYS_socket, socket_rules);

        // ioctl: allow only safe terminal operations (arg0 = request code)
        let ioctl_allowed: &[u64] = &[
            0x5401,         // TCGETS
            libc::TCGETS2,  // termios2 read-only query used by modern shells
            0x5402,         // TCSETS
            0x5403,         // TCSETSW
            0x5404,         // TCSETSF
            0x540B,         // TCFLSH
            0x540E,         // TIOCSCTTY
            0x540F,         // TIOCGPGRP
            0x5410,         // TIOCSPGRP
            0x5413,         // TIOCGWINSZ
            0x5429,         // TIOCGSID
            libc::TIOCGPTN, // read-only pseudo-terminal number query: Bun asks it of stdin at start
            0x541B,         // FIONREAD
            0x5421,         // M12: FIONBIO – allowed because fcntl(F_SETFL, O_NONBLOCK)
            // achieves the same result and is already permitted. Blocking
            // FIONBIO only breaks tokio/mio for no security gain.
            0x5451, // FIOCLEX
            0x5450, // FIONCLEX
        ];
        let mut ioctl_rules = Vec::new();
        for &request in ioctl_allowed {
            let condition = SeccompCondition::new(
                1, // arg1 is the request code for ioctl(fd, request, ...)
                seccompiler::SeccompCmpArgLen::Dword,
                seccompiler::SeccompCmpOp::Eq,
                request,
            )
            .map_err(|e| {
                NucleusError::SeccompError(format!("Failed to create ioctl condition: {}", e))
            })?;
            let rule = SeccompRule::new(vec![condition]).map_err(|e| {
                NucleusError::SeccompError(format!("Failed to create ioctl rule: {}", e))
            })?;
            ioctl_rules.push(rule);
        }
        rules.insert(libc::SYS_ioctl, ioctl_rules);

        // prctl: allow only safe operations.
        // Notably absent (hit default deny):
        //   PR_CAPBSET_DROP (24) – could weaken the capability bounding set
        //   PR_SET_SECUREBITS (28) – could disable secure-exec restrictions
        //   PR_CAP_AMBIENT mutations – could activate retained inheritable caps
        let prctl_allowed: &[u64] = &[
            1,  // PR_SET_PDEATHSIG
            2,  // PR_GET_PDEATHSIG
            15, // PR_SET_NAME
            16, // PR_GET_NAME
            23, // PR_CAPBSET_READ – glibc probes this at startup to discover
            // cap_last_cap when /proc/sys is masked. Read-only, harmless
            // after capabilities have been dropped.
            27, // PR_GET_SECUREBITS – read-only query of securebits flags
            36, // PR_SET_CHILD_SUBREAPER – safe, only affects own descendants
            37, // PR_GET_CHILD_SUBREAPER
            38, // PR_SET_NO_NEW_PRIVS
            40, // PR_GET_TID_ADDRESS – read-only, returns thread ID address
            39, // PR_GET_NO_NEW_PRIVS
            // Bun queries its memory policy at startup.
            PR_GET_MDWE as u64,
        ];
        let mut prctl_rules = Vec::new();
        for &option in prctl_allowed {
            let condition = SeccompCondition::new(
                0, // arg0 is the option for prctl(option, ...)
                seccompiler::SeccompCmpArgLen::Dword,
                seccompiler::SeccompCmpOp::Eq,
                option,
            )
            .map_err(|e| {
                NucleusError::SeccompError(format!("Failed to create prctl condition: {}", e))
            })?;
            let rule = SeccompRule::new(vec![condition]).map_err(|e| {
                NucleusError::SeccompError(format!("Failed to create prctl rule: {}", e))
            })?;
            prctl_rules.push(rule);
        }

        let ambient_option = SeccompCondition::new(
            0, // arg0 is the option for prctl(option, ...)
            seccompiler::SeccompCmpArgLen::Dword,
            seccompiler::SeccompCmpOp::Eq,
            libc::PR_CAP_AMBIENT as u64,
        )
        .map_err(|e| {
            NucleusError::SeccompError(format!(
                "Failed to create PR_CAP_AMBIENT prctl condition: {}",
                e
            ))
        })?;
        let ambient_is_set = SeccompCondition::new(
            1, // arg1 is the PR_CAP_AMBIENT subcommand.
            seccompiler::SeccompCmpArgLen::Dword,
            seccompiler::SeccompCmpOp::Eq,
            libc::PR_CAP_AMBIENT_IS_SET as u64,
        )
        .map_err(|e| {
            NucleusError::SeccompError(format!(
                "Failed to create PR_CAP_AMBIENT_IS_SET prctl condition: {}",
                e
            ))
        })?;
        let ambient_probe_rule =
            SeccompRule::new(vec![ambient_option, ambient_is_set]).map_err(|e| {
                NucleusError::SeccompError(format!(
                    "Failed to create PR_CAP_AMBIENT_IS_SET prctl rule: {}",
                    e
                ))
            })?;
        prctl_rules.push(ambient_probe_rule);
        // Naming an anonymous mapping (it shows up in /proc/<pid>/maps) is
        // metadata on memory the caller already owns. V8 and abseil name
        // every region they map, so Node 26 calls this before user code
        // runs. Other PR_SET_VMA subcommands still hit the default deny.
        prctl_rules.push(Self::int_rule(&[
            (0, Eq, PR_SET_VMA),
            (1, Eq, PR_SET_VMA_ANON_NAME),
        ])?);
        rules.insert(libc::SYS_prctl, prctl_rules);

        // M3: prlimit64 – only allow GET (new_limit == NULL, i.e. arg2 == 0).
        // SET operations could raise RLIMIT_NPROC to bypass fork-bomb protection.
        let prlimit_condition = SeccompCondition::new(
            2, // arg2 = new_limit pointer for prlimit64(pid, resource, new_limit, old_limit)
            seccompiler::SeccompCmpArgLen::Qword,
            seccompiler::SeccompCmpOp::Eq,
            0u64, // new_limit == NULL means GET-only
        )
        .map_err(|e| {
            NucleusError::SeccompError(format!("Failed to create prlimit64 condition: {}", e))
        })?;
        let prlimit_rule = SeccompRule::new(vec![prlimit_condition]).map_err(|e| {
            NucleusError::SeccompError(format!("Failed to create prlimit64 rule: {}", e))
        })?;
        rules.insert(libc::SYS_prlimit64, vec![prlimit_rule]);

        // These syscalls all take the protection mask in argument 2. Without
        // a JIT allowance the filter rejects any mask carrying both
        // PROT_WRITE and PROT_EXEC (W^X); see `--allow-jit` for the opt-out
        // that JIT runtimes (V8, JVM, PyPy, .NET) need.
        if allow_jit {
            // A mapping that is writable and executable at once is exactly
            // what a JIT code range needs, so the argument filter is dropped
            // and the syscalls join the bitmap allowlist. `pkey_mprotect` is
            // included without a separate --seccomp-allow entry: V8's PKU
            // path manages code permissions with it. Executable SysV shared
            // memory (`shmat` with SHM_EXEC) stays denied; JIT runtimes use
            // anonymous memory, and shm segments would outlive the workload.
            for nr in [libc::SYS_mmap, libc::SYS_mprotect, libc::SYS_pkey_mprotect] {
                rules.insert(nr, Vec::new());
            }
            info!(
                "JIT allowance: permitting write+execute mappings (mmap, mprotect, pkey_mprotect)"
            );
        } else {
            let prot_rules = [libc::PROT_WRITE, libc::PROT_EXEC]
                .into_iter()
                .map(|bit| Self::int_rule(&[(2, MaskedEq(bit as u64), 0)]))
                .collect::<Result<Vec<_>>>()?;
            rules.insert(libc::SYS_mmap, prot_rules.clone());
            if extra_syscalls.iter().any(|name| name == "pkey_mprotect") {
                rules.insert(libc::SYS_pkey_mprotect, prot_rules.clone());
            }
            rules.insert(libc::SYS_mprotect, prot_rules);
        }
        // Deny every executable attachment. A read-only executable view can
        // alias a writable attachment of the same segment.
        rules.insert(
            libc::SYS_shmat,
            vec![Self::int_rule(&[(2, MaskedEq(libc::SHM_EXEC as u64), 0)])?],
        );
        if extra_syscalls.iter().any(|name| name == "personality") {
            rules.insert(libc::SYS_personality, vec![Self::int_rule(&[(0, Eq, -1)])?]);
        }
        // mknod/mknodat: FIFOs, sockets and regular files only. Device nodes
        // stay denied. The kernel reads the mode as a 16-bit umode_t.
        for (name, mode_arg) in [("mknod", 1), ("mknodat", 2)] {
            let Some(nr) = syscall_name_to_number(name) else {
                continue;
            };
            if extra_syscalls.iter().any(|extra| extra == name) {
                let node_rules = [0, libc::S_IFREG, libc::S_IFIFO, libc::S_IFSOCK]
                    .into_iter()
                    .map(|kind| {
                        Self::int_rule(&[(mode_arg, MaskedEq(libc::S_IFMT as u64), kind as i32)])
                    })
                    .collect::<Result<Vec<_>>>()?;
                rules.insert(nr, node_rules);
            }
        }
        // kcmp: file-description comparison only (used by Mesa and systemd).
        if extra_syscalls.iter().any(|name| name == "kcmp") {
            rules.insert(
                libc::SYS_kcmp,
                vec![Self::int_rule(&[(2, Eq, Self::KCMP_FILE)])?],
            );
        }

        // preadv2/pwritev2: allow only flags == 0, which makes them equivalent
        // to preadv/pwritev. Nonzero RWF_* flags include cache-observing
        // behavior such as RWF_NOWAIT and future flags seccomp cannot review.
        for (syscall, name) in [
            (libc::SYS_preadv2, "preadv2"),
            (libc::SYS_pwritev2, "pwritev2"),
        ] {
            let condition = SeccompCondition::new(
                5, // arg5 = flags for preadv2/pwritev2(fd, iov, iovcnt, off_lo, off_hi, flags)
                seccompiler::SeccompCmpArgLen::Qword,
                seccompiler::SeccompCmpOp::Eq,
                0,
            )
            .map_err(|e| {
                NucleusError::SeccompError(format!(
                    "Failed to create {} flags condition: {}",
                    name, e
                ))
            })?;
            let rule = SeccompRule::new(vec![condition]).map_err(|e| {
                NucleusError::SeccompError(format!("Failed to create {} rule: {}", name, e))
            })?;
            rules.insert(syscall, vec![rule]);
        }

        // clone3 is intentionally absent from the allow map. Its flags live in a
        // user pointer (struct clone_args), which seccomp BPF cannot dereference,
        // so it cannot be safely namespace-filtered. The BPF compiler adds an
        // exact-match ENOSYS deny for clone3 so libc falls back to filtered clone.

        // clone: allow but deny namespace-creating flags to prevent nested namespace creation
        rules.insert(libc::SYS_clone, vec![Self::clone_rule(&[])?]);

        // Deny direct execution by descriptor. Native procfs mount restrictions
        // separately cover pathname resolution through procfs descriptor links.
        let execveat_condition = SeccompCondition::new(
            4, // arg4 = flags for execveat(dirfd, pathname, argv, envp, flags)
            seccompiler::SeccompCmpArgLen::Dword,
            seccompiler::SeccompCmpOp::MaskedEq(libc::AT_EMPTY_PATH as u64),
            0, // (flags & AT_EMPTY_PATH) == 0: AT_EMPTY_PATH not set
        )
        .map_err(|e| {
            NucleusError::SeccompError(format!("Failed to create execveat condition: {}", e))
        })?;
        let execveat_rule = SeccompRule::new(vec![execveat_condition]).map_err(|e| {
            NucleusError::SeccompError(format!("Failed to create execveat rule: {}", e))
        })?;
        rules.insert(libc::SYS_execveat, vec![execveat_rule]);

        Ok(rules)
    }

    /// Validate `--seccomp-allow` entries for production mode.
    ///
    /// Development runs warn and ignore unsupported names at filter construction
    /// time. Production mode rejects them early so operators cannot accidentally
    /// believe a weakened or unsupported syscall fragment was applied.
    pub fn validate_extra_syscalls_for_production(
        allow_network: bool,
        extra_syscalls: &[String],
    ) -> Result<()> {
        let base_syscalls = Self::base_allowed_syscalls();
        let network_syscalls = Self::network_mode_syscalls(allow_network);

        for name in extra_syscalls {
            let Some(nr) = syscall_name_to_number(name) else {
                return Err(NucleusError::ConfigError(format!(
                    "Production mode rejects unknown --seccomp-allow syscall '{}'",
                    name
                )));
            };

            if base_syscalls.contains(&nr)
                || network_syscalls.contains(&nr)
                || Self::arg_filtered_in_mode(name, allow_network)
            {
                continue;
            }

            if Self::SECURITY_CRITICAL_DENIED_SYSCALLS.contains(&name.as_str())
                || Self::PRIVILEGED_SYSCALLS.contains(&name.as_str())
            {
                return Err(NucleusError::ConfigError(format!(
                    "Production mode forbids --seccomp-allow for security-critical syscall '{}'",
                    name
                )));
            }

            if Self::OPT_IN_SYSCALLS.contains(&name.as_str()) {
                continue;
            }

            return Err(NucleusError::ConfigError(format!(
                "Production mode rejects unsupported --seccomp-allow syscall '{}'",
                name
            )));
        }

        Ok(())
    }

    /// Compile the minimal BPF filter without applying it
    ///
    /// This is useful for benchmarking filter compilation overhead
    /// without the irreversible side effect of applying the filter.
    ///
    /// Uses bitmap-based BPF compilation for O(1) syscall dispatch.
    pub fn compile_minimal_filter() -> Result<BpfProgram> {
        Self::compile_builtin(true, &[], false, false)
    }

    /// Expose minimal_filter for tests in sibling modules.
    #[cfg(test)]
    pub(crate) fn minimal_filter_for_test(
        allow_network: bool,
        extra_syscalls: &[String],
        allow_jit: bool,
    ) -> BTreeMap<i64, Vec<SeccompRule>> {
        Self::minimal_filter(allow_network, extra_syscalls, allow_jit).unwrap()
    }

    #[cfg(test)]
    pub(super) fn errno_denied_syscalls_for_test() -> &'static [ErrnoRule] {
        Self::errno_denied_syscalls()
    }

    /// Apply seccomp filter
    ///
    /// This implements the transition: no_filter -> whitelist_active
    /// in the seccomp state machine (NucleusSecurity_Seccomp_SeccompEnforcement.tla)
    ///
    /// Once applied, the filter cannot be removed (irreversible property)
    /// In rootless mode or if seccomp setup fails, this will warn and continue
    pub fn apply_minimal_filter(&mut self) -> Result<bool> {
        self.apply_minimal_filter_with_mode(false, false)
    }

    /// Apply seccomp filter with configurable failure behavior
    ///
    /// When `best_effort` is true, failures are logged and execution continues.
    /// When false, seccomp setup is fail-closed.
    pub fn apply_minimal_filter_with_mode(
        &mut self,
        best_effort: bool,
        log_denied: bool,
    ) -> Result<bool> {
        self.apply_filter_for_network_mode(true, best_effort, log_denied, &[])
    }

    /// Apply seccomp filter with network-mode-aware socket restrictions
    ///
    /// When `allow_network` is false, `SYS_socket` is restricted to AF_UNIX only,
    /// preventing creation of network sockets (AF_INET, AF_INET6, etc.).
    /// With networking enabled, IPv4 and IPv6 TCP and UDP sockets are also permitted.
    ///
    /// When `best_effort` is true, failures are logged and execution continues.
    /// When false, seccomp setup is fail-closed.
    pub fn apply_filter_for_network_mode(
        &mut self,
        allow_network: bool,
        best_effort: bool,
        log_denied: bool,
        extra_syscalls: &[String],
    ) -> Result<bool> {
        self.apply_filter_with_options(
            allow_network,
            best_effort,
            log_denied,
            extra_syscalls,
            /* gpu_mode */ false,
        )
    }

    /// Apply the seccomp filter with an optional GPU relaxation.
    ///
    /// GPU mode permits vendor request codes while blocking terminal input
    /// injection and Linux console multiplexing on every descriptor.
    pub fn apply_filter_with_options(
        &mut self,
        allow_network: bool,
        best_effort: bool,
        log_denied: bool,
        extra_syscalls: &[String],
        gpu_mode: bool,
    ) -> Result<bool> {
        if self.applied {
            debug!("Seccomp filter already applied, skipping");
            return Ok(true);
        }

        info!(allow_network, gpu_mode, "Applying seccomp filter");

        let bpf_prog = match Self::compile_builtin(allow_network, extra_syscalls, gpu_mode, false) {
            Ok(program) => program,
            Err(e) if best_effort => {
                warn!(
                    "Failed to compile seccomp filter: {} (continuing without seccomp)",
                    e
                );
                return Ok(false);
            }
            Err(e) => return Err(e),
        };

        // Apply the filter
        match Self::apply_bpf_program(&bpf_prog, log_denied) {
            Ok(_) => {
                self.applied = true;
                info!("Successfully applied seccomp filter");
                Ok(true)
            }
            Err(e) => {
                if best_effort {
                    warn!(
                        "Failed to apply seccomp filter: {} (continuing without seccomp)",
                        e
                    );
                    Ok(false)
                } else {
                    Err(NucleusError::SeccompError(format!(
                        "Failed to apply seccomp filter: {}",
                        e
                    )))
                }
            }
        }
    }

    pub(super) fn compile_builtin(
        allow_network: bool,
        extra_syscalls: &[String],
        gpu_mode: bool,
        allow_jit: bool,
    ) -> Result<BpfProgram> {
        let mut rules = Self::minimal_filter(allow_network, extra_syscalls, allow_jit)?;
        if gpu_mode {
            // Keep the normal allowlist for legacy Linux tty requests (0x54xx)
            // and deny the legacy console keyboard (0x4Bxx) and virtual
            // terminal (0x56xx) requests. Driver commands outside those ranges
            // remain available: DRM, NVIDIA and KFD requests carry direction
            // and size bits above bit 16. The kernel truncates the request to
            // unsigned int on every supported ABI.
            use seccompiler::SeccompCmpOp::{Gt, Lt};
            let ioctl = rules
                .get_mut(&libc::SYS_ioctl)
                .expect("built-in ioctl rules");
            ioctl.push(Self::int_rule(&[(1, Lt, 0x4b00)])?);
            ioctl.push(Self::int_rule(&[(1, Gt, 0x4bff), (1, Lt, 0x5400)])?);
            ioctl.push(Self::int_rule(&[(1, Gt, 0x54ff), (1, Lt, 0x5600)])?);
            ioctl.push(Self::int_rule(&[(1, Gt, 0x56ff)])?);
            info!("GPU mode: permitting driver ioctls with legacy tty and console filtering");
        }
        // An opt-in syscall that was not requested is refused with ENOSYS
        // instead of SIGSYS (#45). The opt-in set is, by construction, calls
        // Nucleus considers safe to allow; killing an agent workload that
        // merely probes one — inotify_init1 watchers, utimensat timestamps
        // from `touch`/`tar`/`git`, pidfd_open from Go and tokio, pkey_alloc
        // from V8, libuv's io_uring_setup probe — left only an opaque kernel
        // audit record, while ENOSYS is indistinguishable from a kernel that
        // lacks the call, so runtimes and libc fall back or report a normal
        // error. Docker's default profile returns EPERM for every disallowed
        // call, and #35 made the same change for nested namespace creation.
        // SECURITY_CRITICAL_DENIED_SYSCALLS and PRIVILEGED_SYSCALLS keep the
        // KILL_PROCESS default: their deny is the security boundary, not a
        // capability probe. Requesting a name via --seccomp-allow (or a
        // custom profile that lists it) suppresses the override and yields
        // the real syscall. This generalizes the previous splice/tee/sendfile
        // special case, which is why those transfers still degrade to
        // read/write loops when not requested.
        let mut errno_rules = Self::errno_denied_syscalls().to_vec();
        let mut opt_in_names: Vec<String> = Self::OPT_IN_SYSCALLS
            .iter()
            .map(|name| (*name).to_string())
            .collect();
        opt_in_names.extend(Self::opt_in_arg_filtered());
        opt_in_names.sort();
        opt_in_names.dedup();
        for name in &opt_in_names {
            // Every opt-in name must have a number mapping; a unit test
            // enforces it so a new list entry cannot silently lose its
            // errno override again (the sync_file_range gap from #45).
            if let Some(nr) = syscall_name_to_number(name) {
                if !rules.contains_key(&nr) {
                    errno_rules.push(ErrnoRule {
                        nr,
                        arg0: None,
                        arg1: None,
                        errno: libc::ENOSYS,
                        extra_args: &[],
                    });
                }
            }
        }
        errno_rules.extend(Self::wx_errno_rules(&rules));
        Self::compile_rules(rules, &errno_rules)
    }

    /// Apply a seccomp profile loaded from a JSON file.
    ///
    /// The profile format is a JSON object with:
    /// ```json
    /// {
    ///   "defaultAction": "SCMP_ACT_ERRNO",
    ///   "syscalls": [
    ///     { "names": ["read", "write", "open", ...], "action": "SCMP_ACT_ALLOW" }
    ///   ]
    /// }
    /// ```
    ///
    /// The native OCI subset supports syscall allowlists and clone predicates.
    /// Built-in argument restrictions still apply, including the namespace mask.
    /// Unsupported argument predicates are rejected.
    ///
    /// If `expected_sha256` is provided, the file's SHA-256 hash is verified
    /// against it before loading. This prevents silent profile tampering.
    pub fn apply_profile_from_file(
        &mut self,
        profile_path: &Path,
        expected_sha256: Option<&str>,
        audit_mode: bool,
        allow_jit: bool,
    ) -> Result<bool> {
        if self.applied {
            debug!("Seccomp filter already applied, skipping");
            return Ok(true);
        }

        let program = Self::compile_profile(profile_path, expected_sha256, allow_jit)?;
        Self::apply_bpf_program(&program, audit_mode)?;
        self.applied = true;
        Ok(true)
    }

    fn clone_rule(args: &[SeccompArgFilter]) -> Result<SeccompRule> {
        use seccompiler::{SeccompCmpArgLen::Qword, SeccompCmpOp};
        let invalid = |e: seccompiler::BackendError| NucleusError::SeccompError(e.to_string());
        let mut conditions = vec![SeccompCondition::new(
            0,
            Qword,
            SeccompCmpOp::MaskedEq(DENIED_CLONE_NAMESPACE_FLAGS),
            0,
        )
        .map_err(invalid)?];
        for arg in args {
            let (op, value) = match arg.op.as_str() {
                "SCMP_CMP_EQ" => (SeccompCmpOp::Eq, arg.value),
                "SCMP_CMP_NE" => (SeccompCmpOp::Ne, arg.value),
                "SCMP_CMP_LT" => (SeccompCmpOp::Lt, arg.value),
                "SCMP_CMP_LE" => (SeccompCmpOp::Le, arg.value),
                "SCMP_CMP_GT" => (SeccompCmpOp::Gt, arg.value),
                "SCMP_CMP_GE" => (SeccompCmpOp::Ge, arg.value),
                "SCMP_CMP_MASKED_EQ" if arg.value_two & !arg.value == 0 => {
                    (SeccompCmpOp::MaskedEq(arg.value), arg.value_two)
                }
                _ => {
                    return Err(NucleusError::SeccompError(format!(
                        "Invalid clone argument comparison {}",
                        arg.op
                    )))
                }
            };
            let index = u8::try_from(arg.index).map_err(|_| {
                NucleusError::SeccompError(format!("Invalid argument index {}", arg.index))
            })?;
            conditions.push(SeccompCondition::new(index, Qword, op, value).map_err(invalid)?);
        }
        SeccompRule::new(conditions).map_err(invalid)
    }

    pub(super) fn compile_profile(
        profile_path: &Path,
        expected_sha256: Option<&str>,
        allow_jit: bool,
    ) -> Result<BpfProgram> {
        let profile: SeccompProfile = super::load_json_policy(profile_path, expected_sha256)?;
        // Build filter from profile
        let mut rules: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();

        for syscall_group in &profile.syscalls {
            if (!syscall_group.args.is_empty()
                && syscall_group.names.iter().any(|name| name != "clone"))
                || (syscall_group.action != "SCMP_ACT_ALLOW"
                    && syscall_group.names.iter().any(|name| name == "clone"))
            {
                return Err(NucleusError::SeccompError(format!(
                    "Unsupported native seccomp rule for {}",
                    syscall_group.names.join(", ")
                )));
            }
            if syscall_group.action == "SCMP_ACT_ALLOW" {
                for name in &syscall_group.names {
                    if Self::PRIVILEGED_SYSCALLS.contains(&name.as_str()) {
                        return Err(NucleusError::SeccompError(format!(
                            "Native seccomp profile cannot allow {name}"
                        )));
                    }
                    if name == "clone" {
                        rules
                            .entry(libc::SYS_clone)
                            .or_default()
                            .push(Self::clone_rule(&syscall_group.args)?);
                        continue;
                    }
                    if name == "clone3" {
                        warn!(
                            "Custom seccomp profile requested clone3; ignoring it and returning \
                             ENOSYS because clone3 namespace flags cannot be argument-filtered"
                        );
                        continue;
                    }
                    if let Some(nr) = syscall_name_to_number(name) {
                        rules.insert(nr, Vec::new());
                    } else {
                        warn!("Unknown syscall in profile: {} (skipping)", name);
                    }
                }
            }
        }

        // SEC-01: Merge built-in argument filters for security-critical syscalls.
        // Custom profiles that allow clone/ioctl/prctl/socket/mprotect by name
        // without argument-level filters would silently remove all hardening.
        // Overwrite their empty rules with the built-in argument-filtered rules.
        // A JIT allowance leaves the memory-protection rules empty, so under
        // `--allow-jit` a profile that lists those syscalls keeps allowing them
        // unconditionally.
        let builtin_rules = Self::minimal_filter(true, &Self::opt_in_arg_filtered(), allow_jit)?;
        for syscall_name in Self::ARG_FILTERED_SYSCALLS {
            if let Some(nr) = syscall_name_to_number(syscall_name) {
                if let std::collections::btree_map::Entry::Occupied(mut entry) = rules.entry(nr) {
                    if let Some(builtin) = builtin_rules.get(&nr) {
                        if entry.get().is_empty() && !builtin.is_empty() {
                            info!(
                                "Merging built-in argument filters for '{}' into custom profile",
                                syscall_name
                            );
                            entry.insert(builtin.clone());
                        }
                    }
                }
            }
        }
        let mut errno_rules = Self::errno_denied_syscalls().to_vec();
        errno_rules.extend(Self::wx_errno_rules(&rules));
        Self::compile_rules(rules, &errno_rules)
    }

    fn compile_rules(
        rules: BTreeMap<i64, Vec<SeccompRule>>,
        errno_rules: &[ErrnoRule],
    ) -> Result<BpfProgram> {
        let arch = std::env::consts::ARCH.try_into().map_err(|e| {
            NucleusError::SeccompError(format!("Unsupported architecture: {:?}", e))
        })?;
        super::seccomp_bpf::compile_bitmap_bpf_with_errno_syscalls(
            rules,
            errno_rules,
            SeccompAction::KillProcess,
            SeccompAction::Allow,
            arch,
        )
    }

    /// Keep descendants of a timed probe in the private process group that
    /// the host signals. Install before the workload's seccomp program.
    pub(crate) fn confine_probe_process_group() -> Result<()> {
        let mut rules = BTreeMap::new();
        for nr in [libc::SYS_setpgid, libc::SYS_setsid] {
            rules.insert(nr, Vec::new());
            #[cfg(target_arch = "x86_64")]
            rules.insert(nr | 0x4000_0000, Vec::new()); // x32 ABI
        }
        let filter = SeccompFilter::new(
            rules,
            SeccompAction::Allow,
            SeccompAction::Errno(libc::EPERM as u32),
            std::env::consts::ARCH.try_into().map_err(|e| {
                NucleusError::SeccompError(format!("Unsupported architecture: {:?}", e))
            })?,
        )
        .map_err(|e| NucleusError::SeccompError(e.to_string()))?;
        let program = filter
            .try_into()
            .map_err(|e: seccompiler::BackendError| NucleusError::SeccompError(e.to_string()))?;
        Self::apply_bpf_program(&program, false)
    }

    /// Install an allow-all seccomp filter with SECCOMP_FILTER_FLAG_LOG.
    ///
    /// Used in trace mode: all syscalls are allowed but logged to the kernel
    /// audit subsystem. A separate reader collects the logged syscalls.
    pub fn apply_trace_filter(&mut self) -> Result<bool> {
        if self.applied {
            debug!("Seccomp filter already applied, skipping trace filter");
            return Ok(true);
        }

        info!("Applying seccomp trace filter (allow-all + LOG)");

        let bpf_prog = Self::compile_trace_filter()?;

        // Apply with LOG flag so kernel audits every syscall.
        Self::apply_bpf_program(&bpf_prog, true)?;
        self.applied = true;
        info!("Seccomp trace filter applied (all syscalls allowed + logged)");
        Ok(true)
    }

    fn compile_trace_filter() -> Result<BpfProgram> {
        // Create an empty rule set. SeccompAction::Log allows each syscall
        // while requesting an audit/log record; SeccompFilter requires the
        // unused match action to be distinct from the mismatch action.
        let filter = SeccompFilter::new(
            BTreeMap::new(),
            SeccompAction::Log,   // default: allow everything and log it
            SeccompAction::Allow, // match action (unused – no rules)
            std::env::consts::ARCH.try_into().map_err(|e| {
                NucleusError::SeccompError(format!("Unsupported architecture: {:?}", e))
            })?,
        )
        .map_err(|e| NucleusError::SeccompError(format!("Failed to create trace filter: {}", e)))?;

        filter
            .try_into()
            .map_err(|e| NucleusError::SeccompError(format!("Failed to compile trace BPF: {}", e)))
    }

    /// Syscalls that the built-in filter restricts at the argument level.
    /// Custom profiles allowing these without argument filters weaken security.
    const ARG_FILTERED_SYSCALLS: &'static [&'static str] = &[
        "clone",
        "execveat",
        "futex",
        "ioctl",
        "mmap",
        "mprotect",
        "pkey_mprotect",
        "personality",
        "shmat",
        "mknod",
        "mknodat",
        "kcmp",
        "preadv2",
        "prctl",
        "pwritev2",
        "recvfrom",
        "recvmsg",
        "sendmsg",
        "sendto",
        "setsockopt",
        "socket",
        "socketpair",
    ];

    const KCMP_FILE: i32 = 0;

    /// Argument-filtered syscalls that are only available in network modes.
    /// The send/recv transfer entry points are argument-filtered in every
    /// mode (see minimal_filter); setsockopt stays network-only because its
    /// option levels reach protocol subsystems a confined workload never
    /// needs.
    const NETWORK_ARG_FILTERED_SYSCALLS: &'static [&'static str] = &["setsockopt"];

    /// Argument-filtered syscalls that are absent unless explicitly requested.
    fn opt_in_arg_filtered() -> Vec<String> {
        ["pkey_mprotect", "personality", "mknod", "mknodat", "kcmp"]
            .map(String::from)
            .to_vec()
    }

    fn arg_filtered_in_mode(name: &str, allow_network: bool) -> bool {
        Self::ARG_FILTERED_SYSCALLS.contains(&name)
            && (allow_network || !Self::NETWORK_ARG_FILTERED_SYSCALLS.contains(&name))
    }

    /// Security-critical syscalls that must not be re-enabled by the
    /// convenience `--seccomp-allow` fragment mechanism.
    const SECURITY_CRITICAL_DENIED_SYSCALLS: &'static [&'static str] = &[
        // Namespace entry/creation bypasses clone namespace-flag filtering.
        "clone3",
        "unshare",
        "setns",
        // Kernel keyrings are deliberately outside the built-in policy.
        "add_key",
        "request_key",
        "keyctl",
    ];

    // These operations are forbidden even with an explicit profile.
    const PRIVILEGED_SYSCALLS: &'static [&'static str] = &[
        // Host-facing descriptors, kernel log and clocks.
        "pidfd_getfd",
        "open_by_handle_at",
        "syslog",
        "clock_settime",
        "clock_adjtime",
        "adjtimex",
        "settimeofday",
        // Namespace entry and mount attribute changes can weaken the mount
        // hardening (nosuid/nodev/noexec, read-only) verified at setup, which
        // the kernel does not lock across user namespaces.
        "unshare",
        "setns",
        "mount_setattr",
        // Writable aliases of executable memory bypass the mapping checks.
        "memfd_create",
        "memfd_secret",
        "ptrace",
        "process_vm_writev",
    ];

    /// Refuse a mapping that is writable and executable at once with
    /// `EACCES` instead of killing the process (#46).
    ///
    /// The invariant is unchanged: without `--allow-jit` no such mapping can
    /// be created. Only the failure mode changes. `EACCES` is what the kernel
    /// itself returns when SELinux `execmem` or `PR_SET_MDWE` refuses the same
    /// request, so a JIT runtime started without the allowance reports the
    /// refusal (the JVM: "Failed to mark memory page as executable") where it
    /// used to leave only a SIGSYS core dump.
    ///
    /// A rule is emitted only for a protection syscall that is present and
    /// still argument-filtered: the JIT allowance makes them unconditional,
    /// and a syscall the policy does not list keeps its own verdict.
    fn wx_errno_rules(rules: &BTreeMap<i64, Vec<SeccompRule>>) -> Vec<ErrnoRule> {
        const WRITE_AND_EXEC: &[(u8, ArgMatch)] = &[
            (2, ArgMatch::AnyBit(libc::PROT_WRITE as u32)),
            (2, ArgMatch::AnyBit(libc::PROT_EXEC as u32)),
        ];
        [libc::SYS_mmap, libc::SYS_mprotect, libc::SYS_pkey_mprotect]
            .into_iter()
            .filter(|nr| rules.get(nr).is_some_and(|chain| !chain.is_empty()))
            .map(|nr| ErrnoRule {
                nr,
                arg0: None,
                arg1: None,
                errno: libc::EACCES,
                extra_args: WRITE_AND_EXEC,
            })
            .collect()
    }

    fn errno_denied_syscalls() -> &'static [ErrnoRule] {
        &[
            ErrnoRule {
                nr: libc::SYS_clone3,
                arg0: None,
                arg1: None,
                errno: libc::ENOSYS,
                extra_args: &[],
            },
            // Nested sandboxes (bubblewrap, `unshare -U`, Codex's tool
            // sandbox) create namespaces. Refusing with EPERM, the errno an
            // unprivileged caller gets from the kernel, lets them report the
            // failure or detect that they already run inside a sandbox;
            // killing them left only an opaque SIGSYS. clone without
            // namespace flags and unshare of non-namespace state still go
            // through the regular rules.
            ErrnoRule {
                nr: libc::SYS_clone,
                arg0: Some(ArgMatch::AnyBit(DENIED_CLONE_NAMESPACE_FLAGS as u32)),
                arg1: None,
                errno: libc::EPERM,
                extra_args: &[],
            },
            ErrnoRule {
                nr: libc::SYS_unshare,
                arg0: Some(ArgMatch::AnyBit(DENIED_CLONE_NAMESPACE_FLAGS as u32)),
                arg1: None,
                errno: libc::EPERM,
                extra_args: &[],
            },
            ErrnoRule {
                nr: libc::SYS_setns,
                arg0: None,
                arg1: None,
                errno: libc::EPERM,
                extra_args: &[],
            },
            // Claude Code follows PR_GET_MDWE with a best-effort request
            // to set MDWE. Keep the policy fixed and let startup continue.
            ErrnoRule {
                nr: libc::SYS_prctl,
                arg0: Some(ArgMatch::Eq(PR_SET_MDWE as u32)),
                arg1: None,
                errno: libc::EPERM,
                extra_args: &[],
            },
            // Nix wrappers probe PR_SET_MM_ARG_START and tolerate EPERM.
            ErrnoRule {
                nr: libc::SYS_prctl,
                arg0: Some(ArgMatch::Eq(libc::PR_SET_MM as u32)),
                arg1: None,
                errno: libc::EPERM,
                extra_args: &[],
            },
            // coreutils 9.x `cp` probes FICLONE (and FICLONERANGE) on every
            // copy attempt and falls back to a plain read/write loop when the
            // ioctl fails with EOPNOTSUPP. Killing the probe would terminate
            // ordinary file copies with SIGSYS on modern distributions, so the
            // request is denied with the errno the kernel returns on
            // filesystems without reflink support. Both fds are already open
            // under the filter's file rules, so the fallback path performs the
            // same copy with equivalent permissions.
            ErrnoRule {
                nr: libc::SYS_ioctl,
                arg0: None,
                arg1: Some(ArgMatch::Eq(libc::FICLONE as u32)),
                errno: libc::EOPNOTSUPP,
                extra_args: &[],
            },
            ErrnoRule {
                nr: libc::SYS_ioctl,
                arg0: None,
                arg1: Some(ArgMatch::Eq(libc::FICLONERANGE as u32)),
                errno: libc::EOPNOTSUPP,
                extra_args: &[],
            },
            // glibc's getaddrinfo with AI_ADDRCONFIG, getifaddrs and
            // if_nameindex open a NETLINK_ROUTE socket to list the host's
            // addresses, and fall back when the kernel has no netlink
            // (EAFNOSUPPORT). Bun runtimes such as Claude Code resolve every
            // host that way, so a kill here ended them at their first DNS
            // lookup. Netlink stays denied in every network mode; only the
            // kill becomes the error of a kernel without it.
            // preadv2/pwritev2 with RWF_* flags stay denied (RWF_NOWAIT
            // observes the page cache), but refused with EOPNOTSUPP, what
            // the kernel answers where a file does not support the flag, so
            // the caller falls back to a plain read or write. Bun reads and
            // writes its pipes with RWF_NOWAIT first, and a kill ended Claude
            // Code at its first line of output.
            ErrnoRule {
                nr: libc::SYS_preadv2,
                arg0: None,
                arg1: None,
                errno: libc::EOPNOTSUPP,
                extra_args: &[(5, ArgMatch::AnyBit(u32::MAX))],
            },
            ErrnoRule {
                nr: libc::SYS_pwritev2,
                arg0: None,
                arg1: None,
                errno: libc::EOPNOTSUPP,
                extra_args: &[(5, ArgMatch::AnyBit(u32::MAX))],
            },
            ErrnoRule {
                nr: libc::SYS_socket,
                arg0: Some(ArgMatch::Eq(libc::AF_NETLINK as u32)),
                arg1: None,
                errno: libc::EAFNOSUPPORT,
                extra_args: &[],
            },
        ]
    }

    /// Non-default syscalls that may be opted into via `--seccomp-allow`.
    ///
    /// Every syscall known to `syscall_name_to_number` but absent from both
    /// `base_allowed_syscalls` and `ARG_FILTERED_SYSCALLS` must appear here
    /// to be enableable. Requesting a known syscall that is NOT in this list
    /// emits a WARN and is silently dropped (defense-in-depth).
    const OPT_IN_SYSCALLS: &'static [&'static str] = &[
        // io_uring – large attack surface but needed by modern databases
        "io_uring_setup",
        "io_uring_enter",
        "io_uring_register",
        // SysV message queues
        "msgget",
        "msgsnd",
        "msgrcv",
        "msgctl",
        // POSIX message queues
        "mq_open",
        "mq_unlink",
        "mq_timedsend",
        "mq_timedreceive",
        "mq_notify",
        "mq_getsetattr",
        // POSIX timers
        "timer_create",
        "timer_settime",
        "timer_gettime",
        "timer_getoverrun",
        "timer_delete",
        // Inotify / fanotify
        "inotify_init",
        "inotify_init1",
        "inotify_add_watch",
        "inotify_rm_watch",
        "fanotify_init",
        "fanotify_mark",
        // Memory (non-default)
        "mincore",
        "mlockall",
        "munlockall",
        "membarrier",
        "process_madvise",
        "mbind",
        "set_mempolicy",
        "get_mempolicy",
        "set_mempolicy_home_node",
        "pkey_mprotect",
        "pkey_alloc",
        "pkey_free",
        "cachestat",
        "remap_file_pages",
        // File I/O (non-default)
        "sync",
        "syncfs",
        "sync_file_range",
        "readahead",
        "splice",
        "tee",
        "sendfile",
        "vmsplice",
        "openat2",
        "name_to_handle_at",
        "io_cancel",
        "io_pgetevents",
        "statmount",
        "listmount",
        // Extended attributes (write)
        "setxattr",
        "lsetxattr",
        "fsetxattr",
        "removexattr",
        "lremovexattr",
        "fremovexattr",
        "setxattrat",
        "getxattrat",
        "listxattrat",
        "removexattrat",
        // Network (non-default)
        "recvmmsg",
        "sendmmsg",
        // Scheduling (non-default)
        "sched_setparam",
        "sched_setscheduler",
        "sched_setattr",
        // Resource limits / priority
        "setrlimit",
        "setpriority",
        "ioprio_set",
        "ioprio_get",
        // Process (non-default, low risk)
        "pause",
        "alarm",
        "tkill",
        "sysinfo",
        "personality",
        "vhangup",
        "time",
        "pidfd_open",
        "pidfd_send_signal",
        // UID/GID
        "setuid",
        "setgid",
        "setreuid",
        "setregid",
        "setresuid",
        "getresuid",
        "setresgid",
        "getresgid",
        "setfsuid",
        "setfsgid",
        "setgroups",
        // Signals (non-default)
        "rt_tgsigqueueinfo",
        // Misc
        "epoll_pwait2",
        // Futex (non-default)
        "futex_waitv",
        "futex_wake",
        "futex_wait",
        "futex_requeue",
        // Landlock (already in default but listed for completeness)
        "seccomp",
    ];

    /// Check if seccomp filter has been applied
    pub fn is_applied(&self) -> bool {
        self.applied
    }

    fn apply_bpf_program(bpf_prog: &BpfProgram, log_denied: bool) -> Result<()> {
        // With this inherited personality flag the kernel can add PROT_EXEC
        // after a read/write mapping has already passed the seccomp check.
        // SAFETY: the query and update use scalar personality flags only.
        let persona = nix::errno::Errno::result(unsafe { libc::personality(0xffff_ffff) })?;
        if persona & libc::READ_IMPLIES_EXEC != 0 {
            // SAFETY: retain the current scalar flags except for implicit execution.
            nix::errno::Errno::result(unsafe {
                libc::personality((persona & !libc::READ_IMPLIES_EXEC) as libc::c_ulong)
            })?;
        }

        let mut flags: libc::c_ulong = 0;
        if log_denied {
            flags |= libc::SECCOMP_FILTER_FLAG_LOG as libc::c_ulong;
        }

        match Self::apply_bpf_program_with_flags(bpf_prog, flags) {
            Ok(()) => Ok(()),
            Err(err)
                if log_denied
                    && err.raw_os_error() == Some(libc::EINVAL)
                    && libc::SECCOMP_FILTER_FLAG_LOG != 0 =>
            {
                warn!(
                    "Kernel rejected SECCOMP_FILTER_FLAG_LOG; continuing with seccomp \
                     enforcement without deny logging"
                );
                Self::apply_bpf_program_with_flags(bpf_prog, 0)?;
                Ok(())
            }
            Err(err) => Err(NucleusError::SeccompError(format!(
                "Failed to apply seccomp filter: {}",
                err
            ))),
        }
    }

    fn apply_bpf_program_with_flags(
        bpf_prog: &BpfProgram,
        flags: libc::c_ulong,
    ) -> std::io::Result<()> {
        // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, ...)` has no pointer arguments here
        // and only affects the current thread/process as required before seccomp.
        let rc = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }

        let prog = libc::sock_fprog {
            len: bpf_prog.len() as u16,
            filter: bpf_prog.as_ptr() as *mut libc::sock_filter,
        };

        // SAFETY: `prog` points to a live BPF program buffer for the duration of
        // the syscall and the kernel copies the pointed-to filter immediately.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                flags,
                &prog as *const libc::sock_fprog,
            )
        };

        if rc < 0 {
            return Err(std::io::Error::last_os_error());
        }

        Ok(())
    }
}

// SeccompProfile and SeccompSyscallGroup are defined in seccomp_generate.rs
use crate::security::seccomp_generate::{SeccompArgFilter, SeccompProfile};

/// Map a syscall name (e.g. "read", "write") to its Linux syscall number.
///
/// Covers the most common syscalls. Unknown names return None.
#[cfg(test)]
pub(super) fn syscall_number_for_test(name: &str) -> Option<i64> {
    syscall_name_to_number(name)
}

/// Every syscall a profile or `--seccomp-allow` can name, with its number on
/// this architecture. `syscall_name_to_number` reads it, and a unit test
/// checks that every syscall the built-in filter allows by number is named
/// here, so the allowlist and the names cannot drift apart.
const SYSCALL_TABLE: &[(&str, i64)] = &[
    // File I/O
    ("read", libc::SYS_read),
    ("write", libc::SYS_write),
    #[cfg(target_arch = "x86_64")]
    ("open", libc::SYS_open),
    ("openat", libc::SYS_openat),
    ("close", libc::SYS_close),
    #[cfg(target_arch = "x86_64")]
    ("stat", libc::SYS_stat),
    ("fstat", libc::SYS_fstat),
    #[cfg(target_arch = "x86_64")]
    ("lstat", libc::SYS_lstat),
    ("lseek", libc::SYS_lseek),
    #[cfg(target_arch = "x86_64")]
    ("access", libc::SYS_access),
    ("fcntl", libc::SYS_fcntl),
    ("readv", libc::SYS_readv),
    ("writev", libc::SYS_writev),
    ("preadv", libc::SYS_preadv),
    ("pwritev", libc::SYS_pwritev),
    ("preadv2", libc::SYS_preadv2),
    ("pwritev2", libc::SYS_pwritev2),
    ("pread64", libc::SYS_pread64),
    ("pwrite64", libc::SYS_pwrite64),
    #[cfg(target_arch = "x86_64")]
    ("readlink", libc::SYS_readlink),
    ("readlinkat", libc::SYS_readlinkat),
    ("newfstatat", libc::SYS_newfstatat),
    ("statx", libc::SYS_statx),
    ("faccessat", libc::SYS_faccessat),
    ("faccessat2", libc::SYS_faccessat2),
    ("dup", libc::SYS_dup),
    #[cfg(target_arch = "x86_64")]
    ("dup2", libc::SYS_dup2),
    ("dup3", libc::SYS_dup3),
    #[cfg(target_arch = "x86_64")]
    ("pipe", libc::SYS_pipe),
    ("pipe2", libc::SYS_pipe2),
    #[cfg(target_arch = "x86_64")]
    ("unlink", libc::SYS_unlink),
    ("unlinkat", libc::SYS_unlinkat),
    #[cfg(target_arch = "x86_64")]
    ("rename", libc::SYS_rename),
    ("renameat", libc::SYS_renameat),
    ("renameat2", libc::SYS_renameat2),
    #[cfg(target_arch = "x86_64")]
    ("link", libc::SYS_link),
    ("linkat", libc::SYS_linkat),
    #[cfg(target_arch = "x86_64")]
    ("symlink", libc::SYS_symlink),
    ("symlinkat", libc::SYS_symlinkat),
    #[cfg(target_arch = "x86_64")]
    ("chmod", libc::SYS_chmod),
    ("fchmod", libc::SYS_fchmod),
    ("fchmodat", libc::SYS_fchmodat),
    ("truncate", libc::SYS_truncate),
    ("ftruncate", libc::SYS_ftruncate),
    ("fallocate", libc::SYS_fallocate),
    #[cfg(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    ))]
    ("fadvise64", SYS_FADVISE64),
    ("fsync", libc::SYS_fsync),
    ("fdatasync", libc::SYS_fdatasync),
    ("statfs", libc::SYS_statfs),
    ("fstatfs", libc::SYS_fstatfs),
    ("flock", libc::SYS_flock),
    #[cfg(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    ))]
    ("sendfile", SYS_SENDFILE),
    ("copy_file_range", libc::SYS_copy_file_range),
    ("splice", libc::SYS_splice),
    ("tee", libc::SYS_tee),
    ("sync_file_range", libc::SYS_sync_file_range),
    // Memory
    ("mmap", libc::SYS_mmap),
    ("munmap", libc::SYS_munmap),
    ("mprotect", libc::SYS_mprotect),
    ("brk", libc::SYS_brk),
    ("mremap", libc::SYS_mremap),
    ("madvise", libc::SYS_madvise),
    ("msync", libc::SYS_msync),
    ("mlock", libc::SYS_mlock),
    ("mlock2", libc::SYS_mlock2),
    ("munlock", libc::SYS_munlock),
    // SysV IPC
    ("shmget", libc::SYS_shmget),
    ("shmat", libc::SYS_shmat),
    ("shmdt", libc::SYS_shmdt),
    ("shmctl", libc::SYS_shmctl),
    ("semget", libc::SYS_semget),
    ("semop", libc::SYS_semop),
    ("semctl", libc::SYS_semctl),
    ("semtimedop", libc::SYS_semtimedop),
    // Process
    #[cfg(target_arch = "x86_64")]
    ("fork", libc::SYS_fork),
    ("clone", libc::SYS_clone),
    ("clone3", libc::SYS_clone3),
    ("execve", libc::SYS_execve),
    ("execveat", libc::SYS_execveat),
    ("wait4", libc::SYS_wait4),
    ("waitid", libc::SYS_waitid),
    ("exit", libc::SYS_exit),
    ("exit_group", libc::SYS_exit_group),
    ("getpid", libc::SYS_getpid),
    ("gettid", libc::SYS_gettid),
    ("getuid", libc::SYS_getuid),
    ("getgid", libc::SYS_getgid),
    ("geteuid", libc::SYS_geteuid),
    ("getegid", libc::SYS_getegid),
    ("getppid", libc::SYS_getppid),
    #[cfg(target_arch = "x86_64")]
    ("getpgrp", libc::SYS_getpgrp),
    ("setsid", libc::SYS_setsid),
    ("getgroups", libc::SYS_getgroups),
    // Signals
    ("rt_sigaction", libc::SYS_rt_sigaction),
    ("rt_sigprocmask", libc::SYS_rt_sigprocmask),
    ("rt_sigreturn", libc::SYS_rt_sigreturn),
    ("rt_sigsuspend", libc::SYS_rt_sigsuspend),
    ("rt_sigtimedwait", libc::SYS_rt_sigtimedwait),
    ("rt_sigpending", libc::SYS_rt_sigpending),
    ("rt_sigqueueinfo", libc::SYS_rt_sigqueueinfo),
    ("sigaltstack", libc::SYS_sigaltstack),
    ("restart_syscall", libc::SYS_restart_syscall),
    ("kill", libc::SYS_kill),
    ("tgkill", libc::SYS_tgkill),
    // Time
    ("clock_gettime", libc::SYS_clock_gettime),
    ("clock_getres", libc::SYS_clock_getres),
    ("clock_nanosleep", libc::SYS_clock_nanosleep),
    ("gettimeofday", libc::SYS_gettimeofday),
    ("nanosleep", libc::SYS_nanosleep),
    // Directories
    ("getcwd", libc::SYS_getcwd),
    ("chdir", libc::SYS_chdir),
    ("fchdir", libc::SYS_fchdir),
    #[cfg(target_arch = "x86_64")]
    ("mkdir", libc::SYS_mkdir),
    ("mkdirat", libc::SYS_mkdirat),
    #[cfg(target_arch = "x86_64")]
    ("rmdir", libc::SYS_rmdir),
    #[cfg(target_arch = "x86_64")]
    ("getdents", libc::SYS_getdents),
    ("getdents64", libc::SYS_getdents64),
    // Network
    ("socket", libc::SYS_socket),
    ("connect", libc::SYS_connect),
    ("sendto", libc::SYS_sendto),
    ("recvfrom", libc::SYS_recvfrom),
    ("sendmsg", libc::SYS_sendmsg),
    ("recvmsg", libc::SYS_recvmsg),
    ("shutdown", libc::SYS_shutdown),
    ("bind", libc::SYS_bind),
    ("listen", libc::SYS_listen),
    ("accept", libc::SYS_accept),
    ("accept4", libc::SYS_accept4),
    ("setsockopt", libc::SYS_setsockopt),
    ("getsockopt", libc::SYS_getsockopt),
    ("getsockname", libc::SYS_getsockname),
    ("getpeername", libc::SYS_getpeername),
    ("socketpair", libc::SYS_socketpair),
    // Poll/Select
    #[cfg(target_arch = "x86_64")]
    ("poll", libc::SYS_poll),
    ("ppoll", libc::SYS_ppoll),
    #[cfg(target_arch = "x86_64")]
    ("select", libc::SYS_select),
    ("pselect6", libc::SYS_pselect6),
    #[cfg(target_arch = "x86_64")]
    ("epoll_create", libc::SYS_epoll_create),
    ("epoll_create1", libc::SYS_epoll_create1),
    ("epoll_ctl", libc::SYS_epoll_ctl),
    #[cfg(target_arch = "x86_64")]
    ("epoll_wait", libc::SYS_epoll_wait),
    ("epoll_pwait", libc::SYS_epoll_pwait),
    #[cfg(target_arch = "x86_64")]
    ("eventfd", libc::SYS_eventfd),
    ("eventfd2", libc::SYS_eventfd2),
    #[cfg(target_arch = "x86_64")]
    ("signalfd", libc::SYS_signalfd),
    ("signalfd4", libc::SYS_signalfd4),
    ("timerfd_create", libc::SYS_timerfd_create),
    ("timerfd_settime", libc::SYS_timerfd_settime),
    ("timerfd_gettime", libc::SYS_timerfd_gettime),
    // Misc
    ("uname", libc::SYS_uname),
    ("getrandom", libc::SYS_getrandom),
    ("futex", libc::SYS_futex),
    ("set_tid_address", libc::SYS_set_tid_address),
    ("set_robust_list", libc::SYS_set_robust_list),
    ("get_robust_list", libc::SYS_get_robust_list),
    #[cfg(target_arch = "x86_64")]
    ("arch_prctl", libc::SYS_arch_prctl),
    ("sysinfo", libc::SYS_sysinfo),
    ("umask", libc::SYS_umask),
    #[cfg(target_arch = "x86_64")]
    ("getrlimit", libc::SYS_getrlimit),
    ("prlimit64", libc::SYS_prlimit64),
    ("getrusage", libc::SYS_getrusage),
    ("times", libc::SYS_times),
    ("sched_yield", libc::SYS_sched_yield),
    ("sched_getaffinity", libc::SYS_sched_getaffinity),
    ("sched_getparam", libc::SYS_sched_getparam),
    ("sched_getscheduler", libc::SYS_sched_getscheduler),
    // Extended attributes (read)
    ("getxattr", libc::SYS_getxattr),
    ("lgetxattr", libc::SYS_lgetxattr),
    ("fgetxattr", libc::SYS_fgetxattr),
    ("listxattr", libc::SYS_listxattr),
    ("llistxattr", libc::SYS_llistxattr),
    ("flistxattr", libc::SYS_flistxattr),
    ("getcpu", libc::SYS_getcpu),
    ("rseq", libc::SYS_rseq),
    ("close_range", libc::SYS_close_range),
    // Ownership
    ("fchown", libc::SYS_fchown),
    ("fchownat", libc::SYS_fchownat),
    #[cfg(target_arch = "x86_64")]
    ("chown", libc::SYS_chown),
    #[cfg(target_arch = "x86_64")]
    ("lchown", libc::SYS_lchown),
    // io_uring
    ("io_uring_setup", libc::SYS_io_uring_setup),
    ("io_uring_enter", libc::SYS_io_uring_enter),
    ("io_uring_register", libc::SYS_io_uring_register),
    // Legacy AIO
    ("io_setup", libc::SYS_io_setup),
    ("io_destroy", libc::SYS_io_destroy),
    ("io_submit", libc::SYS_io_submit),
    ("io_getevents", libc::SYS_io_getevents),
    ("io_cancel", libc::SYS_io_cancel),
    // Timers
    ("setitimer", libc::SYS_setitimer),
    ("getitimer", libc::SYS_getitimer),
    // Process groups
    ("setpgid", libc::SYS_setpgid),
    ("getpgid", libc::SYS_getpgid),
    ("memfd_create", libc::SYS_memfd_create),
    ("ioctl", libc::SYS_ioctl),
    ("prctl", libc::SYS_prctl),
    // Landlock
    ("landlock_create_ruleset", libc::SYS_landlock_create_ruleset),
    ("landlock_add_rule", libc::SYS_landlock_add_rule),
    ("landlock_restrict_self", libc::SYS_landlock_restrict_self),
    // --- Additional syscalls (not in default allowlist, available via --seccomp-allow) ---
    // Memory
    ("mincore", libc::SYS_mincore),
    ("mlockall", libc::SYS_mlockall),
    ("munlockall", libc::SYS_munlockall),
    ("mbind", libc::SYS_mbind),
    ("set_mempolicy", libc::SYS_set_mempolicy),
    ("get_mempolicy", libc::SYS_get_mempolicy),
    ("memfd_secret", libc::SYS_memfd_secret),
    ("membarrier", libc::SYS_membarrier),
    ("process_madvise", libc::SYS_process_madvise),
    ("pkey_mprotect", libc::SYS_pkey_mprotect),
    ("pkey_alloc", libc::SYS_pkey_alloc),
    ("pkey_free", libc::SYS_pkey_free),
    ("mseal", libc::SYS_mseal),
    ("map_shadow_stack", 453),
    ("remap_file_pages", libc::SYS_remap_file_pages),
    ("set_mempolicy_home_node", libc::SYS_set_mempolicy_home_node),
    ("cachestat", 451),
    // Process
    #[cfg(target_arch = "x86_64")]
    ("vfork", libc::SYS_vfork),
    #[cfg(target_arch = "x86_64")]
    ("pause", libc::SYS_pause),
    #[cfg(target_arch = "x86_64")]
    ("alarm", libc::SYS_alarm),
    ("tkill", libc::SYS_tkill),
    ("ptrace", libc::SYS_ptrace),
    ("process_vm_readv", libc::SYS_process_vm_readv),
    ("process_vm_writev", libc::SYS_process_vm_writev),
    ("process_mrelease", libc::SYS_process_mrelease),
    ("kcmp", libc::SYS_kcmp),
    ("unshare", libc::SYS_unshare),
    ("setns", libc::SYS_setns),
    ("pidfd_open", libc::SYS_pidfd_open),
    ("pidfd_send_signal", libc::SYS_pidfd_send_signal),
    ("pidfd_getfd", libc::SYS_pidfd_getfd),
    // UID/GID
    ("setuid", libc::SYS_setuid),
    ("setgid", libc::SYS_setgid),
    ("setreuid", libc::SYS_setreuid),
    ("setregid", libc::SYS_setregid),
    ("setresuid", libc::SYS_setresuid),
    ("getresuid", libc::SYS_getresuid),
    ("setresgid", libc::SYS_setresgid),
    ("getresgid", libc::SYS_getresgid),
    ("setfsuid", libc::SYS_setfsuid),
    ("setfsgid", libc::SYS_setfsgid),
    ("setgroups", libc::SYS_setgroups),
    ("getsid", libc::SYS_getsid),
    // Capabilities
    ("capget", libc::SYS_capget),
    ("capset", libc::SYS_capset),
    // Signals
    ("rt_tgsigqueueinfo", libc::SYS_rt_tgsigqueueinfo),
    // SysV message queues
    ("msgget", libc::SYS_msgget),
    ("msgsnd", libc::SYS_msgsnd),
    ("msgrcv", libc::SYS_msgrcv),
    ("msgctl", libc::SYS_msgctl),
    // Timers
    ("timer_create", libc::SYS_timer_create),
    ("timer_settime", libc::SYS_timer_settime),
    ("timer_gettime", libc::SYS_timer_gettime),
    ("timer_getoverrun", libc::SYS_timer_getoverrun),
    ("timer_delete", libc::SYS_timer_delete),
    ("clock_settime", libc::SYS_clock_settime),
    ("clock_adjtime", libc::SYS_clock_adjtime),
    #[cfg(target_arch = "x86_64")]
    ("time", libc::SYS_time),
    // File I/O (non-default)
    #[cfg(target_arch = "x86_64")]
    ("creat", libc::SYS_creat),
    ("readahead", libc::SYS_readahead),
    ("sync", libc::SYS_sync),
    ("syncfs", libc::SYS_syncfs),
    ("vmsplice", libc::SYS_vmsplice),
    ("utimensat", libc::SYS_utimensat),
    #[cfg(target_arch = "x86_64")]
    ("utimes", libc::SYS_utimes),
    #[cfg(target_arch = "x86_64")]
    ("utime", libc::SYS_utime),
    #[cfg(target_arch = "x86_64")]
    ("futimesat", libc::SYS_futimesat),
    ("openat2", libc::SYS_openat2),
    ("name_to_handle_at", libc::SYS_name_to_handle_at),
    ("open_by_handle_at", libc::SYS_open_by_handle_at),
    ("fchmodat2", SYS_FCHMODAT2),
    ("statmount", 457),
    ("listmount", 458),
    // Extended attributes (write)
    ("setxattr", libc::SYS_setxattr),
    ("lsetxattr", libc::SYS_lsetxattr),
    ("fsetxattr", libc::SYS_fsetxattr),
    ("removexattr", libc::SYS_removexattr),
    ("lremovexattr", libc::SYS_lremovexattr),
    ("fremovexattr", libc::SYS_fremovexattr),
    ("setxattrat", 463),
    ("getxattrat", 464),
    ("listxattrat", 465),
    ("removexattrat", 466),
    // Network (non-default)
    ("recvmmsg", libc::SYS_recvmmsg),
    ("sendmmsg", libc::SYS_sendmmsg),
    // Inotify
    #[cfg(target_arch = "x86_64")]
    ("inotify_init", libc::SYS_inotify_init),
    ("inotify_init1", libc::SYS_inotify_init1),
    ("inotify_add_watch", libc::SYS_inotify_add_watch),
    ("inotify_rm_watch", libc::SYS_inotify_rm_watch),
    // Fanotify
    ("fanotify_init", libc::SYS_fanotify_init),
    ("fanotify_mark", libc::SYS_fanotify_mark),
    // Epoll (non-default)
    ("epoll_pwait2", libc::SYS_epoll_pwait2),
    // Scheduling (non-default)
    ("sched_setparam", libc::SYS_sched_setparam),
    ("sched_setscheduler", libc::SYS_sched_setscheduler),
    ("sched_get_priority_max", libc::SYS_sched_get_priority_max),
    ("sched_get_priority_min", libc::SYS_sched_get_priority_min),
    ("sched_rr_get_interval", libc::SYS_sched_rr_get_interval),
    ("sched_setattr", libc::SYS_sched_setattr),
    ("sched_getattr", libc::SYS_sched_getattr),
    ("sched_setaffinity", libc::SYS_sched_setaffinity),
    // Resource limits
    #[cfg(target_arch = "x86_64")]
    ("setrlimit", libc::SYS_setrlimit),
    ("getpriority", libc::SYS_getpriority),
    ("setpriority", libc::SYS_setpriority),
    ("ioprio_set", libc::SYS_ioprio_set),
    ("ioprio_get", libc::SYS_ioprio_get),
    // Futex (non-default)
    ("futex_waitv", libc::SYS_futex_waitv),
    ("futex_wake", 454),
    ("futex_wait", 455),
    ("futex_requeue", 456),
    // Kernel modules
    ("init_module", libc::SYS_init_module),
    ("finit_module", libc::SYS_finit_module),
    ("delete_module", libc::SYS_delete_module),
    // eBPF and performance
    ("bpf", libc::SYS_bpf),
    ("perf_event_open", libc::SYS_perf_event_open),
    // Seccomp
    ("seccomp", libc::SYS_seccomp),
    // Userfaultfd
    ("userfaultfd", libc::SYS_userfaultfd),
    // Mount (non-default)
    ("mount", libc::SYS_mount),
    ("umount2", libc::SYS_umount2),
    ("pivot_root", libc::SYS_pivot_root),
    ("mount_setattr", libc::SYS_mount_setattr),
    ("open_tree", libc::SYS_open_tree),
    ("open_tree_attr", 467),
    ("file_getattr", 468),
    ("file_setattr", 469),
    ("move_mount", libc::SYS_move_mount),
    ("fsopen", libc::SYS_fsopen),
    ("fsconfig", libc::SYS_fsconfig),
    ("fsmount", libc::SYS_fsmount),
    ("fspick", libc::SYS_fspick),
    // Misc (non-default)
    ("syslog", libc::SYS_syslog),
    ("reboot", libc::SYS_reboot),
    ("swapon", libc::SYS_swapon),
    ("swapoff", libc::SYS_swapoff),
    ("chroot", libc::SYS_chroot),
    ("acct", libc::SYS_acct),
    ("settimeofday", libc::SYS_settimeofday),
    ("sethostname", libc::SYS_sethostname),
    ("setdomainname", libc::SYS_setdomainname),
    ("adjtimex", libc::SYS_adjtimex),
    #[cfg(target_arch = "x86_64")]
    ("modify_ldt", libc::SYS_modify_ldt),
    #[cfg(target_arch = "x86_64")]
    ("iopl", libc::SYS_iopl),
    #[cfg(target_arch = "x86_64")]
    ("ioperm", libc::SYS_ioperm),
    ("quotactl", libc::SYS_quotactl),
    ("quotactl_fd", libc::SYS_quotactl_fd),
    ("personality", libc::SYS_personality),
    ("vhangup", libc::SYS_vhangup),
    #[cfg(target_arch = "x86_64")]
    ("ustat", libc::SYS_ustat),
    #[cfg(target_arch = "x86_64")]
    ("sysfs", libc::SYS_sysfs),
    // mknod does not exist on the generic syscall table used by
    // aarch64 and riscv64; those targets only have mknodat.
    #[cfg(target_arch = "x86_64")]
    ("mknod", libc::SYS_mknod),
    ("mknodat", libc::SYS_mknodat),
    ("migrate_pages", libc::SYS_migrate_pages),
    ("move_pages", libc::SYS_move_pages),
    #[cfg(target_arch = "x86_64")]
    ("kexec_load", libc::SYS_kexec_load),
    ("kexec_file_load", libc::SYS_kexec_file_load),
    // POSIX message queues
    ("mq_open", libc::SYS_mq_open),
    ("mq_unlink", libc::SYS_mq_unlink),
    ("mq_timedsend", libc::SYS_mq_timedsend),
    ("mq_timedreceive", libc::SYS_mq_timedreceive),
    ("mq_notify", libc::SYS_mq_notify),
    ("mq_getsetattr", libc::SYS_mq_getsetattr),
    // Keyring
    ("add_key", libc::SYS_add_key),
    ("request_key", libc::SYS_request_key),
    ("keyctl", libc::SYS_keyctl),
    // IO pgetevents
    // libc does not define this one for glibc targets. Numbers below 424
    // differ between x86_64 and the generic table (aarch64, riscv64).
    #[cfg(target_arch = "x86_64")]
    ("io_pgetevents", 333),
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    ("io_pgetevents", 292),
    // LSM
    ("lsm_get_self_attr", 459),
    ("lsm_set_self_attr", 460),
    ("lsm_list_modules", 461),
    #[cfg(target_arch = "x86_64")]
    ("lookup_dcookie", libc::SYS_lookup_dcookie),
    // x86_64 only: no other architecture has this syscall.
    #[cfg(target_arch = "x86_64")]
    ("uretprobe", 335),
];

pub(crate) fn syscall_name_to_number(name: &str) -> Option<i64> {
    SYSCALL_TABLE
        .iter()
        .find(|(known, _)| *known == name)
        .map(|&(_, nr)| nr)
}

/// The name of a syscall number on this architecture, if the table has it.
pub(super) fn syscall_number_to_name(nr: i64) -> Option<&'static str> {
    SYSCALL_TABLE
        .iter()
        .find(|&&(_, known)| known == nr)
        .map(|&(name, _)| name)
}

/// Whether the built-in filter allows `nr` with networking on and nothing
/// opted into. Syscalls it only allows with argument filters count.
pub(super) fn allowed_by_default(nr: i64) -> bool {
    SeccompManager::minimal_filter(true, &[], false).is_ok_and(|rules| rules.contains_key(&nr))
}

impl Default for SeccompManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_filter_survives_profile_replacement_and_rejects_invalid_instructions() {
        use std::os::unix::process::ExitStatusExt;
        const FIXTURE: &str = "NUCLEUS_TEST_SAVED_SECCOMP";
        if let Some(snapshot) = std::env::var_os(FIXTURE) {
            let saved: NativeSeccomp =
                serde_json::from_reader(std::fs::File::open(snapshot).unwrap()).unwrap();
            saved.apply().unwrap();
            // SAFETY: getpid takes no arguments. Exit immediately if the filter permits it.
            unsafe {
                libc::syscall(libc::SYS_getpid);
                libc::_exit(0);
            }
        }
        let profile = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(profile.path(), r#"{"defaultAction":"SCMP_ACT_KILL_PROCESS","syscalls":[{"names":["exit_group"],"action":"SCMP_ACT_ALLOW"}]}"#).unwrap();
        let config = ContainerConfig::try_new(None, vec![])
            .unwrap()
            .with_seccomp_profile(profile.path().into());
        let snapshot = tempfile::NamedTempFile::new().unwrap();
        serde_json::to_writer(&snapshot, &NativeSeccomp::from_config(&config).unwrap()).unwrap();
        drop(profile);
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "security::seccomp::tests::saved_filter_survives_profile_replacement_and_rejects_invalid_instructions"])
            .env(FIXTURE, snapshot.path()).status().unwrap();
        assert_eq!(status.signal(), Some(libc::SIGSYS));
        assert!(NativeSeccomp {
            instructions: Vec::new(),
            log: false,
            deny_exec_gain: false,
        }
        .apply()
        .is_err());
    }

    #[test]
    fn engine_filter_allows_no_more_and_never_kills() {
        use crate::security::seccomp_bpf_tests::{bpf_eval, make_seccomp_data};
        let arch = make_native_arch();
        let filter = NativeSeccomp::for_engine(false).unwrap();
        let program: Vec<_> = filter
            .instructions
            .iter()
            .map(|&(code, jt, jf, k)| seccompiler::sock_filter { code, jt, jf, k })
            .collect();
        let eval =
            |nr: i64, arch, args| bpf_eval(&program, &make_seccomp_data(nr as u32, arch, args));
        let errno = |e: i32| libc::SECCOMP_RET_ERRNO | e as u32;
        for name in NativeSeccomp::ENGINE_SYSCALLS {
            // Some exist only on x86_64.
            if let Some(nr) = syscall_name_to_number(name) {
                assert_eq!(eval(nr, arch, [0; 6]), libc::SECCOMP_RET_ALLOW, "{name}");
            }
        }
        for name in ["mount", "ptrace", "bpf", "memfd_create", "keyctl"] {
            let nr = syscall_name_to_number(name).unwrap();
            assert_eq!(eval(nr, arch, [0; 6]), errno(libc::EPERM), "{name}");
        }
        assert_eq!(eval(4000, arch, [0; 6]), errno(libc::ENOSYS));
        assert_eq!(
            eval(libc::SYS_read, 0x4000_0003, [0; 6]),
            errno(libc::EPERM)
        );
        let wx = (libc::PROT_WRITE | libc::PROT_EXEC) as u64;
        let mapping = [0, 4096, wx, 0, 0, 0];
        assert_eq!(eval(libc::SYS_mmap, arch, mapping), errno(libc::EACCES));
        assert!(!filter
            .instructions
            .iter()
            .any(|i| i.0 == 6 && i.3 == libc::SECCOMP_RET_KILL_PROCESS));
    }

    fn make_native_arch() -> u32 {
        if cfg!(target_arch = "x86_64") {
            0xC000_003E
        } else {
            0xC000_00B7
        }
    }

    #[test]
    fn saved_policy_from_an_older_version_has_no_memory_policy() {
        // State written before the field existed must keep loading, and
        // must not start refusing executable memory on attach.
        let legacy: NativeSeccomp =
            serde_json::from_str(r#"{"instructions":[[6,0,0,2147418112]],"log":false}"#).unwrap();
        assert!(!legacy.denies_exec_gain());

        let config = ContainerConfig::try_new(None, vec![])
            .unwrap()
            .with_memory_deny_write_execute(true);
        let saved = NativeSeccomp::from_config(&config).unwrap();
        let round_trip: NativeSeccomp =
            serde_json::from_str(&serde_json::to_string(&saved).unwrap()).unwrap();
        assert!(round_trip.denies_exec_gain());
    }

    #[test]
    fn kernel_refuses_write_then_execute_under_the_memory_policy() {
        // #16, enforced by the real kernel. The seccomp rule only refuses a
        // mapping that is writable and executable in one request, so a
        // workload can write a page and then make it executable. With the
        // memory policy the kernel refuses that second step as well.
        // Runs in fork children so nothing touches the test runner.
        use nix::sys::wait::{waitpid, WaitStatus};
        use nix::unistd::{fork, pipe, read, write, ForkResult};

        if !NativeSeccomp::mdwe_supported() {
            eprintln!("skipping: this kernel has no PR_SET_MDWE");
            return;
        }

        // Returns the errno of mmap(RW) followed by mprotect(RX), and of a
        // library-style mapping that is executable from the start.
        let probe = |deny: bool| -> [u8; 2] {
            let config = ContainerConfig::try_new(None, vec![])
                .unwrap()
                .with_memory_deny_write_execute(deny);
            let policy = NativeSeccomp::from_config(&config).unwrap();
            let (read_fd, write_fd) = pipe().unwrap();
            // SAFETY: fork in a test process; the child only issues direct
            // syscalls and exits without unwinding.
            match unsafe { fork() }.unwrap() {
                ForkResult::Parent { child } => {
                    drop(write_fd);
                    let mut buf = [0xffu8; 2];
                    assert_eq!(read(&read_fd, &mut buf).unwrap(), 2);
                    assert_eq!(waitpid(child, None).unwrap(), WaitStatus::Exited(child, 0));
                    buf
                }
                ForkResult::Child => {
                    drop(read_fd);
                    policy.apply().unwrap();
                    let errno = || std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                    // SAFETY: anonymous private mappings of one page; the
                    // pointers are only passed back to mprotect.
                    let (flip, exec_from_start) = unsafe {
                        let page = libc::mmap(
                            std::ptr::null_mut(),
                            4096,
                            libc::PROT_READ | libc::PROT_WRITE,
                            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                            -1,
                            0,
                        );
                        let flip =
                            if libc::mprotect(page, 4096, libc::PROT_READ | libc::PROT_EXEC) == 0 {
                                0
                            } else {
                                errno()
                            };
                        let exec = libc::mmap(
                            std::ptr::null_mut(),
                            4096,
                            libc::PROT_READ | libc::PROT_EXEC,
                            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                            -1,
                            0,
                        );
                        (flip, if exec == libc::MAP_FAILED { errno() } else { 0 })
                    };
                    let _ = write(&write_fd, &[flip as u8, exec_from_start as u8]);
                    std::process::exit(0);
                }
            }
        };

        // Default: the filter alone lets the write-then-execute flip through.
        assert_eq!(probe(false), [0, 0]);
        // With the policy the flip is refused, and a mapping that was
        // executable from the start (how libraries load) still works.
        assert_eq!(probe(true), [libc::EACCES as u8, 0]);
    }

    #[test]
    fn native_profile_rejects_unsupported_argument_rules() {
        let profile = tempfile::NamedTempFile::new().unwrap();
        for (name, op) in [("unshare", "SCMP_CMP_EQ"), ("clone", "unsupported")] {
            let value = serde_json::json!({"defaultAction":"SCMP_ACT_ERRNO","syscalls":[{
                "names":[name],"action":"SCMP_ACT_ALLOW","args":[{"index":0,"op":op,"value":1}]
            }]});
            std::fs::write(profile.path(), value.to_string()).unwrap();
            assert!(SeccompManager::compile_profile(profile.path(), None, false).is_err());
        }
    }

    #[test]
    fn test_seccomp_manager_initial_state() {
        let mgr = SeccompManager::new();
        assert!(!mgr.is_applied());
    }

    #[test]
    fn test_apply_idempotent() {
        let mgr = SeccompManager::new();
        // Note: We can't actually test application in unit tests
        // as it would affect the test process itself
        // This is tested in integration tests instead
        assert!(!mgr.is_applied());
    }

    #[test]
    fn test_clone_denied_flags_include_newcgroup() {
        assert_ne!(
            DENIED_CLONE_NAMESPACE_FLAGS & libc::CLONE_NEWCGROUP as u64,
            0
        );
    }

    #[test]
    fn test_clone_denied_flags_include_newtime() {
        assert_ne!(
            DENIED_CLONE_NAMESPACE_FLAGS & libc::CLONE_NEWTIME as u64,
            0,
            "CLONE_NEWTIME must be in denied clone namespace flags"
        );
    }

    #[test]
    fn test_network_mode_syscalls_only_enabled_when_network_allowed() {
        let none = SeccompManager::network_mode_syscalls(false);
        assert!(none.is_empty());

        let enabled = SeccompManager::network_mode_syscalls(true);
        assert!(enabled.contains(&libc::SYS_bind));
        assert!(enabled.contains(&libc::SYS_listen));
        assert!(enabled.contains(&libc::SYS_accept));
        assert!(!enabled.contains(&libc::SYS_setsockopt));
        assert!(
            SeccompManager::base_allowed_syscalls().contains(&libc::SYS_connect),
            "connect is allowed for AF_UNIX probes; network sockets are blocked by socket() domain filtering"
        );
    }

    #[test]
    fn test_landlock_bootstrap_syscalls_present_in_base_allowlist() {
        let base = SeccompManager::base_allowed_syscalls();
        assert!(base.contains(&libc::SYS_landlock_create_ruleset));
        assert!(base.contains(&libc::SYS_landlock_add_rule));
        assert!(base.contains(&libc::SYS_landlock_restrict_self));
    }

    #[test]
    fn test_process_identity_syscalls_present_in_base_allowlist() {
        let base = SeccompManager::base_allowed_syscalls();
        assert!(base.contains(&libc::SYS_getuid));
        assert!(base.contains(&libc::SYS_getgid));
        assert!(base.contains(&libc::SYS_geteuid));
        assert!(base.contains(&libc::SYS_getegid));
        assert!(base.contains(&libc::SYS_getresuid));
        assert!(base.contains(&libc::SYS_getresgid));
    }

    #[cfg(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    ))]
    #[test]
    fn test_generic_file_syscalls_present_in_base_allowlist() {
        let base = SeccompManager::base_allowed_syscalls();
        assert!(
            base.contains(&SYS_FADVISE64),
            "fadvise64 must be allowed on architectures with a generic syscall table"
        );
        assert!(
            !base.contains(&SYS_SENDFILE),
            "sendfile requires explicit opt-in"
        );
    }

    #[cfg(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    ))]
    #[test]
    fn test_generic_file_syscall_names_resolve_for_profiles() {
        assert_eq!(syscall_name_to_number("fadvise64"), Some(SYS_FADVISE64));
        assert_eq!(syscall_name_to_number("sendfile"), Some(SYS_SENDFILE));
    }

    #[test]
    fn test_base_allowed_read_only_queries_resolve_for_profiles() {
        let base = SeccompManager::base_allowed_syscalls();
        for (name, nr) in [
            ("statfs", libc::SYS_statfs),
            ("fstatfs", libc::SYS_fstatfs),
            ("getxattr", libc::SYS_getxattr),
            ("lgetxattr", libc::SYS_lgetxattr),
            ("fgetxattr", libc::SYS_fgetxattr),
            ("listxattr", libc::SYS_listxattr),
            ("llistxattr", libc::SYS_llistxattr),
            ("flistxattr", libc::SYS_flistxattr),
            ("sched_getparam", libc::SYS_sched_getparam),
            ("sched_getscheduler", libc::SYS_sched_getscheduler),
        ] {
            assert_eq!(syscall_name_to_number(name), Some(nr), "{name}");
            assert!(base.contains(&nr), "{name} must stay base-allowed");
        }
    }

    #[test]
    fn test_every_base_allowed_syscall_has_a_profile_name() {
        // A syscall allowed by number but missing from the name table cannot
        // be spelled in a custom profile: the profile loader warns, skips it,
        // and the profile ends up denying what the built-in filter permits.
        let named: std::collections::BTreeSet<i64> =
            SYSCALL_TABLE.iter().map(|&(_, nr)| nr).collect();
        let unnamed: Vec<i64> = SeccompManager::base_allowed_syscalls()
            .into_iter()
            .filter(|nr| !named.contains(nr))
            .collect();
        assert!(
            unnamed.is_empty(),
            "base-allowed syscall numbers with no SYSCALL_TABLE entry: {unnamed:?}"
        );
    }

    #[test]
    fn test_syscall_table_has_no_duplicate_numbers() {
        // Number-to-name lookup returns the first match, so two names on one
        // number would make trace output and generated profiles use the wrong
        // one. It also catches a number copied from another architecture.
        let mut seen = std::collections::BTreeMap::new();
        for &(name, nr) in SYSCALL_TABLE {
            if let Some(first) = seen.insert(nr, name) {
                panic!("SYSCALL_TABLE maps both {first} and {name} to {nr}");
            }
        }
    }

    #[test]
    fn test_syscall_numbers_resolve_back_to_their_names() {
        for &(name, nr) in SYSCALL_TABLE {
            assert_eq!(syscall_number_to_name(nr), Some(name));
        }
        assert_eq!(syscall_number_to_name(99999), None);
    }

    #[test]
    fn test_architecture_specific_numbers() {
        // These two are written as literals, so nothing but this test ties
        // them to the architecture being built.
        #[cfg(target_arch = "x86_64")]
        {
            assert_eq!(syscall_name_to_number("io_pgetevents"), Some(333));
            assert_eq!(syscall_name_to_number("uretprobe"), Some(335));
        }
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        {
            assert_eq!(syscall_name_to_number("io_pgetevents"), Some(292));
            assert_eq!(syscall_name_to_number("uretprobe"), None);
        }
    }

    #[test]
    fn test_allowed_by_default_separates_base_from_opt_in() {
        assert!(allowed_by_default(libc::SYS_read));
        assert!(allowed_by_default(libc::SYS_mmap), "argument-filtered");
        assert!(!allowed_by_default(libc::SYS_mount));
        assert!(!allowed_by_default(libc::SYS_io_uring_setup), "opt-in");
    }

    #[test]
    fn test_syscall_table_has_no_duplicate_names() {
        // Lookup returns the first match, so a repeated name would shadow
        // the later entry without any compiler warning.
        let mut seen = std::collections::BTreeSet::new();
        for (name, _) in SYSCALL_TABLE {
            assert!(seen.insert(*name), "duplicate SYSCALL_TABLE entry: {name}");
        }
    }

    #[test]
    fn test_x32_legacy_range_not_allowlisted() {
        let base = SeccompManager::base_allowed_syscalls();
        let net = SeccompManager::network_mode_syscalls(true);
        for nr in 512_i64..=547_i64 {
            assert!(
                !base.contains(&nr) && !net.contains(&nr),
                "x32 syscall number {} unexpectedly allowlisted",
                nr
            );
        }
    }

    #[test]
    fn test_i386_compat_socketcall_range_not_allowlisted() {
        let base = SeccompManager::base_allowed_syscalls();
        let net = SeccompManager::network_mode_syscalls(true);
        // i386 compat per syscall_32.tbl: socket..shutdown live at 359..373.
        // On x86_64 these numbers are outside our native allowlist surface.
        for nr in 359_i64..=373_i64 {
            assert!(
                !base.contains(&nr) && !net.contains(&nr),
                "i386 compat syscall number {} unexpectedly allowlisted",
                nr
            );
        }
    }

    #[test]
    fn test_minimal_filter_allowlist_counts_are_stable() {
        let base = SeccompManager::base_allowed_syscalls();
        let net = SeccompManager::network_mode_syscalls(true);

        // Include argument-filtered syscalls in the complete policy counts.
        // fork and vfork are x86_64-only in the syscall table. #45 grew the counts
        // twice: sendto/recvfrom/sendmsg/recvmsg are argument-filtered in
        // every network mode (+4 offline), and DEFAULT_COMPATIBILITY_SYSCALLS
        // joined the base list (+13 on x86_64 with capget; utimes, utime, futimesat and
        // creat do not exist on the generic syscall table, so +9 elsewhere).
        #[cfg(target_arch = "x86_64")]
        const BASE_COUNT: usize = 182;
        #[cfg(not(target_arch = "x86_64"))]
        const BASE_COUNT: usize = 176;
        #[cfg(target_arch = "x86_64")]
        const FULL_COUNT_OFFLINE: usize = 198;
        #[cfg(not(target_arch = "x86_64"))]
        const FULL_COUNT_OFFLINE: usize = 192;
        assert_eq!(base.len(), BASE_COUNT);
        assert_eq!(net.len(), 5);
        assert_eq!(
            SeccompManager::minimal_filter(false, &[], false)
                .unwrap()
                .len(),
            FULL_COUNT_OFFLINE
        );
        #[cfg(target_arch = "x86_64")]
        const FULL_COUNT_NETWORK: usize = 204;
        #[cfg(not(target_arch = "x86_64"))]
        const FULL_COUNT_NETWORK: usize = 198;
        assert_eq!(
            SeccompManager::minimal_filter(true, &[], false)
                .unwrap()
                .len(),
            FULL_COUNT_NETWORK
        );
    }

    #[test]
    fn test_trace_filter_compiles() {
        SeccompManager::compile_trace_filter().expect("trace filter must compile");
    }

    #[test]
    fn test_ioctl_ficlone_denied_with_eopnotsupp_for_fallback() {
        // coreutils cp (9.x) probes FICLONE/FICLONERANGE on every copy and
        // falls back to a read/write loop on EOPNOTSUPP. Without the errno
        // override the probe hit the default deny and cp died with SIGSYS.
        for request in [libc::FICLONE as u32, libc::FICLONERANGE as u32] {
            assert!(
                SeccompManager::errno_denied_syscalls().iter().any(|rule| {
                    rule.nr == libc::SYS_ioctl
                        && rule.arg1 == Some(ArgMatch::Eq(request))
                        && rule.errno == libc::EOPNOTSUPP
                }),
                "ioctl request {request:#x} must be denied with EOPNOTSUPP so cp falls back"
            );
        }
        // The FICLONE fallback must not relax the terminal-only ioctl
        // allowlist: unknown request codes still fall to the default deny.
        let rules = SeccompManager::minimal_filter(false, &[], false).unwrap();
        let ioctl_rules = rules
            .get(&libc::SYS_ioctl)
            .expect("ioctl stays arg-filtered");
        assert!(!ioctl_rules.is_empty());
    }

    #[test]
    fn test_arg_filtered_syscalls_list_includes_critical_syscalls() {
        // These syscalls must be in the arg-filtered list so custom profiles
        // get warnings when they allow them without filters.
        for name in &[
            "clone",
            "execveat",
            "futex",
            "ioctl",
            "preadv2",
            "prctl",
            "pwritev2",
            "setsockopt",
            "socket",
            "socketpair",
        ] {
            assert!(
                SeccompManager::ARG_FILTERED_SYSCALLS.contains(name),
                "'{}' must be in ARG_FILTERED_SYSCALLS",
                name
            );
        }
    }

    #[test]
    fn test_clone3_not_allowlisted_in_minimal_filter() {
        // clone3 carries flags through struct clone_args, which seccomp BPF
        // cannot inspect. It must not be unconditionally allowed; the compiler
        // adds an exact ENOSYS deny so libc falls back to filtered clone.
        let rules = SeccompManager::minimal_filter(true, &[], false).unwrap();
        assert!(
            !rules.contains_key(&libc::SYS_clone3),
            "clone3 must not be in the seccomp allowlist"
        );
        assert!(
            SeccompManager::errno_denied_syscalls()
                .iter()
                .any(|rule| rule.nr == libc::SYS_clone3 && rule.errno == libc::ENOSYS),
            "clone3 must be denied with ENOSYS to trigger libc fallback"
        );
    }

    #[test]
    fn test_clone_is_allowed_with_arg_filter() {
        // clone (not clone3) should still be in the rules with arg filtering
        let rules = SeccompManager::minimal_filter(true, &[], false).unwrap();
        assert!(
            rules.contains_key(&libc::SYS_clone),
            "clone must be in the seccomp allowlist with arg filters"
        );
    }

    #[test]
    fn test_high_risk_syscalls_removed_from_base_allowlist() {
        let base = SeccompManager::base_allowed_syscalls();
        // chown/fchown/lchown/fchownat: allowed – safe after CAP_CHOWN/CAP_FOWNER drop
        // mlock/munlock: allowed – needed by databases, bounded by RLIMIT_MEMLOCK
        // fork/vfork: allowed on x86_64 – libc issues the raw syscalls directly
        // and they cannot create namespaces (no flags argument); see the base
        // allowlist rationale.
        let removed = [
            libc::SYS_sync,
            libc::SYS_syncfs,
            libc::SYS_mincore,
            libc::SYS_tkill,
            // io_uring: large attack surface, many CVEs – require custom profile
            libc::SYS_io_uring_setup,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
        ];

        for syscall in removed {
            assert!(
                !base.contains(&syscall),
                "syscall {} unexpectedly present in base allowlist",
                syscall
            );
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn musl_fork_is_allowed_while_namespace_clones_stay_filtered() {
        let base = SeccompManager::base_allowed_syscalls();
        assert!(base.contains(&libc::SYS_fork));
        assert!(base.contains(&libc::SYS_vfork));
        assert!(!base.contains(&libc::SYS_clone));
        assert!(!base.contains(&libc::SYS_clone3));
    }

    #[test]
    fn test_custom_profile_preserves_clone_arg_filters() {
        // SEC-01: Custom seccomp profiles that allow "clone" must still get
        // argument-level filtering to block namespace-creating flags.
        // Verify by inspecting the built-in filter rules that serve as the
        // merge source for apply_profile_from_file.
        let rules =
            SeccompManager::minimal_filter(true, &SeccompManager::opt_in_arg_filtered(), false)
                .unwrap();

        // Every ARG_FILTERED_SYSCALLS entry must have non-empty argument-level
        // rules in the built-in filter so apply_profile_from_file can merge them.
        for name in SeccompManager::ARG_FILTERED_SYSCALLS {
            if let Some(nr) = syscall_name_to_number(name) {
                let entry = rules.get(&nr);
                assert!(
                    entry.is_some() && !entry.unwrap().is_empty(),
                    "built-in filter must have argument-level rules for '{}' \
                     so apply_profile_from_file can merge them into custom profiles",
                    name
                );
            }
        }
    }

    #[test]
    fn test_memfd_create_not_in_default_allowlist() {
        // SEC-02: memfd_create enables fileless code execution when combined with execveat.
        let base = SeccompManager::base_allowed_syscalls();
        assert!(
            !base.contains(&libc::SYS_memfd_create),
            "memfd_create must not be in the default seccomp allowlist (fileless exec risk)"
        );
        // Also verify it's not sneaked into the compiled filter rules
        let rules = SeccompManager::minimal_filter(true, &[], false).unwrap();
        assert!(
            !rules.contains_key(&libc::SYS_memfd_create),
            "memfd_create must not be in the compiled seccomp filter rules"
        );
    }

    #[test]
    fn test_mprotect_has_arg_filtering() {
        // SEC-03: mprotect must have argument-level filtering to prevent W^X
        // (PROT_WRITE|PROT_EXEC) violations. Verify via runtime data structures.

        // mprotect must NOT be in the unconditional base allowlist
        let base = SeccompManager::base_allowed_syscalls();
        assert!(
            !base.contains(&libc::SYS_mprotect),
            "SYS_mprotect must not be unconditionally allowed - needs arg filtering"
        );

        // mprotect must be present in the compiled filter with non-empty
        // argument conditions (the conditions enforce W^X)
        let rules = SeccompManager::minimal_filter(true, &[], false).unwrap();
        let mprotect_rules = rules.get(&libc::SYS_mprotect);
        assert!(
            mprotect_rules.is_some(),
            "mprotect must be present in the seccomp filter rules"
        );
        assert!(
            !mprotect_rules.unwrap().is_empty(),
            "mprotect must have argument-level conditions to prevent W^X violations"
        );
    }

    #[test]
    fn test_allow_jit_relaxes_wx_but_keeps_other_memory_guards() {
        // --allow-jit is the per-launch JIT allowance (#46): mmap, mprotect
        // and pkey_mprotect join the unconditional allowlist so V8-class
        // runtimes can manage writable-executable code ranges, while every
        // other memory guard (executable SysV attachments, memfd_create,
        // mknod devices) stays enforced.
        let rules = SeccompManager::minimal_filter(true, &[], true).unwrap();
        for nr in [libc::SYS_mmap, libc::SYS_mprotect, libc::SYS_pkey_mprotect] {
            assert!(
                rules.get(&nr).is_some_and(|chain| chain.is_empty()),
                "JIT allowance must unconditionally allow syscall {}",
                nr
            );
        }
        assert!(
            !rules.contains_key(&libc::SYS_memfd_create),
            "JIT allowance must not open fileless execution via memfd_create"
        );
        let shmat = rules
            .get(&libc::SYS_shmat)
            .expect("shmat stays argument-filtered under the JIT allowance");
        assert!(!shmat.is_empty());

        // The allowance is per-launch: without it the W^X argument filters are
        // back, and pkey_mprotect returns to its opt-in status.
        let strict = SeccompManager::minimal_filter(true, &[], false).unwrap();
        assert!(!strict.get(&libc::SYS_mprotect).unwrap().is_empty());
        assert!(!strict.get(&libc::SYS_mmap).unwrap().is_empty());
        assert!(!strict.contains_key(&libc::SYS_pkey_mprotect));
    }

    #[test]
    fn test_preadv2_pwritev2_have_flags_arg_filtering() {
        // v2 vectored I/O has an extra flags argument. The built-in profile
        // permits the v2 entrypoints only when flags == 0, leaving preadv/pwritev
        // available for ordinary positioned vectored I/O.
        let base = SeccompManager::base_allowed_syscalls();
        let rules = SeccompManager::minimal_filter(true, &[], false).unwrap();

        for (name, syscall) in [
            ("preadv2", libc::SYS_preadv2),
            ("pwritev2", libc::SYS_pwritev2),
        ] {
            assert!(
                !base.contains(&syscall),
                "{} must not be unconditionally allowed",
                name
            );
            assert!(
                rules.get(&syscall).is_some_and(|chain| !chain.is_empty()),
                "{} must have argument-level conditions",
                name
            );
            assert!(
                SeccompManager::ARG_FILTERED_SYSCALLS.contains(&name),
                "{} must be listed as argument-filtered for custom profiles",
                name
            );
        }
    }

    #[test]
    fn test_unsafe_blocks_have_safety_comments() {
        // SEC-08: All unsafe blocks must have // SAFETY: documentation
        let source = include_str!("seccomp.rs");
        let mut pos = 0;
        while let Some(idx) = source[pos..].find("unsafe {") {
            let abs_idx = pos + idx;
            // Check that there's a SAFETY comment within 200 chars before the unsafe block
            let start = abs_idx.saturating_sub(200);
            let context = &source[start..abs_idx];
            assert!(
                context.contains("SAFETY:"),
                "unsafe block at byte {} must have a // SAFETY: comment. Context: ...{}...",
                abs_idx,
                &source[abs_idx.saturating_sub(80)..abs_idx + 10]
            );
            pos = abs_idx + 1;
        }
    }

    // --- H-1: mprotect MaskedEq logic verification ---
    //
    // The mprotect filter uses MaskedEq((PROT_WRITE | PROT_EXEC), value) to
    // allow only combinations where the W|X bits match one of {0, W, X}.
    // These tests prove the logic is correct without installing a real
    // seccomp filter (which would affect the test process).

    /// Helper: simulates the MaskedEq check that the seccomp BPF would perform.
    /// Returns true if the prot value would be ALLOWED by one of the rules.
    fn mprotect_would_allow(prot: u64) -> bool {
        let mask = (libc::PROT_WRITE | libc::PROT_EXEC) as u64;
        let allowed_values: &[u64] = &[0, libc::PROT_WRITE as u64, libc::PROT_EXEC as u64];
        let masked = prot & mask;
        allowed_values.contains(&masked)
    }

    #[test]
    fn test_mprotect_allows_prot_none() {
        assert!(mprotect_would_allow(0), "PROT_NONE must be allowed");
    }

    #[test]
    fn test_mprotect_allows_prot_read_only() {
        assert!(
            mprotect_would_allow(libc::PROT_READ as u64),
            "PROT_READ must be allowed (W|X bits are 0)"
        );
    }

    #[test]
    fn test_mprotect_allows_prot_read_write() {
        assert!(
            mprotect_would_allow((libc::PROT_READ | libc::PROT_WRITE) as u64),
            "PROT_READ|PROT_WRITE must be allowed"
        );
    }

    #[test]
    fn test_mprotect_allows_prot_read_exec() {
        assert!(
            mprotect_would_allow((libc::PROT_READ | libc::PROT_EXEC) as u64),
            "PROT_READ|PROT_EXEC must be allowed"
        );
    }

    #[test]
    fn test_mprotect_rejects_prot_write_exec() {
        assert!(
            !mprotect_would_allow((libc::PROT_WRITE | libc::PROT_EXEC) as u64),
            "PROT_WRITE|PROT_EXEC (W^X violation) must be REJECTED"
        );
    }

    #[test]
    fn test_mprotect_rejects_prot_read_write_exec() {
        assert!(
            !mprotect_would_allow((libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC) as u64),
            "PROT_READ|PROT_WRITE|PROT_EXEC (W^X violation) must be REJECTED"
        );
    }

    #[test]
    fn test_mprotect_allows_prot_write_alone() {
        assert!(
            mprotect_would_allow(libc::PROT_WRITE as u64),
            "PROT_WRITE alone must be allowed"
        );
    }

    #[test]
    fn test_mprotect_allows_prot_exec_alone() {
        assert!(
            mprotect_would_allow(libc::PROT_EXEC as u64),
            "PROT_EXEC alone must be allowed"
        );
    }

    // --- Extra syscall allowlist tests ---

    #[test]
    fn test_extra_syscalls_are_merged_into_filter() {
        let extra = vec!["io_uring_setup".to_string(), "sysinfo".to_string()];
        let rules = SeccompManager::minimal_filter(true, &extra, false).unwrap();
        assert!(
            rules.contains_key(&libc::SYS_io_uring_setup),
            "io_uring_setup must be in filter when requested via extra_syscalls"
        );
        assert!(
            rules.contains_key(&libc::SYS_sysinfo),
            "sysinfo must be in filter when requested via extra_syscalls"
        );
    }

    #[test]
    fn test_extra_syscalls_do_not_override_arg_filtered() {
        // If a user requests an arg-filtered syscall via extra_syscalls, the
        // version from the built-in filter should still be present (not replaced
        // with an unconditional allow).
        let extra = vec![
            "clone".to_string(),
            "preadv2".to_string(),
            "pwritev2".to_string(),
        ];
        let rules = SeccompManager::minimal_filter(true, &extra, false).unwrap();
        for (name, syscall) in [
            ("clone", libc::SYS_clone),
            ("preadv2", libc::SYS_preadv2),
            ("pwritev2", libc::SYS_pwritev2),
        ] {
            assert!(
                rules.get(&syscall).is_some_and(|chain| !chain.is_empty()),
                "{} must retain argument-level filtering even when in extra_syscalls",
                name
            );
        }
    }

    #[test]
    fn test_extra_syscalls_unknown_name_is_warned_and_skipped() {
        // Unknown syscall names emit a WARN and are skipped (not fatal)
        let extra = vec!["not_a_real_syscall".to_string()];
        let result = SeccompManager::minimal_filter(true, &extra, false);
        assert!(
            result.is_ok(),
            "Unknown syscall name should warn and skip, not error"
        );
    }

    #[test]
    fn test_extra_syscalls_empty_is_noop() {
        let rules_without = SeccompManager::minimal_filter(true, &[], false).unwrap();
        let rules_with = SeccompManager::minimal_filter(true, &[], false).unwrap();
        assert_eq!(rules_without.len(), rules_with.len());
    }

    #[test]
    fn test_extra_syscalls_duplicate_of_default_is_harmless() {
        // Requesting a syscall that's already in the default allowlist should work fine
        let extra = vec!["read".to_string()];
        let rules = SeccompManager::minimal_filter(true, &extra, false).unwrap();
        assert!(rules.contains_key(&libc::SYS_read));
    }

    #[test]
    fn test_extra_syscalls_blocked_known_syscall_not_added() {
        // A known syscall that is NOT in OPT_IN_SYSCALLS must be blocked
        // (not added to the filter rules). E.g. kexec_load, bpf, ptrace.
        let extra = vec!["kexec_load".to_string()];
        let rules = SeccompManager::minimal_filter(true, &extra, false).unwrap();
        assert!(
            !rules.contains_key(&libc::SYS_kexec_load),
            "kexec_load must be blocked even when requested via --seccomp-allow"
        );
    }

    #[test]
    fn test_extra_syscalls_unshare_remains_blocked() {
        let extra = vec!["unshare".to_string()];
        let rules = SeccompManager::minimal_filter(true, &extra, false).unwrap();
        assert!(
            !rules.contains_key(&libc::SYS_unshare),
            "unshare must stay blocked even when requested via --seccomp-allow"
        );
    }

    #[test]
    fn test_extra_syscalls_keyring_remain_blocked() {
        let extra = vec![
            "add_key".to_string(),
            "request_key".to_string(),
            "keyctl".to_string(),
        ];
        let rules = SeccompManager::minimal_filter(true, &extra, false).unwrap();

        for (name, syscall) in [
            ("add_key", libc::SYS_add_key),
            ("request_key", libc::SYS_request_key),
            ("keyctl", libc::SYS_keyctl),
        ] {
            assert!(
                !rules.contains_key(&syscall),
                "{} must stay blocked even when requested via --seccomp-allow",
                name
            );
            assert!(
                !SeccompManager::OPT_IN_SYSCALLS.contains(&name),
                "{} must not be in the seccomp opt-in allowlist",
                name
            );
        }
    }

    #[test]
    fn test_security_critical_syscalls_remain_absent_from_filter() {
        let extra = SeccompManager::SECURITY_CRITICAL_DENIED_SYSCALLS
            .iter()
            .map(|name| (*name).to_string())
            .collect::<Vec<_>>();
        let rules = SeccompManager::minimal_filter(true, &extra, false).unwrap();

        for name in SeccompManager::SECURITY_CRITICAL_DENIED_SYSCALLS {
            let syscall = syscall_name_to_number(name).unwrap();
            assert!(
                !rules.contains_key(&syscall),
                "{} must not appear in the built-in filter even when requested via --seccomp-allow",
                name
            );
            assert!(
                !SeccompManager::OPT_IN_SYSCALLS.contains(name),
                "{} must not be in the seccomp opt-in allowlist",
                name
            );
        }
    }

    #[test]
    fn privileged_syscalls_are_denied_in_fragments_and_profiles() {
        let profile = tempfile::NamedTempFile::new().unwrap();
        for &name in SeccompManager::PRIVILEGED_SYSCALLS {
            let extra = [name.to_string()];
            let rules = SeccompManager::minimal_filter(false, &extra, false).unwrap();
            if let Some(nr) = syscall_name_to_number(name) {
                assert!(!rules.contains_key(&nr), "{name}");
            }
            assert!(SeccompManager::validate_extra_syscalls_for_production(false, &extra).is_err());
            let json = serde_json::json!({"defaultAction": "SCMP_ACT_KILL_PROCESS",
                "architectures": [], "syscalls": [{"names": [name], "action": "SCMP_ACT_ALLOW"}]});
            std::fs::write(profile.path(), json.to_string()).unwrap();
            assert!(SeccompManager::compile_profile(profile.path(), None, false)
                .unwrap_err()
                .to_string()
                .contains(name));
        }
    }

    #[test]
    fn test_extra_syscalls_clone3_remains_blocked() {
        let extra = vec!["clone3".to_string()];
        let rules = SeccompManager::minimal_filter(true, &extra, false).unwrap();
        assert!(
            !rules.contains_key(&libc::SYS_clone3),
            "clone3 must stay out of the allowlist even when requested via --seccomp-allow"
        );
        assert!(
            SeccompManager::errno_denied_syscalls()
                .iter()
                .any(|rule| rule.nr == libc::SYS_clone3),
            "clone3 must remain covered by the exact ENOSYS deny"
        );
    }

    #[test]
    fn test_extra_syscalls_opt_in_syscall_is_added() {
        // Syscalls in OPT_IN_SYSCALLS must be added when requested
        let extra = vec!["io_uring_setup".to_string()];
        let rules = SeccompManager::minimal_filter(true, &extra, false).unwrap();
        assert!(
            rules.contains_key(&libc::SYS_io_uring_setup),
            "io_uring_setup is in OPT_IN_SYSCALLS and must be added"
        );
    }

    #[test]
    fn test_opt_in_syscall_names_all_map_to_numbers() {
        // #45: every opt-in name must resolve through
        // syscall_name_to_number. A name that does not makes
        // `--seccomp-allow <name>` warn (or hard-fail in production mode)
        // as unknown, and compile_builtin cannot install its ENOSYS
        // fallback — the exact gap that hit sync_file_range and io_cancel.
        let arg_filtered = SeccompManager::opt_in_arg_filtered();
        let mut names: Vec<&str> = SeccompManager::OPT_IN_SYSCALLS.to_vec();
        names.extend(arg_filtered.iter().map(String::as_str));
        // The name table maps these only on x86_64. Elsewhere a missing
        // mapping is expected, not a gap, and it must stay missing so this
        // list cannot go stale.
        const X86_64_ONLY: &[&str] = &[
            "inotify_init",
            "setrlimit",
            "pause",
            "alarm",
            "time",
            "mknod",
        ];
        for name in names {
            let expect_mapping = cfg!(target_arch = "x86_64") || !X86_64_ONLY.contains(&name);
            assert_eq!(
                syscall_name_to_number(name).is_some(),
                expect_mapping,
                "opt-in syscall '{name}': unexpected syscall_name_to_number result"
            );
        }
    }

    #[test]
    fn test_seccomp_allow_sync_file_range_and_io_cancel_are_known() {
        // Regression for #45: both names are on the opt-in list but were
        // missing from syscall_name_to_number, so `--seccomp-allow
        // sync_file_range` was rejected as an unknown syscall (a hard error
        // in production mode) even though sync_file_range is base-allowed.
        let extra = vec!["sync_file_range".to_string(), "io_cancel".to_string()];
        SeccompManager::validate_extra_syscalls_for_production(true, &extra).unwrap();
        let rules = SeccompManager::minimal_filter(true, &extra, false).unwrap();
        // sync_file_range is base-allowed; requesting it is a harmless no-op.
        assert!(rules.contains_key(&libc::SYS_sync_file_range));
        // io_cancel is genuinely opt-in and is added on request.
        assert!(rules.contains_key(&libc::SYS_io_cancel));
    }

    #[test]
    fn test_transfer_syscalls_are_arg_filtered_in_every_network_mode() {
        // #45: socket() creation is family-filtered per network mode, so the
        // send/recv transfer entry points are argument-filtered everywhere —
        // with networking denied a workload can only hold AF_UNIX
        // descriptors, and killing recvfrom took down Codex's signal thread.
        for network in [false, true] {
            let rules = SeccompManager::minimal_filter(network, &[], false).unwrap();
            for nr in [
                libc::SYS_sendto,
                libc::SYS_recvfrom,
                libc::SYS_sendmsg,
                libc::SYS_recvmsg,
            ] {
                assert!(
                    rules.contains_key(&nr),
                    "transfer syscall {nr} must be argument-filtered in every network mode"
                );
            }
            // setsockopt reaches protocol subsystems and stays network-only.
            assert_eq!(rules.contains_key(&libc::SYS_setsockopt), network);
        }
        // Requesting a transfer syscall via --seccomp-allow is a harmless
        // no-op in both modes now that the filters are unconditional.
        SeccompManager::validate_extra_syscalls_for_production(
            false,
            &["recvfrom".to_string(), "sendto".to_string()],
        )
        .unwrap();
    }

    #[test]
    fn kernel_returns_enosys_for_unrequested_opt_in_syscall() {
        // #45, enforced by the real kernel: a workload probing an opt-in
        // syscall that was not requested gets ENOSYS and keeps running,
        // while a non-opt-in syscall still kills the process with SIGSYS.
        // Runs in fork children so the filter never touches the test runner.
        use nix::sys::signal::Signal;
        use nix::sys::wait::{waitpid, WaitStatus};
        use nix::unistd::{fork, pipe, read, write, ForkResult};

        let program = SeccompManager::compile_builtin(false, &[], false, false).unwrap();

        // Child 1: probe sysinfo (opt-in, not requested) and report the errno.
        let (read_fd, write_fd) = pipe().unwrap();
        // The child never returns from this match: it applies the filter,
        // probes sysinfo, writes the report with raw syscalls and exits.
        // SAFETY: fork in a test process; the child only runs direct
        // syscalls and cannot unwind into state owned by other test threads.
        match unsafe { fork() }.unwrap() {
            ForkResult::Parent { child } => {
                drop(write_fd);
                let mut buf = [0u8; 2];
                assert_eq!(read(&read_fd, &mut buf).unwrap(), 2);
                drop(read_fd);
                assert_eq!(
                    waitpid(child, None).unwrap(),
                    WaitStatus::Exited(child, 0),
                    "the child must survive probing an un-requested opt-in syscall"
                );
                assert_eq!(buf[0], 0xff, "sysinfo must fail with -1, not succeed");
                assert_eq!(
                    i32::from(buf[1]),
                    libc::ENOSYS,
                    "sysinfo must fail with ENOSYS instead of SIGSYS"
                );
            }
            ForkResult::Child => {
                drop(read_fd);
                SeccompManager::apply_bpf_program(&program, false).unwrap();
                // SAFETY: libc::sysinfo is a POD struct of integers; zeroing
                // it produces a valid value for the kernel to overwrite.
                let mut info: libc::sysinfo = unsafe { std::mem::zeroed() };
                // SAFETY: writes into the zeroed POD struct above; the call
                // takes no pointers besides the struct reference.
                let rc = unsafe { libc::sysinfo(&mut info) };
                let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                let _ = write(&write_fd, &[rc as u8, errno as u8]);
                drop(write_fd);
                std::process::exit(0);
            }
        }

        // Child 2: probe bpf (never opt-in-able) and must die with SIGSYS —
        // the ENOSYS fallback must not soften the default deny boundary.
        // SAFETY: fork in a test process; the child only issues the raw bpf
        // syscall and cannot touch shared test state.
        match unsafe { fork() }.unwrap() {
            ForkResult::Parent { child } => {
                assert!(
                    matches!(
                        waitpid(child, None).unwrap(),
                        WaitStatus::Signaled(_, Signal::SIGSYS, _)
                    ),
                    "a non-opt-in syscall must still kill the process with SIGSYS"
                );
            }
            ForkResult::Child => {
                SeccompManager::apply_bpf_program(&program, false).unwrap();
                // SAFETY: scalar arguments only; the filter is expected to
                // kill this child with SIGSYS before the call returns.
                unsafe {
                    libc::syscall(libc::SYS_bpf, 0_u64, 0_u64, 0_u64);
                };
                std::process::exit(0);
            }
        }
    }

    #[test]
    fn test_production_validation_rejects_security_critical_extra_syscalls() {
        for name in [
            "clone3",
            "unshare",
            "setns",
            "add_key",
            "request_key",
            "keyctl",
        ] {
            let extra = vec![name.to_string()];
            let err =
                SeccompManager::validate_extra_syscalls_for_production(true, &extra).unwrap_err();
            assert!(err.to_string().contains("security-critical"));
            assert!(err.to_string().contains(name));
        }
    }

    #[test]
    fn test_production_validation_rejects_unsupported_extra_syscalls() {
        let extra = vec!["kexec_load".to_string()];
        let err = SeccompManager::validate_extra_syscalls_for_production(true, &extra).unwrap_err();
        assert!(err.to_string().contains("unsupported"));
        assert!(err.to_string().contains("kexec_load"));
    }

    #[test]
    fn test_production_validation_allows_supported_extra_syscalls() {
        let extra = vec![
            "read".to_string(),
            "clone".to_string(),
            "connect".to_string(),
            "io_uring_setup".to_string(),
        ];
        SeccompManager::validate_extra_syscalls_for_production(true, &extra).unwrap();
    }
}
