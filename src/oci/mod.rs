use crate::container::{ConsoleSize, OciStatus};
use crate::error::{NucleusError, Result};
use crate::filesystem::{
    normalize_container_destination, normalize_provider_config_destination,
    normalize_volume_destination,
};
use crate::isolation::{IdMapping, NamespaceConfig, UserNamespaceConfig};
use crate::resources::ResourceLimits;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::ffi::CString;
use std::fs;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use tracing::{debug, info, warn};

/// Version of the OCI runtime specification Nucleus implements, reported in
/// generated configs, `state` output and `nucleus --version`.
pub const OCI_SPEC_VERSION: &str = "1.0.2";

/// OCI Runtime Specification configuration
///
/// This implements a subset of the OCI runtime spec for gVisor compatibility
/// Spec: <https://github.com/opencontainers/runtime-spec/blob/main/config.md>
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciConfig {
    #[serde(rename = "ociVersion")]
    pub oci_version: String,

    pub root: OciRoot,
    pub process: OciProcess,
    pub hostname: Option<String>,
    pub mounts: Vec<OciMount>,
    pub linux: Option<OciLinux>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hooks: Option<OciHooks>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub annotations: HashMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciRoot {
    pub path: String,
    pub readonly: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciProcess {
    pub terminal: bool,
    pub user: OciUser,
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub cwd: String,
    #[serde(rename = "noNewPrivileges")]
    pub no_new_privileges: bool,
    pub capabilities: Option<OciCapabilities>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rlimits: Vec<OciRlimit>,
    #[serde(
        rename = "consoleSize",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub console_size: Option<OciConsoleSize>,
    #[serde(
        rename = "apparmorProfile",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub apparmor_profile: Option<String>,
    #[serde(
        rename = "selinuxLabel",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub selinux_label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciUser {
    pub uid: u32,
    pub gid: u32,
    #[serde(
        rename = "additionalGids",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub additional_gids: Option<Vec<u32>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciCapabilities {
    pub bounding: Vec<String>,
    pub effective: Vec<String>,
    pub inheritable: Vec<String>,
    pub permitted: Vec<String>,
    pub ambient: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciMount {
    pub destination: String,
    pub source: String,
    #[serde(rename = "type")]
    pub mount_type: String,
    pub options: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciLinux {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespaces: Option<Vec<OciNamespace>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resources: Option<OciResources>,
    #[serde(rename = "uidMappings", skip_serializing_if = "Vec::is_empty", default)]
    pub uid_mappings: Vec<OciIdMapping>,
    #[serde(rename = "gidMappings", skip_serializing_if = "Vec::is_empty", default)]
    pub gid_mappings: Vec<OciIdMapping>,
    #[serde(rename = "maskedPaths", skip_serializing_if = "Vec::is_empty", default)]
    pub masked_paths: Vec<String>,
    #[serde(
        rename = "readonlyPaths",
        skip_serializing_if = "Vec::is_empty",
        default
    )]
    pub readonly_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub devices: Vec<OciDevice>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seccomp: Option<OciSeccomp>,
    #[serde(
        rename = "rootfsPropagation",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub rootfs_propagation: Option<String>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub sysctl: HashMap<String, String>,
    #[serde(
        rename = "cgroupsPath",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub cgroups_path: Option<String>,
    #[serde(rename = "intelRdt", default, skip_serializing_if = "Option::is_none")]
    pub intel_rdt: Option<OciIntelRdt>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciNamespace {
    #[serde(rename = "type")]
    pub namespace_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OciIdMapping {
    #[serde(rename = "containerID")]
    pub container_id: u32,
    #[serde(rename = "hostID")]
    pub host_id: u32,
    pub size: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciResources {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory: Option<OciMemory>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu: Option<OciCpu>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pids: Option<OciPids>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciMemory {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciCpu {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quota: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub period: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciPids {
    pub limit: i64,
}

/// OCI process resource limit.
///
/// Spec: <https://github.com/opencontainers/runtime-spec/blob/main/config.md#posix-process>
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciRlimit {
    /// Resource type (e.g. "RLIMIT_NOFILE", "RLIMIT_NPROC")
    #[serde(rename = "type")]
    pub limit_type: String,
    /// Hard limit
    pub hard: u64,
    /// Soft limit
    pub soft: u64,
}

/// OCI console size for terminal-attached processes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciConsoleSize {
    pub height: u32,
    pub width: u32,
}

/// OCI linux device entry.
///
/// Spec: <https://github.com/opencontainers/runtime-spec/blob/main/config-linux.md#devices>
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciDevice {
    /// Device type: "c" (char), "b" (block), "u" (unbuffered), "p" (FIFO)
    #[serde(rename = "type")]
    pub device_type: String,
    /// Device path inside the container
    pub path: String,
    /// Major number
    #[serde(skip_serializing_if = "Option::is_none")]
    pub major: Option<i64>,
    /// Minor number
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minor: Option<i64>,
    /// File mode (permissions)
    #[serde(rename = "fileMode", skip_serializing_if = "Option::is_none")]
    pub file_mode: Option<u32>,
    /// UID of the device owner
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    /// GID of the device owner
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
}

/// OCI seccomp configuration.
///
/// Spec: <https://github.com/opencontainers/runtime-spec/blob/main/config-linux.md#seccomp>
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciSeccomp {
    /// Default action when no rule matches (e.g. "SCMP_ACT_ERRNO", "SCMP_ACT_ALLOW")
    #[serde(rename = "defaultAction")]
    pub default_action: String,
    /// Target architectures
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub architectures: Vec<String>,
    /// Syscall rules
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub syscalls: Vec<OciSeccompSyscall>,
}

/// A single seccomp syscall rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciSeccompSyscall {
    /// Syscall names this rule applies to
    pub names: Vec<String>,
    /// Action to take (e.g. "SCMP_ACT_ALLOW")
    pub action: String,
    /// Optional argument conditions
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<OciSeccompArg>,
}

/// Seccomp syscall argument filter.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciSeccompArg {
    /// Argument index (0-based)
    pub index: u32,
    /// Value to compare against
    pub value: u64,
    /// Second value for masked operations
    #[serde(rename = "valueTwo", default, skip_serializing_if = "is_zero")]
    pub value_two: u64,
    /// Comparison operator (e.g. "SCMP_CMP_EQ", "SCMP_CMP_MASKED_EQ")
    pub op: String,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

/// OCI Intel RDT (Resource Director Technology) configuration.
///
/// Spec: <https://github.com/opencontainers/runtime-spec/blob/main/config-linux.md#intel-rdt>
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciIntelRdt {
    /// Unique identity for the container's cache and memory bandwidth allocation
    #[serde(rename = "closID", default, skip_serializing_if = "Option::is_none")]
    pub clos_id: Option<String>,
    /// Schema for L3 cache allocation
    #[serde(
        rename = "l3CacheSchema",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub l3_cache_schema: Option<String>,
    /// Schema for memory bandwidth allocation
    #[serde(
        rename = "memBwSchema",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub mem_bw_schema: Option<String>,
}

/// Where a hook's path resolves and whose owners can be verified there.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum HookNamespace {
    /// Runtime namespace: owners must be root or the caller.
    Runtime,
    /// Container namespaces: owners outside the user namespace are also trusted.
    Container,
}

const HOOK_WAIT_MIN: std::time::Duration = std::time::Duration::from_millis(1);
const HOOK_WAIT_MAX: std::time::Duration = std::time::Duration::from_millis(50);
/// How much of a hook's stderr is kept for the error message.
const HOOK_STDERR_LIMIT: usize = 64 * 1024;
/// Reads allowed when collecting what a finished hook left in its pipes. A
/// descendant that inherited them may keep writing, so this is bounded.
const HOOK_FINAL_READS: usize = 256;

fn next_hook_wait(
    delay: &mut std::time::Duration,
    remaining: std::time::Duration,
) -> std::time::Duration {
    let wait = (*delay).min(remaining);
    *delay = (*delay * 2).min(HOOK_WAIT_MAX);
    wait
}

/// How the runtime waits for a running hook.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum HookWait {
    /// Read the hook's output while it runs and wake as it exits.
    Drain,
    /// Sleep between exit checks and read stderr only after the hook exits,
    /// making no system call beyond those spawning a hook already needs. For
    /// hooks run under the workload's seccomp filter, where a custom profile
    /// need not allow `poll`.
    Sleep,
}

/// What one [`HookOutput::pump`] call saw.
#[derive(Debug, PartialEq, Eq)]
enum HookPump {
    /// Nothing arrived before the wait ran out.
    Idle,
    /// Something was read and at least one pipe is still open.
    Read,
    /// The last open pipe closed: the hook has exited or is about to.
    Closed,
}

/// A running hook's stdout and stderr, read while the hook runs.
///
/// A hook that writes more than a pipe buffer to either stream would
/// otherwise block until its timeout. Waiting on the pipes also reports the
/// hook's exit as it happens, because both close, instead of after a polling
/// interval. With no pipes held (the default) this only sleeps.
#[derive(Default)]
struct HookOutput {
    stdout: Option<std::process::ChildStdout>,
    stderr: Option<std::process::ChildStderr>,
    captured: Vec<u8>,
}

impl HookOutput {
    fn take(child: &mut std::process::Child) -> Self {
        Self {
            stdout: child.stdout.take(),
            stderr: child.stderr.take(),
            captured: Vec::new(),
        }
    }

    fn is_open(&self) -> bool {
        self.stdout.is_some() || self.stderr.is_some()
    }

    /// Wait up to `wait` for output and read what arrived. Stdout is
    /// discarded; stderr is kept up to [`HOOK_STDERR_LIMIT`].
    fn pump(&mut self, wait: std::time::Duration) -> std::io::Result<HookPump> {
        use nix::poll::{poll, PollFd, PollFlags, PollTimeout};
        use std::os::fd::AsFd;

        if !self.is_open() {
            std::thread::sleep(wait);
            return Ok(HookPump::Idle);
        }
        // Round up so a sub-millisecond wait does not become a busy loop.
        let millis = u16::try_from(wait.as_micros().div_ceil(1000)).unwrap_or(u16::MAX);
        let mut fds = Vec::with_capacity(2);
        if let Some(pipe) = &self.stdout {
            fds.push(PollFd::new(pipe.as_fd(), PollFlags::POLLIN));
        }
        if let Some(pipe) = &self.stderr {
            fds.push(PollFd::new(pipe.as_fd(), PollFlags::POLLIN));
        }
        match poll(&mut fds, PollTimeout::from(millis)) {
            Ok(0) | Err(nix::errno::Errno::EINTR) => return Ok(HookPump::Idle),
            Ok(_) => {}
            Err(e) => return Err(e.into()),
        }
        // Hang-up and error count as ready: the read below then reports them.
        let mut ready = fds
            .iter()
            .map(|fd| fd.revents().is_none_or(|events| !events.is_empty()))
            .collect::<Vec<_>>()
            .into_iter();
        let stdout_ready = self.stdout.is_some() && ready.next().unwrap_or(false);
        let stderr_ready = self.stderr.is_some() && ready.next().unwrap_or(false);

        let mut buf = [0u8; 16 * 1024];
        if stdout_ready && Self::read_ready(self.stdout.as_mut(), &mut buf).is_none() {
            self.stdout = None;
        }
        if stderr_ready {
            match Self::read_ready(self.stderr.as_mut(), &mut buf) {
                Some(n) => {
                    let room = HOOK_STDERR_LIMIT.saturating_sub(self.captured.len());
                    self.captured.extend_from_slice(&buf[..n.min(room)]);
                }
                None => self.stderr = None,
            }
        }
        Ok(if self.is_open() {
            HookPump::Read
        } else {
            HookPump::Closed
        })
    }

    /// One read from a pipe that poll reported ready, so it cannot block.
    /// `None` means the pipe is finished (end of file or a read error).
    fn read_ready(pipe: Option<&mut impl std::io::Read>, buf: &mut [u8]) -> Option<usize> {
        match pipe?.read(buf) {
            Ok(0) => None,
            Ok(n) => Some(n),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => Some(0),
            Err(_) => None,
        }
    }

    /// The stderr written so far, without waiting for more.
    fn stderr_so_far(&mut self) -> String {
        for _ in 0..HOOK_FINAL_READS {
            if !matches!(self.pump(std::time::Duration::ZERO), Ok(HookPump::Read)) {
                break;
            }
        }
        String::from_utf8_lossy(&self.captured).into_owned()
    }
}

/// A runtime-namespace hook validated before entering the container namespaces.
#[derive(Debug)]
pub(crate) struct PreparedHook {
    hook: OciHook,
    executable: PathBuf,
    identity: (u64, u64),
}

/// A single OCI lifecycle hook entry.
///
/// Spec: <https://github.com/opencontainers/runtime-spec/blob/main/config.md#posix-platform-hooks>
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OciHook {
    /// Absolute path to the hook binary.
    pub path: String,
    /// Arguments passed to the hook (argv\[0\] should be the binary name).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// Environment variables for the hook process.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub env: Vec<String>,
    /// Timeout in seconds. If the hook does not exit within this duration it is killed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u32>,
}

/// OCI lifecycle hooks.
///
/// Spec: <https://github.com/opencontainers/runtime-spec/blob/main/config.md#posix-platform-hooks>
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OciHooks {
    /// Called after the runtime environment has been created but before pivot_root.
    #[serde(
        rename = "createRuntime",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub create_runtime: Vec<OciHook>,
    /// Called after pivot_root but before the start operation.
    #[serde(
        rename = "createContainer",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub create_container: Vec<OciHook>,
    /// Called after the start operation but before the user process executes.
    #[serde(
        rename = "startContainer",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub start_container: Vec<OciHook>,
    /// Called after the user-specified process has started.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub poststart: Vec<OciHook>,
    /// Called after the container has been stopped.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub poststop: Vec<OciHook>,
}

/// Container state JSON passed to OCI hooks on stdin.
///
/// Spec: <https://github.com/opencontainers/runtime-spec/blob/main/runtime.md#state>
#[derive(Debug, Clone, Serialize)]
pub struct OciContainerState {
    #[serde(rename = "ociVersion")]
    pub oci_version: String,
    pub id: String,
    pub status: OciStatus,
    pub pid: u32,
    pub bundle: String,
}

impl OciHooks {
    /// Returns true if there are no hooks configured.
    pub fn is_empty(&self) -> bool {
        self.create_runtime.is_empty()
            && self.create_container.is_empty()
            && self.start_container.is_empty()
            && self.poststart.is_empty()
            && self.poststop.is_empty()
    }

    /// Execute a list of hooks in order, passing container state JSON on stdin.
    ///
    /// If any hook exits non-zero, an error is returned immediately (remaining hooks are skipped).
    pub fn run_hooks(hooks: &[OciHook], state: &OciContainerState, phase: &str) -> Result<()> {
        Self::run_hooks_in(hooks, state, phase, HookNamespace::Runtime, HookWait::Drain)
    }

    /// Like [`Self::run_hooks`] for hooks resolved inside the container's
    /// namespaces (createContainer, startContainer). The caller says how to
    /// wait because only it knows whether the seccomp filter is installed yet.
    pub(crate) fn run_container_hooks(
        hooks: &[OciHook],
        state: &OciContainerState,
        phase: &str,
        wait: HookWait,
    ) -> Result<()> {
        Self::run_hooks_in(hooks, state, phase, HookNamespace::Container, wait)
    }

    fn run_hooks_in(
        hooks: &[OciHook],
        state: &OciContainerState,
        phase: &str,
        namespace: HookNamespace,
        wait: HookWait,
    ) -> Result<()> {
        let state_json = Self::state_json(state)?;
        for (i, hook) in hooks.iter().enumerate() {
            info!(
                "Running {} hook [{}/{}]: {}",
                phase,
                i + 1,
                hooks.len(),
                hook.path
            );
            let executable = Self::validate_hook(hook, phase, namespace)?;
            Self::spawn_hook(&executable, hook, &state_json, phase, wait)?;
        }
        Ok(())
    }

    /// Validate runtime-namespace hooks under the current credentials, before
    /// entering a user namespace where host owners can no longer be verified.
    pub(crate) fn prepare_hooks(hooks: &[OciHook], phase: &str) -> Result<Vec<PreparedHook>> {
        hooks
            .iter()
            .map(|hook| {
                let executable = Self::validate_hook(hook, phase, HookNamespace::Runtime)?;
                let meta = fs::metadata(&executable)?;
                Ok(PreparedHook {
                    hook: hook.clone(),
                    executable,
                    identity: (meta.dev(), meta.ino()),
                })
            })
            .collect()
    }

    /// Run hooks validated by [`Self::prepare_hooks`], refusing any whose
    /// executable was replaced since.
    pub(crate) fn run_prepared_hooks(
        prepared: &[PreparedHook],
        state: &OciContainerState,
        phase: &str,
    ) -> Result<()> {
        let state_json = Self::state_json(state)?;
        for (i, entry) in prepared.iter().enumerate() {
            info!(
                "Running {} hook [{}/{}]: {}",
                phase,
                i + 1,
                prepared.len(),
                entry.hook.path
            );
            let meta = fs::symlink_metadata(&entry.executable)?;
            if !meta.is_file() || (meta.dev(), meta.ino()) != entry.identity {
                return Err(NucleusError::HookError(format!(
                    "{phase} hook {:?} changed after validation",
                    entry.executable
                )));
            }
            Self::spawn_hook(
                &entry.executable,
                &entry.hook,
                &state_json,
                phase,
                HookWait::Drain,
            )?;
        }
        Ok(())
    }

    fn state_json(state: &OciContainerState) -> Result<String> {
        serde_json::to_string(state).map_err(|e| {
            NucleusError::HookError(format!(
                "Failed to serialize container state for hook: {}",
                e
            ))
        })
    }

    /// Execute a list of hooks best-effort (log errors but don't fail).
    ///
    /// Used for poststop hooks per the OCI spec: errors MUST be logged but MUST NOT
    /// prevent cleanup.
    pub fn run_hooks_best_effort(hooks: &[OciHook], state: &OciContainerState, phase: &str) {
        let state_json = match serde_json::to_string(state) {
            Ok(json) => json,
            Err(e) => {
                warn!(
                    "Failed to serialize container state for {} hooks: {}",
                    phase, e
                );
                return;
            }
        };

        for (i, hook) in hooks.iter().enumerate() {
            info!(
                "Running {} hook [{}/{}]: {}",
                phase,
                i + 1,
                hooks.len(),
                hook.path
            );
            if let Err(e) = Self::execute_hook(hook, &state_json, phase) {
                warn!("{} hook [{}] failed (continuing): {}", phase, i + 1, e);
            }
        }
    }

    fn execute_hook(hook: &OciHook, state_json: &str, phase: &str) -> Result<()> {
        let executable = Self::validate_hook(hook, phase, HookNamespace::Runtime)?;
        Self::spawn_hook(&executable, hook, state_json, phase, HookWait::Drain)
    }

    /// Reject hook settings the OCI runtime spec forbids, before any phase
    /// runs. A hook that would only fail at teardown is found at startup.
    pub(crate) fn validate(&self) -> Result<()> {
        for (phase, hooks) in [
            ("createRuntime", &self.create_runtime),
            ("createContainer", &self.create_container),
            ("startContainer", &self.start_container),
            ("poststart", &self.poststart),
            ("poststop", &self.poststop),
        ] {
            for hook in hooks {
                Self::validate_timeout(hook, phase)?;
            }
        }
        Ok(())
    }

    /// The spec requires a set timeout to be greater than zero. Zero used to
    /// be accepted and killed the hook at the first exit check.
    fn validate_timeout(hook: &OciHook, phase: &str) -> Result<()> {
        if hook.timeout == Some(0) {
            return Err(NucleusError::HookError(format!(
                "{} hook {} has timeout 0; a hook timeout must be greater than zero",
                phase, hook.path
            )));
        }
        Ok(())
    }

    fn validate_hook(hook: &OciHook, phase: &str, namespace: HookNamespace) -> Result<PathBuf> {
        Self::validate_timeout(hook, phase)?;
        let hook_path = Path::new(&hook.path);
        if !hook_path.is_absolute() {
            return Err(NucleusError::HookError(format!(
                "{} hook path must be absolute: {}",
                phase, hook.path
            )));
        }

        const TRUSTED_ROOTS: &[&str] = &[
            "/usr/bin",
            "/usr/sbin",
            "/usr/lib",
            "/usr/libexec",
            "/usr/local/bin",
            "/usr/local/sbin",
            "/usr/local/libexec",
            "/bin",
            "/sbin",
            "/nix/store",
            "/opt",
        ];
        let trusted = |p: &Path| TRUSTED_ROOTS.iter().any(|root| p.starts_with(root));
        if hook_path
            .components()
            .any(|c| c == std::path::Component::ParentDir)
            || !trusted(hook_path)
        {
            return Err(NucleusError::HookError(format!(
                "Untrusted {phase} hook path {hook_path:?}"
            )));
        }
        if fs::symlink_metadata(hook_path)?.file_type().is_symlink() {
            return Err(NucleusError::HookError(format!(
                "Refusing symlink {phase} hook {hook_path:?}"
            )));
        }
        let executable = hook_path.canonicalize()?;
        if !trusted(&executable) {
            return Err(NucleusError::HookError(format!(
                "Untrusted resolved {phase} hook {executable:?}"
            )));
        }
        let parent = executable
            .parent()
            .expect("trusted executable has a parent");
        match namespace {
            HookNamespace::Runtime => crate::filesystem::trusted_directory(parent, false)?,
            HookNamespace::Container => crate::filesystem::trusted_container_directory(parent)?,
        };
        Self::validate_hook_binary(&executable, phase, namespace)?;
        Ok(executable)
    }

    fn spawn_hook(
        executable: &Path,
        hook: &OciHook,
        state_json: &str,
        phase: &str,
        wait: HookWait,
    ) -> Result<()> {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};
        let mut cmd = Command::new(executable);
        cmd.current_dir("/").env_clear();
        if !hook.args.is_empty() {
            // OCI spec: args[0] is the binary name (like execve argv); pass rest as arguments
            cmd.args(&hook.args[1..]);
        }

        if !hook.env.is_empty() {
            for entry in &hook.env {
                if let Some((key, value)) = entry.split_once('=') {
                    cmd.env(key, value);
                }
            }
        }

        cmd.stdin(Stdio::piped());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());

        // Query the current thread before fork. The child only performs syscalls.
        let drop_bounding =
            caps::has_cap(None, caps::CapSet::Effective, caps::Capability::CAP_SETPCAP).map_err(
                |e| NucleusError::HookError(format!("Cannot inspect hook capabilities: {e}")),
            )?;
        unsafe {
            cmd.pre_exec(move || {
                // Prevent the hook from gaining privileges via setuid/setgid
                // binaries or file capabilities. This must be set before exec.
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }

                if libc::syscall(
                    libc::SYS_close_range,
                    3u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) < 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                if drop_bounding {
                    for cap in 0u32.. {
                        if libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0) < 0 {
                            let e = std::io::Error::last_os_error();
                            if e.raw_os_error() == Some(libc::EINVAL) {
                                break;
                            }
                            return Err(e);
                        }
                    }
                }
                let runs_as_nobody = libc::geteuid() == 0 || libc::getuid() == 0;
                if runs_as_nobody {
                    if libc::getgroups(0, std::ptr::null_mut()) != 0
                        && libc::setgroups(0, std::ptr::null()) < 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::setresgid(65534, 65534, 65534) < 0
                        || libc::setresuid(65534, 65534, 65534) < 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                // Linux capset v3 ABI: version and pid, then two triples of
                // effective/permitted/inheritable u32s. Clearing these also
                // lowers every ambient capability. Only syscalls after fork.
                let header = [0x2008_0522u32, 0];
                let data = [0u32; 6];
                if libc::syscall(libc::SYS_capset, header.as_ptr(), data.as_ptr()) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                // RLIMIT_NPROC counts every task of the user, not this hook's
                // own. As nobody that bounds what the hook can start. For an
                // unprivileged caller it counts the caller's whole account,
                // so on a busy one the hook's first fork fails, and it bounds
                // nothing: the hook already runs as the caller, under the
                // caller's own limit.
                let limits = [libc::RLIMIT_NOFILE, libc::RLIMIT_NPROC];
                let limits = if runs_as_nobody {
                    &limits[..]
                } else {
                    &limits[..1]
                };
                for &resource in limits {
                    let mut limit = libc::rlimit {
                        rlim_cur: 0,
                        rlim_max: 0,
                    };
                    if libc::getrlimit(resource, &mut limit) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    limit.rlim_cur = limit.rlim_cur.min(1024);
                    limit.rlim_max = limit.rlim_max.min(1024);
                    if libc::setrlimit(resource, &limit) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }

                Ok(())
            });
        }

        const TEXT_FILE_BUSY_SPAWN_RETRIES: usize = 100;
        const TEXT_FILE_BUSY_RETRY_DELAY: std::time::Duration =
            std::time::Duration::from_millis(10);

        let mut text_file_busy_retries = 0;
        let mut child = loop {
            match cmd.spawn() {
                Ok(child) => break child,
                Err(e)
                    if e.raw_os_error() == Some(libc::ETXTBSY)
                        && text_file_busy_retries < TEXT_FILE_BUSY_SPAWN_RETRIES =>
                {
                    text_file_busy_retries += 1;
                    debug!(
                        "{} hook {} was busy during spawn; retrying ({}/{})",
                        phase, hook.path, text_file_busy_retries, TEXT_FILE_BUSY_SPAWN_RETRIES
                    );
                    std::thread::sleep(TEXT_FILE_BUSY_RETRY_DELAY);
                }
                Err(e) => {
                    return Err(NucleusError::HookError(format!(
                        "Failed to spawn {} hook {}: {}",
                        phase, hook.path, e
                    )));
                }
            }
        };

        if let Some(mut stdin) = child.stdin.take() {
            use std::io::Write as IoWrite;
            let _ = stdin.write_all(state_json.as_bytes());
        }

        let timeout_secs = hook.timeout.unwrap_or(30) as u64;
        let start = std::time::Instant::now();
        let timeout = std::time::Duration::from_secs(timeout_secs);
        // Fast hooks should not pay the old fixed 50 ms polling interval. Start
        // small, then cap the polling cost for longer-running hooks.
        let mut wait_delay = HOOK_WAIT_MIN;
        let mut output = match wait {
            HookWait::Drain => HookOutput::take(&mut child),
            // The pipes stay with the child, so waiting only sleeps and
            // stderr is read below once the hook has exited.
            HookWait::Sleep => HookOutput::default(),
        };
        let stderr_note = |stderr: String| match stderr.trim() {
            "" => String::new(),
            stderr => format!(" (stderr: {stderr})"),
        };

        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    if status.success() {
                        debug!("{} hook {} completed successfully", phase, hook.path);
                        return Ok(());
                    }
                    let stderr = match child.stderr.take() {
                        Some(mut pipe) => {
                            let mut buf = String::new();
                            use std::io::Read;
                            let _ = pipe.read_to_string(&mut buf);
                            buf
                        }
                        None => output.stderr_so_far(),
                    };
                    return Err(NucleusError::HookError(format!(
                        "{} hook {} exited with status: {}{}",
                        phase,
                        hook.path,
                        status,
                        stderr_note(stderr)
                    )));
                }
                Ok(None) => {
                    if start.elapsed() >= timeout {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(NucleusError::HookError(format!(
                            "{} hook {} timed out after {}s{}",
                            phase,
                            hook.path,
                            timeout_secs,
                            stderr_note(output.stderr_so_far())
                        )));
                    }
                    let remaining = timeout.saturating_sub(start.elapsed());
                    match output.pump(next_hook_wait(&mut wait_delay, remaining)) {
                        // The hook is exiting; do not sit out a long interval.
                        Ok(HookPump::Closed) => wait_delay = HOOK_WAIT_MIN,
                        Ok(_) => {}
                        Err(e) => {
                            let _ = child.kill();
                            let _ = child.wait();
                            return Err(NucleusError::HookError(format!(
                                "Failed to read {} hook {} output: {}",
                                phase, hook.path, e
                            )));
                        }
                    }
                }
                Err(e) => {
                    return Err(NucleusError::HookError(format!(
                        "Failed to wait for {} hook {}: {}",
                        phase, hook.path, e
                    )));
                }
            }
        }
    }

    /// Validate hook binary ownership and permissions.
    ///
    /// Rejects hooks that are world-writable or group-writable, or owned by
    /// a UID that doesn't match the effective UID or root. This prevents
    /// privilege escalation via tampered hook binaries.
    fn validate_hook_binary(hook_path: &Path, phase: &str, namespace: HookNamespace) -> Result<()> {
        // Use symlink_metadata (lstat) to inspect the hook path itself
        // rather than following symlinks, consistent with the rejection
        // of symlinked hooks above.
        let metadata = std::fs::symlink_metadata(hook_path).map_err(|e| {
            NucleusError::HookError(format!(
                "Failed to stat {} hook {}: {}",
                phase,
                hook_path.display(),
                e
            ))
        })?;

        use std::os::unix::fs::MetadataExt;
        let mode = metadata.mode();
        let uid = metadata.uid();
        let gid = metadata.gid();
        let effective_uid = nix::unistd::Uid::effective().as_raw();

        if !metadata.is_file() || mode & 0o022 != 0 {
            return Err(NucleusError::HookError(format!(
                "Untrusted {phase} hook {hook_path:?} (mode {mode:o})"
            )));
        }

        // Container-namespace hooks may belong to an owner outside the
        // namespace, but only when that is provable: if the namespace maps
        // the overflow UID, a user inside it could own this file.
        let outside = namespace == HookNamespace::Container
            && crate::filesystem::owner_outside_namespace(uid);
        if crate::filesystem::owner_unmapped(uid) && !outside {
            return Err(NucleusError::HookError(format!(
                "{} hook {} has an owner that cannot be verified from this user namespace \
                 – refusing to execute",
                phase,
                hook_path.display()
            )));
        }

        // Reject hooks owned by arbitrary UIDs – must be root or effective UID,
        // or (for container-namespace hooks) an owner outside the namespace.
        if uid != 0 && uid != effective_uid && !outside {
            return Err(NucleusError::HookError(format!(
                "{} hook {} is owned by UID {} (expected 0 or {}) – refusing to execute",
                phase,
                hook_path.display(),
                uid,
                effective_uid
            )));
        }

        // Reject hooks with setuid/setgid bits
        if mode & 0o6000 != 0 {
            return Err(NucleusError::HookError(format!(
                "{} hook {} has setuid/setgid bits (mode {:04o}) – refusing to execute",
                phase,
                hook_path.display(),
                mode & 0o7777
            )));
        }

        debug!(
            "{} hook {} validation passed (uid={}, gid={}, mode={:04o})",
            phase,
            hook_path.display(),
            uid,
            gid,
            mode & 0o7777
        );

        Ok(())
    }
}

impl OciConfig {
    /// Create a minimal OCI config for Nucleus containers
    pub fn new(command: Vec<String>, hostname: Option<String>) -> Self {
        Self {
            oci_version: OCI_SPEC_VERSION.to_string(),
            root: OciRoot {
                path: "rootfs".to_string(),
                readonly: true,
            },
            process: OciProcess {
                terminal: false,
                user: OciUser {
                    uid: 0,
                    gid: 0,
                    additional_gids: None,
                },
                args: command,
                env: vec![
                    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
                    "HOME=/home/agent".to_string(),
                ],
                cwd: "/workspace".to_string(),
                no_new_privileges: true,
                capabilities: Some(OciCapabilities {
                    bounding: vec![],
                    effective: vec![],
                    inheritable: vec![],
                    permitted: vec![],
                    ambient: vec![],
                }),
                rlimits: vec![],
                console_size: None,
                apparmor_profile: None,
                selinux_label: None,
            },
            hostname,
            mounts: vec![
                OciMount {
                    destination: "/proc".to_string(),
                    source: "proc".to_string(),
                    mount_type: "proc".to_string(),
                    options: vec![
                        "nosuid".to_string(),
                        "noexec".to_string(),
                        "nodev".to_string(),
                    ],
                },
                OciMount {
                    destination: "/dev".to_string(),
                    source: "tmpfs".to_string(),
                    mount_type: "tmpfs".to_string(),
                    options: vec![
                        "nosuid".to_string(),
                        "noexec".to_string(),
                        "strictatime".to_string(),
                        "mode=755".to_string(),
                        "size=65536k".to_string(),
                    ],
                },
                OciMount {
                    destination: "/dev/shm".to_string(),
                    source: "shm".to_string(),
                    mount_type: "tmpfs".to_string(),
                    options: vec![
                        "nosuid".to_string(),
                        "noexec".to_string(),
                        "nodev".to_string(),
                        "mode=1777".to_string(),
                        "size=65536k".to_string(),
                    ],
                },
                OciMount {
                    destination: "/tmp".to_string(),
                    source: "tmpfs".to_string(),
                    mount_type: "tmpfs".to_string(),
                    options: vec![
                        "nosuid".to_string(),
                        "nodev".to_string(),
                        "noexec".to_string(),
                        "mode=1777".to_string(),
                        "size=65536k".to_string(),
                    ],
                },
                OciMount {
                    destination: "/home/agent".to_string(),
                    source: "tmpfs".to_string(),
                    mount_type: "tmpfs".to_string(),
                    options: vec![
                        "nosuid".to_string(),
                        "nodev".to_string(),
                        "noexec".to_string(),
                        "mode=0700".to_string(),
                        "size=262144k".to_string(),
                        "uid=0".to_string(),
                        "gid=0".to_string(),
                    ],
                },
                OciMount {
                    destination: "/sys".to_string(),
                    source: "sysfs".to_string(),
                    mount_type: "sysfs".to_string(),
                    options: vec![
                        "nosuid".to_string(),
                        "noexec".to_string(),
                        "nodev".to_string(),
                        "ro".to_string(),
                    ],
                },
            ],
            hooks: None,
            annotations: HashMap::new(),
            linux: Some(OciLinux {
                namespaces: Some(vec![
                    OciNamespace {
                        namespace_type: "pid".to_string(),
                        path: None,
                    },
                    OciNamespace {
                        namespace_type: "network".to_string(),
                        path: None,
                    },
                    OciNamespace {
                        namespace_type: "ipc".to_string(),
                        path: None,
                    },
                    OciNamespace {
                        namespace_type: "uts".to_string(),
                        path: None,
                    },
                    OciNamespace {
                        namespace_type: "mount".to_string(),
                        path: None,
                    },
                ]),
                resources: None,
                uid_mappings: vec![],
                gid_mappings: vec![],
                masked_paths: crate::filesystem::PROC_NULL_MASKED
                    .iter()
                    .chain(crate::filesystem::PROC_TMPFS_MASKED)
                    .map(|name| format!("/proc/{name}"))
                    .chain(std::iter::once("/sys/firmware".to_owned()))
                    .collect(),
                readonly_paths: crate::filesystem::PROC_READONLY_PATHS
                    .iter()
                    .map(|name| format!("/proc/{name}"))
                    .collect(),
                devices: vec![
                    OciDevice {
                        device_type: "c".to_string(),
                        path: "/dev/null".to_string(),
                        major: Some(1),
                        minor: Some(3),
                        file_mode: Some(0o666),
                        uid: Some(0),
                        gid: Some(0),
                    },
                    OciDevice {
                        device_type: "c".to_string(),
                        path: "/dev/zero".to_string(),
                        major: Some(1),
                        minor: Some(5),
                        file_mode: Some(0o666),
                        uid: Some(0),
                        gid: Some(0),
                    },
                    OciDevice {
                        device_type: "c".to_string(),
                        path: "/dev/full".to_string(),
                        major: Some(1),
                        minor: Some(7),
                        file_mode: Some(0o666),
                        uid: Some(0),
                        gid: Some(0),
                    },
                    OciDevice {
                        device_type: "c".to_string(),
                        path: "/dev/random".to_string(),
                        major: Some(1),
                        minor: Some(8),
                        file_mode: Some(0o666),
                        uid: Some(0),
                        gid: Some(0),
                    },
                    OciDevice {
                        device_type: "c".to_string(),
                        path: "/dev/urandom".to_string(),
                        major: Some(1),
                        minor: Some(9),
                        file_mode: Some(0o666),
                        uid: Some(0),
                        gid: Some(0),
                    },
                ],
                seccomp: None,
                rootfs_propagation: Some("rprivate".to_string()),
                sysctl: HashMap::new(),
                cgroups_path: None,
                intel_rdt: None,
            }),
        }
    }

    /// Add resource limits to the config
    pub fn with_resources(mut self, limits: &ResourceLimits) -> Self {
        let mut resources = OciResources {
            memory: None,
            cpu: None,
            pids: None,
        };

        if let Some(memory_bytes) = limits.memory_bytes {
            resources.memory = Some(OciMemory {
                limit: Some(memory_bytes as i64),
            });
        }

        if let Some(quota_us) = limits.cpu_quota_us {
            resources.cpu = Some(OciCpu {
                quota: Some(quota_us as i64),
                period: Some(limits.cpu_period_us),
            });
        }

        if let Some(pids_max) = limits.pids_max {
            resources.pids = Some(OciPids {
                limit: pids_max as i64,
            });
        }

        if let Some(linux) = &mut self.linux {
            linux.resources = Some(resources);
        }

        self
    }

    /// Configure the OCI noNewPrivileges process flag.
    pub fn with_no_new_privileges(mut self, enabled: bool) -> Self {
        self.process.no_new_privileges = enabled;
        self
    }

    /// Configure the process as terminal-attached with an initial console size.
    pub fn with_terminal(mut self, size: ConsoleSize) -> Self {
        self.process.terminal = true;
        self.process.console_size = Some(OciConsoleSize {
            height: size.height as u32,
            width: size.width as u32,
        });
        self
    }

    /// Add environment variables to the OCI process config.
    pub fn with_env(mut self, vars: &[(String, String)]) -> Self {
        for (key, value) in vars {
            // Programs disagree on whether the first or last duplicate wins.
            // An explicit search path or home replaces the container default.
            if matches!(key.as_str(), "PATH" | "HOME") {
                self.process
                    .env
                    .retain(|entry| entry.split_once('=').is_none_or(|(name, _)| name != key));
            }
            self.process.env.push(format!("{}={}", key, value));
        }
        self
    }

    /// Add or replace the private sandbox home tmpfs mount.
    pub fn with_home_tmpfs(
        mut self,
        home: &Path,
        identity: &crate::container::ProcessIdentity,
    ) -> Result<Self> {
        let dest = normalize_container_destination(home)?;
        let dest_str = dest.to_string_lossy().to_string();

        self.process.env.retain(|entry| !entry.starts_with("HOME="));
        self.process.env.push(format!("HOME={}", dest_str));

        self.mounts
            .retain(|mount| mount.destination != "/home/agent");
        self.mounts.push(OciMount {
            destination: dest_str,
            source: "tmpfs".to_string(),
            mount_type: "tmpfs".to_string(),
            options: vec![
                "nosuid".to_string(),
                "nodev".to_string(),
                "noexec".to_string(),
                "mode=0700".to_string(),
                "size=262144k".to_string(),
                format!("uid={}", identity.uid),
                format!("gid={}", identity.gid),
            ],
        });

        Ok(self)
    }

    /// Set the OCI process working directory.
    pub fn with_workdir(mut self, workdir: &Path) -> Result<Self> {
        let normalized = normalize_container_destination(workdir)?;
        self.process.cwd = normalized.to_string_lossy().to_string();
        Ok(self)
    }

    /// Add sd_notify socket passthrough.
    pub fn with_sd_notify(mut self) -> Self {
        if let Ok(notify_socket) = std::env::var("NOTIFY_SOCKET") {
            self.process
                .env
                .push(format!("NOTIFY_SOCKET={}", notify_socket));
        }
        self
    }

    /// Add bind mounts for secrets.
    pub fn with_secret_mounts(mut self, secrets: &[crate::container::SecretMount]) -> Result<Self> {
        for secret in secrets {
            self.mounts.push(OciMount {
                destination: crate::filesystem::normalize_secret_destination(&secret.dest)?
                    .to_string_lossy()
                    .to_string(),
                source: secret.source.to_string_lossy().to_string(),
                mount_type: "bind".to_string(),
                options: vec![
                    "bind".to_string(),
                    "ro".to_string(),
                    "nosuid".to_string(),
                    "nodev".to_string(),
                    "noexec".to_string(),
                ],
            });
        }
        Ok(self)
    }

    /// Set the process identity for the OCI workload.
    pub fn with_process_identity(mut self, identity: &crate::container::ProcessIdentity) -> Self {
        self.process.user.uid = identity.uid;
        self.process.user.gid = identity.gid;
        self.process.user.additional_gids = if identity.additional_gids.is_empty() {
            None
        } else {
            Some(identity.additional_gids.clone())
        };
        self
    }

    /// Add a read-only bind mount of an in-memory secret staging directory at
    /// `/run/secrets`, plus compatibility bind mounts for each staged secret to
    /// its requested container destination.
    pub fn with_inmemory_secret_mounts(
        mut self,
        stage_dir: &Path,
        secrets: &[crate::container::SecretMount],
    ) -> Result<Self> {
        self.mounts.push(OciMount {
            destination: "/run/secrets".to_string(),
            source: stage_dir.to_string_lossy().to_string(),
            mount_type: "bind".to_string(),
            options: vec![
                "bind".to_string(),
                "ro".to_string(),
                "nosuid".to_string(),
                "nodev".to_string(),
                "noexec".to_string(),
            ],
        });

        for secret in secrets {
            let dest = crate::filesystem::normalize_secret_destination(&secret.dest)?;
            if !secret.source.starts_with(stage_dir) {
                return Err(NucleusError::ConfigError(format!(
                    "Staged secret source {:?} must live under {:?}",
                    secret.source, stage_dir
                )));
            }
            self.mounts.push(OciMount {
                destination: dest.to_string_lossy().to_string(),
                source: secret.source.to_string_lossy().to_string(),
                mount_type: "bind".to_string(),
                options: vec![
                    "bind".to_string(),
                    "ro".to_string(),
                    "nosuid".to_string(),
                    "nodev".to_string(),
                    "noexec".to_string(),
                ],
            });
        }

        Ok(self)
    }

    /// Add bind or tmpfs volume mounts.
    pub fn with_volume_mounts(mut self, volumes: &[crate::container::VolumeMount]) -> Result<Self> {
        use crate::container::VolumeSource;

        for volume in volumes {
            let dest = normalize_volume_destination(&volume.dest)?;
            match &volume.source {
                VolumeSource::Bind {
                    source,
                    caller_owned,
                } => {
                    crate::filesystem::pin_bind_volume_source(source, caller_owned.as_ref())?;
                    let mut options = vec![
                        "bind".to_string(),
                        "nosuid".to_string(),
                        "nodev".to_string(),
                    ];
                    if volume.read_only {
                        options.push("ro".to_string());
                    }
                    self.mounts.push(OciMount {
                        destination: dest.to_string_lossy().to_string(),
                        source: source.to_string_lossy().to_string(),
                        mount_type: "bind".to_string(),
                        options,
                    });
                }
                VolumeSource::Tmpfs { size } => {
                    let mut options = vec![
                        "nosuid".to_string(),
                        "nodev".to_string(),
                        "mode=0755".to_string(),
                    ];
                    if volume.read_only {
                        options.push("ro".to_string());
                    }
                    if let Some(size) = size {
                        options.push(format!("size={}", size));
                    }
                    self.mounts.push(OciMount {
                        destination: dest.to_string_lossy().to_string(),
                        source: "tmpfs".to_string(),
                        mount_type: "tmpfs".to_string(),
                        options,
                    });
                }
            }
        }

        Ok(self)
    }

    /// Add GPU passthrough: OCI device entries for each GPU device plus
    /// read-only bind mounts for driver support files, and inject the NVIDIA
    /// environment variables. runsc creates the device nodes and installs the
    /// matching cgroup device rules inside its sandbox.
    pub fn with_gpu_passthrough(
        mut self,
        gpu: &crate::container::GpuPassthroughConfig,
        set: &crate::filesystem::GpuDeviceSet,
        identity: &crate::container::ProcessIdentity,
    ) -> Result<Self> {
        use crate::container::gpu_environment;

        // Device entries: runsc mknod's these and applies cgroup device rules.
        if let Some(linux) = self.linux.as_mut() {
            for (host_node, spec) in set.node_specs_with_paths() {
                let rel = host_node.strip_prefix("/").unwrap_or(host_node.as_path());
                let container_path = format!("/dev/{}", rel.to_string_lossy());
                linux.devices.push(OciDevice {
                    device_type: if spec.is_block { "b" } else { "c" }.to_string(),
                    path: container_path,
                    major: Some(spec.major as i64),
                    minor: Some(spec.minor as i64),
                    file_mode: Some(0o660),
                    uid: Some(identity.uid),
                    gid: Some(identity.gid),
                });
            }
        }

        // Read-only vendor support files.
        for support in crate::filesystem::support_paths(set, gpu.bind_driver_libraries) {
            let dest = support.to_string_lossy().to_string();
            self.mounts.push(OciMount {
                destination: dest,
                source: support.to_string_lossy().to_string(),
                mount_type: "bind".to_string(),
                options: vec![
                    "bind".to_string(),
                    "ro".to_string(),
                    "nosuid".to_string(),
                    "nodev".to_string(),
                ],
            });
        }

        // NVIDIA environment variables.
        let env: Vec<(String, String)> = gpu_environment(gpu)
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect();
        self = self.with_env(&env);
        Ok(self)
    }

    /// Add explicit provider CLI config bind mounts under the sandbox home.
    pub fn with_provider_config_mounts(
        mut self,
        home: &Path,
        provider_configs: &[crate::container::ProviderConfigMount],
    ) -> Result<Self> {
        for provider_config in provider_configs {
            crate::filesystem::validate_provider_config_source(&provider_config.source)?;
            let source = fs::canonicalize(&provider_config.source).map_err(|e| {
                NucleusError::FilesystemError(format!(
                    "Failed to canonicalize provider config source {:?}: {}",
                    provider_config.source, e
                ))
            })?;
            let dest = normalize_provider_config_destination(home, &provider_config.dest)?;

            let mut options = vec![
                "bind".to_string(),
                "nosuid".to_string(),
                "nodev".to_string(),
                "noexec".to_string(),
            ];
            if provider_config.read_only {
                options.push("ro".to_string());
            }

            self.mounts.push(OciMount {
                destination: dest.to_string_lossy().to_string(),
                source: source.to_string_lossy().to_string(),
                mount_type: "bind".to_string(),
                options,
            });
        }

        Ok(self)
    }

    /// Add the first-class workspace bind mount.
    pub fn with_workspace_mount(
        mut self,
        workspace: &crate::container::WorkspaceConfig,
    ) -> Result<Self> {
        let Some(source) = workspace.effective_host_path() else {
            return Ok(self);
        };
        if workspace.mode == crate::container::WorkspaceMode::CopyInOut {
            let metadata = fs::symlink_metadata(source).map_err(|e| {
                NucleusError::FilesystemError(format!(
                    "Failed to stat workspace staging path {:?}: {}",
                    source, e
                ))
            })?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(NucleusError::FilesystemError(format!(
                    "Workspace staging path must be a real directory: {:?}",
                    source
                )));
            }
        } else {
            crate::filesystem::validate_workspace_host_path(source)?;
        }
        let dest = normalize_container_destination(&workspace.container_path)?;

        let mut options = vec![
            "bind".to_string(),
            "nosuid".to_string(),
            "nodev".to_string(),
        ];
        if workspace.is_read_only() {
            options.push("ro".to_string());
        }
        if !workspace.allow_execute {
            options.push("noexec".to_string());
        }

        self.mounts.push(OciMount {
            destination: dest.to_string_lossy().to_string(),
            source: source.to_string_lossy().to_string(),
            mount_type: "bind".to_string(),
            options,
        });

        Ok(self)
    }

    /// Bind mount the host context directory into the container.
    ///
    /// The gVisor integration path expects `/context` to be writable so test
    /// workloads can write results back to the host.
    pub fn with_context_bind(mut self, context_dir: &std::path::Path) -> Self {
        self.mounts.push(OciMount {
            destination: "/context".to_string(),
            source: context_dir.to_string_lossy().to_string(),
            mount_type: "bind".to_string(),
            options: vec![
                "bind".to_string(),
                "ro".to_string(),
                "nosuid".to_string(),
                "nodev".to_string(),
            ],
        });
        self
    }

    /// Add rootfs bind mounts from a pre-built rootfs path.
    pub fn with_rootfs_binds(self, rootfs_path: &std::path::Path) -> Result<Self> {
        self.with_rootfs_sources(&crate::filesystem::RootfsSources::load(rootfs_path)?)
    }

    pub(crate) fn with_rootfs_sources(
        mut self,
        sources: &crate::filesystem::RootfsSources,
    ) -> Result<Self> {
        for name in ["bin", "sbin", "lib", "lib64", "usr", "etc", "nix"] {
            if let Some(fd) = sources.open_subdir(name)? {
                let source = fs::read_link(crate::filesystem::fd_path(&fd))?;
                self.mounts
                    .push(Self::readonly_bind_mount(format!("/{name}"), source));
            }
        }
        for source in &sources.store_paths {
            self.mounts.push(Self::readonly_bind_mount(
                source.to_string_lossy().into_owned(),
                source.clone(),
            ));
        }
        Ok(self)
    }

    /// Bind runtime-written files read-only over their places under `/etc`.
    /// Pushed after the root file system's mounts, so they lie over its `/etc`.
    pub(crate) fn with_etc_files(mut self, files: &[(&str, PathBuf)]) -> Self {
        for (name, source) in files {
            let mut mount = Self::readonly_bind_mount(format!("/etc/{name}"), source.clone());
            mount.options.push("noexec".to_string());
            self.mounts.push(mount);
        }
        self
    }

    fn readonly_bind_mount(destination: String, source: PathBuf) -> OciMount {
        OciMount {
            destination,
            source: source.to_string_lossy().to_string(),
            mount_type: "bind".to_string(),
            options: vec![
                "bind".to_string(),
                "ro".to_string(),
                "nosuid".to_string(),
                "nodev".to_string(),
            ],
        }
    }

    /// Replace the default namespace list with an explicit configuration.
    pub fn with_namespace_config(mut self, config: &NamespaceConfig) -> Self {
        let mut namespaces = Vec::new();

        if config.pid {
            namespaces.push(OciNamespace {
                namespace_type: "pid".to_string(),
                path: None,
            });
        }
        if config.net {
            namespaces.push(OciNamespace {
                namespace_type: "network".to_string(),
                path: None,
            });
        }
        if config.ipc {
            namespaces.push(OciNamespace {
                namespace_type: "ipc".to_string(),
                path: None,
            });
        }
        if config.uts {
            namespaces.push(OciNamespace {
                namespace_type: "uts".to_string(),
                path: None,
            });
        }
        if config.mnt {
            namespaces.push(OciNamespace {
                namespace_type: "mount".to_string(),
                path: None,
            });
        }
        if config.cgroup {
            namespaces.push(OciNamespace {
                namespace_type: "cgroup".to_string(),
                path: None,
            });
        }
        if config.time {
            namespaces.push(OciNamespace {
                namespace_type: "time".to_string(),
                path: None,
            });
        }
        if config.user {
            namespaces.push(OciNamespace {
                namespace_type: "user".to_string(),
                path: None,
            });
        }

        if let Some(linux) = &mut self.linux {
            linux.namespaces = Some(namespaces);
        }

        self
    }

    /// Add read-only bind mounts for host runtime paths.
    ///
    /// This mirrors the native fallback path for non-production containers so
    /// common executables such as `/bin/sh` remain available inside the OCI
    /// rootfs when no explicit rootfs is configured.
    pub fn with_host_runtime_binds(mut self) -> Self {
        // Use a fixed set of standard FHS paths only. Do NOT scan host $PATH,
        // which would expose arbitrary host directories inside the container.
        let host_paths: BTreeSet<String> =
            ["/bin", "/sbin", "/usr", "/lib", "/lib64", "/nix/store"]
                .iter()
                .map(|s| s.to_string())
                .collect();

        for host_path in host_paths {
            let source = Path::new(&host_path);
            if !source.exists() {
                continue;
            }

            self.mounts.push(OciMount {
                destination: host_path.clone(),
                source: source.to_string_lossy().to_string(),
                mount_type: "bind".to_string(),
                options: vec![
                    "bind".to_string(),
                    "ro".to_string(),
                    "nosuid".to_string(),
                    "nodev".to_string(),
                ],
            });
        }
        self
    }

    /// Add user namespace configuration
    pub fn with_user_namespace(mut self) -> Self {
        if let Some(linux) = &mut self.linux {
            if let Some(namespaces) = &mut linux.namespaces {
                namespaces.push(OciNamespace {
                    namespace_type: "user".to_string(),
                    path: None,
                });
            }
        }
        self
    }

    /// Remove the OCI network namespace entry so runsc inherits the process
    /// network namespace that Nucleus prepared before exec.
    pub fn without_network_namespace(mut self) -> Self {
        if let Some(linux) = &mut self.linux {
            if let Some(namespaces) = &mut linux.namespaces {
                namespaces.retain(|ns| ns.namespace_type != "network");
            }
        }

        self
    }

    /// Join the configured interface and routes in the launcher's private bridge namespace.
    pub(crate) fn with_bridge_network_namespace(self, pid: u32) -> Self {
        let mut config = self.without_network_namespace();
        if let Some(linux) = &mut config.linux {
            linux
                .namespaces
                .get_or_insert_with(Vec::new)
                .push(OciNamespace {
                    namespace_type: "network".to_owned(),
                    path: Some(PathBuf::from(format!("/proc/{pid}/ns/net"))),
                });
        }
        config
    }

    /// Remove the OCI user namespace entry so runsc inherits a namespace that
    /// Nucleus already created and mapped before exec.
    pub fn without_user_namespace(mut self) -> Self {
        if let Some(linux) = &mut self.linux {
            if let Some(namespaces) = &mut linux.namespaces {
                namespaces.retain(|ns| ns.namespace_type != "user");
            }
            linux.uid_mappings.clear();
            linux.gid_mappings.clear();
        }

        self
    }

    /// Configure gVisor's true rootless OCI path.
    ///
    /// gVisor expects UID/GID mappings in the OCI spec for this mode, and its
    /// rootless OCI implementation does not currently support a network
    /// namespace entry in the spec. We still control networking through
    /// runsc's top-level `--network` flag.
    pub fn with_rootless_user_namespace(mut self, config: &UserNamespaceConfig) -> Self {
        if let Some(linux) = &mut self.linux {
            if let Some(namespaces) = &mut linux.namespaces {
                namespaces.retain(|ns| ns.namespace_type != "network");
                if !namespaces.iter().any(|ns| ns.namespace_type == "user") {
                    namespaces.push(OciNamespace {
                        namespace_type: "user".to_string(),
                        path: None,
                    });
                }
            }
            linux.uid_mappings = config.uid_mappings.iter().map(OciIdMapping::from).collect();
            linux.gid_mappings = config.gid_mappings.iter().map(OciIdMapping::from).collect();
        }
        self
    }

    /// Set OCI lifecycle hooks on the config.
    pub fn with_hooks(mut self, hooks: OciHooks) -> Self {
        if hooks.is_empty() {
            self.hooks = None;
        } else {
            self.hooks = Some(hooks);
        }
        self
    }

    /// Set process rlimits from the Nucleus runtime defaults and configured limits.
    ///
    /// Mirrors the RLIMIT backstops applied in-process for native containers
    /// (runtime.rs), expressed as OCI config so gVisor can enforce them.
    pub fn with_rlimits(mut self, limits: &ResourceLimits) -> Self {
        let mut rlimits = Vec::with_capacity(3);

        if let Some(nproc_limit) = limits.pids_max {
            rlimits.push(OciRlimit {
                limit_type: "RLIMIT_NPROC".to_string(),
                hard: nproc_limit,
                soft: nproc_limit,
            });
        }

        rlimits.push(OciRlimit {
            limit_type: "RLIMIT_NOFILE".to_string(),
            hard: 1024,
            soft: 1024,
        });

        let memlock_limit = limits.memlock_bytes.unwrap_or(64 * 1024);
        rlimits.push(OciRlimit {
            limit_type: "RLIMIT_MEMLOCK".to_string(),
            hard: memlock_limit,
            soft: memlock_limit,
        });

        self.process.rlimits = rlimits;
        self
    }

    /// Set the linux.seccomp section from an OCI seccomp config.
    pub fn with_seccomp(mut self, seccomp: OciSeccomp) -> Self {
        if let Some(linux) = &mut self.linux {
            linux.seccomp = Some(seccomp);
        }
        self
    }

    /// Set the linux.cgroupsPath field.
    pub fn with_cgroups_path(mut self, path: String) -> Self {
        if let Some(linux) = &mut self.linux {
            linux.cgroups_path = Some(path);
        }
        self
    }

    /// Set sysctl key-value pairs on the linux config.
    pub fn with_sysctl(mut self, sysctl: HashMap<String, String>) -> Self {
        if let Some(linux) = &mut self.linux {
            linux.sysctl = sysctl;
        }
        self
    }

    /// Set annotations on the OCI config.
    pub fn with_annotations(mut self, annotations: HashMap<String, String>) -> Self {
        self.annotations = annotations;
        self
    }
}

impl From<&IdMapping> for OciIdMapping {
    fn from(mapping: &IdMapping) -> Self {
        Self {
            container_id: mapping.container_id,
            host_id: mapping.host_id,
            size: mapping.count,
        }
    }
}

/// OCI Bundle manager
///
/// Creates and manages OCI-compliant bundles for gVisor
pub struct OciBundle {
    bundle_path: PathBuf,
    config: OciConfig,
    created: std::sync::Mutex<Option<(fs::File, bool)>>,
}

fn safe_child_name(name: &str) -> std::io::Result<CString> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid path child name",
        ));
    }

    CString::new(name).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path child name contains NUL",
        )
    })
}

fn open_dir_nofollow(path: &Path) -> std::io::Result<fs::File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

fn mkdirat_dir(parent: &fs::File, name: &str, mode: libc::mode_t) -> std::io::Result<()> {
    let name = safe_child_name(name)?;
    let result = unsafe { libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), mode) };

    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn openat_dir_nofollow(parent: &fs::File, name: &str) -> std::io::Result<fs::File> {
    let name = safe_child_name(name)?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };

    if fd < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(unsafe { fs::File::from_raw_fd(fd) })
    }
}

fn openat_file_nofollow(
    parent: &fs::File,
    name: &str,
    mode: libc::mode_t,
) -> std::io::Result<fs::File> {
    let name = safe_child_name(name)?;
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            mode,
        )
    };

    if fd < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(unsafe { fs::File::from_raw_fd(fd) })
    }
}

/// Accept only a new directory or an empty directory under the caller's control.
pub(crate) fn open_empty_bundle(path: &Path) -> Result<(fs::File, bool)> {
    let created = match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
        Err(e) => return Err(e.into()),
    };
    let dir = open_dir_nofollow(path).map_err(|e| {
        NucleusError::GVisorError(format!(
            "Failed to open bundle directory safely {path:?}: {e}"
        ))
    })?;
    let meta = dir.metadata()?;
    if meta.uid() != nix::unistd::Uid::effective().as_raw() || meta.mode() & 0o022 != 0 {
        return Err(NucleusError::GVisorError(format!(
            "Untrusted bundle directory {path:?}"
        )));
    }
    if fs::read_dir(path)?.next().transpose()?.is_some() {
        return Err(NucleusError::GVisorError(format!(
            "Bundle directory must be empty: {path:?}"
        )));
    }
    dir.set_permissions(fs::Permissions::from_mode(0o700))?;
    Ok((dir, created))
}

impl OciBundle {
    /// Create a new OCI bundle
    pub fn new(bundle_path: PathBuf, config: OciConfig) -> Self {
        Self {
            bundle_path,
            config,
            created: Default::default(),
        }
    }

    /// Create the bundle directory structure and write config.json
    pub fn create(&self) -> Result<()> {
        let path = std::env::current_dir()?.join(&self.bundle_path);
        let parent = path
            .parent()
            .ok_or_else(|| NucleusError::GVisorError("Invalid bundle path".into()))?;
        crate::filesystem::trusted_directory(parent, true)?;
        self.create_in_trusted_parent()
    }

    /// The launcher validates the parent in the host namespace before a mapped handoff.
    pub(crate) fn create_in_trusted_parent(&self) -> Result<()> {
        info!("Creating OCI bundle at {:?}", self.bundle_path);
        let mut claim = self.created.lock().expect("bundle lock poisoned");
        if claim.is_some() {
            return Err(NucleusError::GVisorError("Bundle already created".into()));
        }
        let (bundle_dir, created) = open_empty_bundle(&self.bundle_path)?;

        // Create rootfs relative to the trusted bundle directory. mkdirat plus
        // openat(O_NOFOLLOW) prevents a pre-existing rootfs symlink from being
        // chmodded when rootfs needs to be traversable for non-root UIDs.
        let rootfs = self.bundle_path.join("rootfs");
        mkdirat_dir(&bundle_dir, "rootfs", 0o755).map_err(|e| {
            NucleusError::GVisorError(format!("Failed to create rootfs directory: {}", e))
        })?;
        *claim = Some((bundle_dir.try_clone()?, created));
        let rootfs_dir = openat_dir_nofollow(&bundle_dir, "rootfs").map_err(|e| {
            NucleusError::GVisorError(format!(
                "Failed to open rootfs directory safely {:?}: {}",
                rootfs, e
            ))
        })?;
        // The rootfs is the container's "/" – it must be traversable by the
        // container UID which may be non-root (via --user).  Mode 0755 matches
        // the standard Linux root directory permission and lets gVisor's VFS
        // permit path traversal for any UID.
        rootfs_dir
            .set_permissions(fs::Permissions::from_mode(0o755))
            .map_err(|e| {
                NucleusError::GVisorError(format!(
                    "Failed to set rootfs directory permissions {:?}: {}",
                    rootfs, e
                ))
            })?;

        // Write config.json
        let config_path = self.bundle_path.join("config.json");
        let config_json = serde_json::to_string_pretty(&self.config).map_err(|e| {
            NucleusError::GVisorError(format!("Failed to serialize OCI config: {}", e))
        })?;

        let mut file = openat_file_nofollow(&bundle_dir, "config.json", 0o600).map_err(|e| {
            NucleusError::GVisorError(format!(
                "Failed to open config.json safely {:?}: {}",
                config_path, e
            ))
        })?;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| {
                NucleusError::GVisorError(format!(
                    "Failed to set config.json permissions {:?}: {}",
                    config_path, e
                ))
            })?;
        file.write_all(config_json.as_bytes()).map_err(|e| {
            NucleusError::GVisorError(format!("Failed to write config.json: {}", e))
        })?;
        file.sync_all()
            .map_err(|e| NucleusError::GVisorError(format!("Failed to sync config.json: {}", e)))?;

        debug!("Created OCI bundle structure at {:?}", self.bundle_path);

        Ok(())
    }

    /// Get the rootfs path
    pub fn rootfs_path(&self) -> PathBuf {
        self.bundle_path.join("rootfs")
    }

    /// Get the bundle path
    pub fn bundle_path(&self) -> &Path {
        &self.bundle_path
    }

    /// runsc executes hooks itself. Check the actual bundle file, including
    /// when a library caller supplies an existing bundle without calling create.
    pub(crate) fn validate_runsc_handoff(&self) -> Result<()> {
        let path = std::env::current_dir()?.join(&self.bundle_path);
        let claim = self.created.lock().expect("bundle lock poisoned");
        if claim.is_none() {
            crate::filesystem::trusted_directory(&path, false)?;
        }
        let dir = open_dir_nofollow(&path)?;
        let meta = dir.metadata()?;
        if meta.uid() != nix::unistd::Uid::effective().as_raw() || meta.mode() & 0o022 != 0 {
            return Err(NucleusError::GVisorError("Untrusted OCI bundle".into()));
        }
        if let Some((original, _)) = claim.as_ref() {
            let original = original.metadata()?;
            if (original.dev(), original.ino()) != (meta.dev(), meta.ino()) {
                return Err(NucleusError::GVisorError(
                    "Bundle directory was replaced".into(),
                ));
            }
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path.join("config.json"))?;
        let config_meta = file.metadata()?;
        if !config_meta.is_file()
            || config_meta.uid() != meta.uid()
            || config_meta.mode() & 0o022 != 0
        {
            return Err(NucleusError::GVisorError(
                "Untrusted OCI config.json".into(),
            ));
        }
        let config: serde_json::Value = serde_json::from_reader(file)?;
        if config
            .as_object()
            .is_none_or(|fields| fields.keys().any(|k| k.eq_ignore_ascii_case("hooks")))
        {
            return Err(NucleusError::GVisorError(
                "runsc bundle must omit delegated OCI hooks".into(),
            ));
        }
        Ok(())
    }

    /// Clean up the bundle
    pub fn cleanup(&self) -> Result<()> {
        let mut claim = self.created.lock().expect("bundle lock poisoned");
        let Some((dir, created)) = claim.as_ref() else {
            return Ok(());
        };
        let current = match fs::symlink_metadata(&self.bundle_path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.into()),
        };
        let original = dir.metadata()?;
        if (current.dev(), current.ino()) != (original.dev(), original.ino()) {
            return Err(NucleusError::GVisorError(
                "Bundle directory was replaced".into(),
            ));
        }
        let pinned = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
        for result in [
            fs::remove_dir_all(pinned.join("rootfs")),
            fs::remove_file(pinned.join("config.json")),
        ] {
            match result {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                other => other?,
            }
        }
        if *created {
            fs::remove_dir(&self.bundle_path)?;
        }
        *claim = None;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::filesystem::{is_immediate_nix_store_object_path, ROOTFS_STORE_PATHS_FILE};
    use std::os::unix::fs::symlink;
    use tempfile::TempDir;

    #[test]
    fn gpu_passthrough_injects_env_even_with_no_devices() {
        // An empty device set (e.g. discovery found nothing on the host) still
        // injects the NVIDIA environment variables; device entries and support
        // binds are simply absent.
        let gpu = crate::container::GpuPassthroughConfig {
            vendor: crate::container::GpuVendor::Nvidia,
            ..crate::container::GpuPassthroughConfig::default()
        };
        let set = crate::filesystem::GpuDeviceSet::default();
        let identity = crate::container::ProcessIdentity::default();

        let config = OciConfig::new(vec!["/bin/sh".to_string()], None)
            .with_gpu_passthrough(&gpu, &set, &identity)
            .expect("gpu passthrough config builds");

        // No devices discovered -> no device entries beyond the base set.
        assert!(!config.linux.as_ref().unwrap().devices.is_empty());
        // NVIDIA env vars are present.
        assert!(config
            .process
            .env
            .iter()
            .any(|e| e.starts_with("NVIDIA_VISIBLE_DEVICES=")));
        assert!(config
            .process
            .env
            .iter()
            .any(|e| e.starts_with("NVIDIA_DRIVER_CAPABILITIES=")));
    }

    #[test]
    fn test_oci_config_new() {
        let config = OciConfig::new(vec!["/bin/sh".to_string()], Some("test".to_string()));

        assert_eq!(config.oci_version, "1.0.2");
        assert_eq!(config.root.path, "rootfs");
        assert_eq!(config.process.args, vec!["/bin/sh"]);
        assert_eq!(config.hostname, Some("test".to_string()));
        assert!(!config.process.terminal);
        assert!(config.process.console_size.is_none());
    }

    #[test]
    fn test_oci_config_with_terminal_sets_console_size() {
        let config = OciConfig::new(vec!["/bin/sh".to_string()], None).with_terminal(ConsoleSize {
            width: 120,
            height: 40,
        });

        assert!(config.process.terminal);
        let size = config.process.console_size.unwrap();
        assert_eq!(size.width, 120);
        assert_eq!(size.height, 40);
    }

    #[test]
    fn test_oci_config_with_resources() {
        let limits = ResourceLimits::unlimited()
            .with_memory("512M")
            .unwrap()
            .with_cpu_cores(2.0)
            .unwrap();

        let config = OciConfig::new(vec!["/bin/sh".to_string()], None).with_resources(&limits);

        assert!(config.linux.is_some());
        let linux = config.linux.unwrap();
        assert!(linux.resources.is_some());

        let resources = linux.resources.unwrap();
        assert!(resources.memory.is_some());
        assert!(resources.cpu.is_some());
    }

    #[test]
    fn test_rootfs_binds_canonicalize_top_level_sources() {
        let temp_dir = TempDir::new().unwrap();
        let rootfs = temp_dir.path().join("rootfs");
        let real_bin = rootfs.join("real-bin");
        fs::create_dir_all(&rootfs).unwrap();
        fs::create_dir_all(&real_bin).unwrap();
        symlink(&real_bin, rootfs.join("bin")).unwrap();

        let config = OciConfig::new(vec!["/bin/sh".to_string()], None)
            .with_rootfs_binds(&rootfs)
            .unwrap();
        let bin_mount = config
            .mounts
            .iter()
            .find(|mount| mount.destination == "/bin")
            .unwrap();

        assert_eq!(bin_mount.source, real_bin.to_string_lossy());
    }

    #[test]
    fn etc_files_are_read_only_noexec_binds_after_the_rootfs_etc() {
        let temp_dir = TempDir::new().unwrap();
        let rootfs = temp_dir.path().join("rootfs");
        fs::create_dir_all(rootfs.join("etc")).unwrap();
        let staged = temp_dir.path().join("etc-hosts");
        let config = OciConfig::new(vec!["/bin/true".to_string()], None)
            .with_rootfs_binds(&rootfs)
            .unwrap()
            .with_etc_files(&[("hosts", staged.clone())]);
        let position = |destination: &str| {
            config
                .mounts
                .iter()
                .position(|mount| mount.destination == destination)
                .unwrap()
        };
        // runsc mounts in order: the file must land on the rootfs's /etc.
        assert!(position("/etc") < position("/etc/hosts"));
        let mount = &config.mounts[position("/etc/hosts")];
        assert_eq!(mount.source, staged.to_string_lossy());
        assert_eq!(mount.mount_type, "bind");
        for option in ["ro", "nosuid", "nodev", "noexec"] {
            assert!(mount.options.iter().any(|o| o == option), "{option}");
        }
    }

    #[test]
    fn test_rootfs_binds_mount_declared_nix_store_closure_paths() {
        let Some(store_path) = fs::read_dir("/nix/store").ok().and_then(|entries| {
            entries
                .flatten()
                .map(|entry| entry.path())
                .find(|path| path.is_dir() && is_immediate_nix_store_object_path(path))
        }) else {
            return;
        };
        let temp_dir = TempDir::new().unwrap();
        let rootfs = temp_dir.path().join("rootfs");
        fs::create_dir_all(rootfs.join("nix/store")).unwrap();
        fs::write(
            rootfs.join(ROOTFS_STORE_PATHS_FILE),
            format!("{}\n", store_path.display()),
        )
        .unwrap();

        let config = OciConfig::new(vec!["/bin/sh".to_string()], None)
            .with_rootfs_binds(&rootfs)
            .unwrap();
        let store_name = store_path.file_name().unwrap();
        let destination = Path::new("/nix/store")
            .join(store_name)
            .to_string_lossy()
            .to_string();

        assert!(config
            .mounts
            .iter()
            .any(|mount| mount.destination == destination
                && mount.source == fs::canonicalize(&store_path).unwrap().to_string_lossy()));
    }

    #[test]
    fn test_rootfs_binds_reject_store_root_manifest_entry() {
        let temp_dir = TempDir::new().unwrap();
        let rootfs = temp_dir.path().join("rootfs");
        fs::create_dir_all(rootfs.join("nix/store")).unwrap();
        fs::write(rootfs.join(ROOTFS_STORE_PATHS_FILE), "/nix/store\n").unwrap();

        let err = OciConfig::new(vec!["/bin/sh".to_string()], None)
            .with_rootfs_binds(&rootfs)
            .unwrap_err();

        assert!(
            err.to_string().contains("expected immediate"),
            "expected immediate-store-object rejection, got: {err}"
        );
    }

    #[test]
    fn test_rootfs_binds_reject_store_subpath_manifest_entry() {
        let temp_dir = TempDir::new().unwrap();
        let rootfs = temp_dir.path().join("rootfs");
        fs::create_dir_all(rootfs.join("nix/store")).unwrap();
        fs::write(
            rootfs.join(ROOTFS_STORE_PATHS_FILE),
            "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-hello/bin\n",
        )
        .unwrap();

        let err = OciConfig::new(vec!["/bin/sh".to_string()], None)
            .with_rootfs_binds(&rootfs)
            .unwrap_err();

        assert!(
            err.to_string().contains("expected immediate"),
            "expected immediate-store-object rejection, got: {err}"
        );
    }

    #[test]
    fn test_oci_bundle_create() {
        let temp_dir = TempDir::new().unwrap();
        let bundle_path = temp_dir.path().join("test-bundle");

        let config = OciConfig::new(vec!["/bin/sh".to_string()], None);
        let bundle = OciBundle::new(bundle_path.clone(), config);

        bundle.create().unwrap();

        assert!(bundle_path.exists());
        assert!(bundle_path.join("rootfs").exists());
        assert!(bundle_path.join("config.json").exists());

        bundle.cleanup().unwrap();
        assert!(!bundle_path.exists());
    }

    #[test]
    fn cleanup_preserves_existing_bundle_directory_and_rejects_replacement() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("bundle");
        fs::create_dir(&path).unwrap();
        let bundle = OciBundle::new(path.clone(), OciConfig::new(vec!["/bin/true".into()], None));
        bundle.create().unwrap();
        bundle.validate_runsc_handoff().unwrap();
        fs::write(path.join("config.json"), r#"{"hooks":{"poststop":[]}}"#).unwrap();
        assert!(bundle.validate_runsc_handoff().is_err());
        fs::rename(&path, tmp.path().join("moved")).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(bundle.cleanup().is_err());
        fs::remove_dir(&path).unwrap();
        fs::rename(tmp.path().join("moved"), &path).unwrap();
        fs::write(path.join("operator-file"), "keep").unwrap();
        bundle.cleanup().unwrap();
        assert_eq!(fs::read(path.join("operator-file")).unwrap(), b"keep");
        assert!(!path.join("rootfs").exists());
    }

    #[test]
    fn test_oci_bundle_rejects_bundle_symlink() {
        let temp_dir = TempDir::new().unwrap();
        let bundle_path = temp_dir.path().join("test-bundle");
        let protected_host_dir = temp_dir.path().join("protected-host-dir");

        fs::create_dir_all(&protected_host_dir).unwrap();
        fs::set_permissions(&protected_host_dir, fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&protected_host_dir, &bundle_path).unwrap();

        let config = OciConfig::new(vec!["/bin/sh".to_string()], None);
        let bundle = OciBundle::new(bundle_path.clone(), config);

        let err = bundle.create().unwrap_err();

        assert!(format!("{err}").contains("Failed to open bundle directory safely"));
        assert_eq!(
            fs::metadata(&protected_host_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert!(fs::symlink_metadata(&bundle_path)
            .unwrap()
            .file_type()
            .is_symlink());
    }

    #[test]
    fn test_oci_bundle_rejects_rootfs_symlink() {
        let temp_dir = TempDir::new().unwrap();
        let bundle_path = temp_dir.path().join("test-bundle");
        let protected_host_dir = temp_dir.path().join("protected-host-dir");

        fs::create_dir_all(&bundle_path).unwrap();
        fs::create_dir_all(&protected_host_dir).unwrap();
        fs::set_permissions(&protected_host_dir, fs::Permissions::from_mode(0o700)).unwrap();
        symlink(&protected_host_dir, bundle_path.join("rootfs")).unwrap();

        let config = OciConfig::new(vec!["/bin/sh".to_string()], None);
        let bundle = OciBundle::new(bundle_path.clone(), config);

        let err = bundle.create().unwrap_err();

        assert!(format!("{err}").contains("Bundle directory must be empty"));
        assert_eq!(
            fs::metadata(&protected_host_dir)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert!(fs::symlink_metadata(bundle_path.join("rootfs"))
            .unwrap()
            .file_type()
            .is_symlink());
    }

    #[test]
    fn test_oci_config_serialization() {
        let config = OciConfig::new(vec!["/bin/sh".to_string()], Some("test".to_string()));

        let json = serde_json::to_string_pretty(&config).unwrap();
        assert!(json.contains("ociVersion"));
        assert!(json.contains("1.0.2"));
        assert!(json.contains("/bin/sh"));

        // Test deserialization
        let deserialized: OciConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.oci_version, config.oci_version);
        assert_eq!(deserialized.process.args, config.process.args);
    }

    #[test]
    fn test_host_runtime_binds_uses_fixed_paths_not_host_path() {
        // with_host_runtime_binds must NOT scan the host $PATH. Only standard
        // FHS paths should be bind-mounted to prevent leaking arbitrary host
        // directories into the container. Verify by setting a distinctive PATH
        // and checking that none of its entries appear in the resulting mounts.
        std::env::set_var("PATH", "/tmp/evil-inject-path/bin:/opt/attacker/sbin");
        let config = OciConfig::new(vec!["/bin/sh".to_string()], None).with_host_runtime_binds();
        let mount_dests: Vec<&str> = config
            .mounts
            .iter()
            .map(|m| m.destination.as_str())
            .collect();
        let mount_srcs: Vec<&str> = config.mounts.iter().map(|m| m.source.as_str()).collect();
        // Verify no mount references the injected PATH entries
        for path in &["/tmp/evil-inject-path", "/opt/attacker"] {
            assert!(
                !mount_dests.iter().any(|d| d.contains(path)),
                "with_host_runtime_binds must not use host $PATH – found {:?} in mount destinations",
                path
            );
            assert!(
                !mount_srcs.iter().any(|s| s.contains(path)),
                "with_host_runtime_binds must not use host $PATH – found {:?} in mount sources",
                path
            );
        }
        // Verify only standard FHS paths are mounted
        let allowed_prefixes = ["/bin", "/sbin", "/usr", "/lib", "/lib64", "/nix/store"];
        for mount in &config.mounts {
            if mount.mount_type == "bind" {
                assert!(
                    allowed_prefixes
                        .iter()
                        .any(|p| mount.destination.starts_with(p)),
                    "unexpected bind mount destination: {} – only FHS paths allowed",
                    mount.destination
                );
            }
        }
    }

    #[test]
    fn test_without_user_namespace_removes_namespace_and_mappings() {
        let user_ns = UserNamespaceConfig::rootless();
        let namespaces = NamespaceConfig {
            user: true,
            ..Default::default()
        };

        let config = OciConfig::new(vec!["/bin/sh".to_string()], None)
            .with_namespace_config(&namespaces)
            .with_rootless_user_namespace(&user_ns)
            .without_user_namespace();
        let linux = config.linux.unwrap();

        assert!(!linux
            .namespaces
            .unwrap()
            .iter()
            .any(|namespace| namespace.namespace_type == "user"));
        assert!(linux.uid_mappings.is_empty());
        assert!(linux.gid_mappings.is_empty());
    }

    #[test]
    fn test_volume_mounts_include_bind_and_tmpfs_options() {
        let tmp = crate::filesystem::volume_test_dir();
        let config = OciConfig::new(vec!["/bin/sh".to_string()], None)
            .with_volume_mounts(&[
                crate::container::VolumeMount {
                    source: crate::container::VolumeSource::Bind {
                        source: tmp.path().to_path_buf(),
                        caller_owned: None,
                    },
                    dest: std::path::PathBuf::from("/var/lib/app"),
                    read_only: true,
                    allow_execute: false,
                },
                crate::container::VolumeMount {
                    source: crate::container::VolumeSource::Tmpfs {
                        size: Some("64M".to_string()),
                    },
                    dest: std::path::PathBuf::from("/var/cache/app"),
                    read_only: false,
                    allow_execute: false,
                },
            ])
            .unwrap();

        assert!(config.mounts.iter().any(|mount| {
            mount.destination == "/var/lib/app"
                && mount.mount_type == "bind"
                && mount.options.contains(&"ro".to_string())
        }));
        assert!(config.mounts.iter().any(|mount| {
            mount.destination == "/var/cache/app"
                && mount.mount_type == "tmpfs"
                && mount.options.contains(&"size=64M".to_string())
        }));
    }

    #[test]
    fn test_workspace_mount_defaults_noexec_and_cwd() {
        let tmp = tempfile::TempDir::new().unwrap();
        let workspace = crate::container::WorkspaceConfig::new()
            .with_host_path(tmp.path().to_path_buf())
            .with_mode(crate::container::WorkspaceMode::BindRw);
        let config = OciConfig::new(vec!["/bin/sh".to_string()], None)
            .with_workspace_mount(&workspace)
            .unwrap();

        assert_eq!(config.process.cwd, "/workspace");
        assert!(config.process.env.contains(&"HOME=/home/agent".to_string()));
        assert!(config.mounts.iter().any(|mount| {
            mount.destination == "/workspace"
                && mount.mount_type == "bind"
                && mount.options.contains(&"noexec".to_string())
                && !mount.options.contains(&"ro".to_string())
        }));
    }

    #[test]
    fn test_home_tmpfs_defaults_and_process_identity_options() {
        let identity = crate::container::ProcessIdentity {
            uid: 1000,
            gid: 1001,
            additional_gids: Vec::new(),
        };
        let config = OciConfig::new(vec!["/bin/sh".to_string()], None)
            .with_home_tmpfs(std::path::Path::new("/home/agent"), &identity)
            .unwrap();

        assert!(config.process.env.contains(&"HOME=/home/agent".to_string()));
        let mount = config
            .mounts
            .iter()
            .find(|mount| mount.destination == "/home/agent")
            .unwrap();
        assert_eq!(mount.mount_type, "tmpfs");
        assert!(mount.options.contains(&"noexec".to_string()));
        assert!(mount.options.contains(&"uid=1000".to_string()));
        assert!(mount.options.contains(&"gid=1001".to_string()));
    }

    #[test]
    fn test_workspace_exec_removes_noexec() {
        let tmp = tempfile::TempDir::new().unwrap();
        let workspace = crate::container::WorkspaceConfig::new()
            .with_host_path(tmp.path().to_path_buf())
            .with_allow_execute(true);
        let config = OciConfig::new(vec!["/bin/sh".to_string()], None)
            .with_workspace_mount(&workspace)
            .unwrap();

        let mount = config
            .mounts
            .iter()
            .find(|mount| mount.destination == "/workspace")
            .unwrap();
        assert!(!mount.options.contains(&"noexec".to_string()));
    }

    #[test]
    fn test_provider_config_mounts_are_home_relative_and_noexec() {
        let tmp = crate::filesystem::volume_test_dir();
        let provider_dir = tmp.path().join("aws");
        fs::create_dir(&provider_dir).unwrap();

        let config = OciConfig::new(vec!["/bin/sh".to_string()], None)
            .with_provider_config_mounts(
                std::path::Path::new("/home/agent"),
                &[crate::container::ProviderConfigMount {
                    source: provider_dir.clone(),
                    dest: std::path::PathBuf::from(".aws"),
                    read_only: true,
                }],
            )
            .unwrap();

        let mount = config
            .mounts
            .iter()
            .find(|mount| mount.destination == "/home/agent/.aws")
            .unwrap();
        assert_eq!(
            mount.source,
            fs::canonicalize(provider_dir)
                .unwrap()
                .to_string_lossy()
                .to_string()
        );
        assert!(mount.options.contains(&"ro".to_string()));
        assert!(mount.options.contains(&"noexec".to_string()));
    }

    #[test]
    fn test_volume_mounts_reject_sensitive_host_sources() {
        let err = OciConfig::new(vec!["/bin/sh".to_string()], None)
            .with_volume_mounts(&[crate::container::VolumeMount {
                source: crate::container::VolumeSource::Bind {
                    source: std::path::PathBuf::from("/proc/sys"),
                    caller_owned: None,
                },
                dest: std::path::PathBuf::from("/host-proc"),
                read_only: true,
                allow_execute: false,
            }])
            .unwrap_err();

        assert!(err.to_string().contains("sensitive host path"));
    }

    #[test]
    fn test_volume_mounts_reject_reserved_destinations() {
        let tmp = tempfile::TempDir::new().unwrap();
        let err = OciConfig::new(vec!["/bin/sh".to_string()], None)
            .with_volume_mounts(&[crate::container::VolumeMount {
                source: crate::container::VolumeSource::Bind {
                    source: tmp.path().to_path_buf(),
                    caller_owned: None,
                },
                dest: std::path::PathBuf::from("/usr/bin"),
                read_only: true,
                allow_execute: false,
            }])
            .unwrap_err();

        assert!(err.to_string().contains("reserved"));
    }

    #[test]
    fn test_oci_config_with_process_identity() {
        let config = OciConfig::new(vec!["/bin/sh".to_string()], None).with_process_identity(
            &crate::container::ProcessIdentity {
                uid: 1001,
                gid: 1002,
                additional_gids: vec![1003, 1004],
            },
        );

        assert_eq!(config.process.user.uid, 1001);
        assert_eq!(config.process.user.gid, 1002);
        assert_eq!(config.process.user.additional_gids, Some(vec![1003, 1004]));

        // runsc reads the spec's key and ignores any other spelling.
        let user = serde_json::to_value(&config.process.user).unwrap();
        assert_eq!(user["additionalGids"], serde_json::json!([1003, 1004]));
    }

    #[test]
    fn test_oci_config_with_rlimits_uses_configured_memlock() {
        let limits = ResourceLimits::default()
            .with_pids(99)
            .unwrap()
            .with_memlock("8M")
            .unwrap();

        let config = OciConfig::new(vec!["/bin/sh".to_string()], None).with_rlimits(&limits);

        assert!(config.process.rlimits.iter().any(|limit| {
            limit.limit_type == "RLIMIT_NPROC" && limit.soft == 99 && limit.hard == 99
        }));
        assert!(config.process.rlimits.iter().any(|limit| {
            limit.limit_type == "RLIMIT_MEMLOCK"
                && limit.soft == 8 * 1024 * 1024
                && limit.hard == 8 * 1024 * 1024
        }));
    }

    #[test]
    fn test_oci_config_with_rlimits_omits_nproc_when_unlimited() {
        let limits = ResourceLimits {
            pids_max: None,
            ..ResourceLimits::default()
        };

        let config = OciConfig::new(vec!["/bin/sh".to_string()], None).with_rlimits(&limits);

        assert!(
            !config
                .process
                .rlimits
                .iter()
                .any(|limit| limit.limit_type == "RLIMIT_NPROC"),
            "RLIMIT_NPROC must be omitted when pids_max is unlimited"
        );
    }

    #[test]
    fn explicit_path_replaces_the_default_for_all_child_processes() {
        let config = OciConfig::new(vec!["python3".to_string()], None)
            .with_env(&[("PATH".into(), "/first/bin".into())])
            .with_env(&[
                ("PATH_EXTRA".into(), "keep".into()),
                ("PATH".into(), "/tools/bin:/bin".into()),
            ]);
        let paths: Vec<_> = config
            .process
            .env
            .iter()
            .filter_map(|entry| entry.strip_prefix("PATH="))
            .collect();
        assert_eq!(paths, ["/tools/bin:/bin"]);
        assert!(config.process.env.contains(&"PATH_EXTRA=keep".to_string()));
        assert!(config.process.env.contains(&"HOME=/home/agent".to_string()));
    }

    #[test]
    fn test_oci_config_uses_hardcoded_path_not_host() {
        // C-3: PATH must be a hardcoded minimal value, never the host's PATH.
        // This prevents leaking host filesystem layout into the container.
        std::env::set_var("PATH", "/nix/store/secret-hash/bin:/home/user/.local/bin");
        let config = OciConfig::new(vec!["/bin/sh".to_string()], None);
        let path_env = config
            .process
            .env
            .iter()
            .find(|e| e.starts_with("PATH="))
            .expect("PATH env must be set");
        assert_eq!(
            path_env, "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "OCI config must not leak host PATH"
        );
        assert!(
            !path_env.contains("/nix/store/secret"),
            "Host PATH must not leak into container"
        );
    }

    #[test]
    fn test_oci_hooks_serialization_roundtrip() {
        let hooks = OciHooks {
            create_runtime: vec![OciHook {
                path: "/usr/bin/hook1".to_string(),
                args: vec!["hook1".to_string(), "--arg1".to_string()],
                env: vec!["FOO=bar".to_string()],
                timeout: Some(10),
            }],
            create_container: vec![],
            start_container: vec![],
            poststart: vec![OciHook {
                path: "/usr/bin/hook2".to_string(),
                args: vec![],
                env: vec![],
                timeout: None,
            }],
            poststop: vec![],
        };

        let json = serde_json::to_string_pretty(&hooks).unwrap();
        assert!(json.contains("createRuntime"));
        assert!(json.contains("/usr/bin/hook1"));
        assert!(!json.contains("createContainer")); // empty vecs are skipped

        let deserialized: OciHooks = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.create_runtime.len(), 1);
        assert_eq!(deserialized.create_runtime[0].path, "/usr/bin/hook1");
        assert_eq!(deserialized.create_runtime[0].timeout, Some(10));
        assert_eq!(deserialized.poststart.len(), 1);
        assert!(deserialized.create_container.is_empty());
    }

    #[test]
    fn test_oci_hooks_is_empty() {
        let empty = OciHooks::default();
        assert!(empty.is_empty());

        let not_empty = OciHooks {
            poststop: vec![OciHook {
                path: "/bin/cleanup".to_string(),
                args: vec![],
                env: vec![],
                timeout: None,
            }],
            ..Default::default()
        };
        assert!(!not_empty.is_empty());
    }

    #[test]
    fn test_oci_config_with_hooks() {
        let hooks = OciHooks {
            create_runtime: vec![OciHook {
                path: "/usr/bin/setup".to_string(),
                args: vec![],
                env: vec![],
                timeout: None,
            }],
            ..Default::default()
        };

        let config = OciConfig::new(vec!["/bin/sh".to_string()], None).with_hooks(hooks);
        assert!(config.hooks.is_some());

        let json = serde_json::to_string_pretty(&config).unwrap();
        assert!(json.contains("hooks"));
        assert!(json.contains("createRuntime"));

        let deserialized: OciConfig = serde_json::from_str(&json).unwrap();
        assert!(deserialized.hooks.is_some());
        assert_eq!(deserialized.hooks.unwrap().create_runtime.len(), 1);
    }

    #[test]
    fn test_oci_config_with_empty_hooks_serializes_without_hooks() {
        let config =
            OciConfig::new(vec!["/bin/sh".to_string()], None).with_hooks(OciHooks::default());
        assert!(config.hooks.is_none()); // empty hooks are set to None

        let json = serde_json::to_string_pretty(&config).unwrap();
        assert!(!json.contains("hooks"));
    }

    #[test]
    fn test_oci_hook_rejects_relative_path() {
        let hook = OciHook {
            path: "relative/path".to_string(),
            args: vec![],
            env: vec![],
            timeout: None,
        };
        let state = OciContainerState {
            oci_version: "1.0.2".to_string(),
            id: "test".to_string(),
            status: OciStatus::Creating,
            pid: 1234,
            bundle: "/tmp/bundle".to_string(),
        };
        let result = OciHooks::run_hooks(&[hook], &state, "test");
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("absolute"), "error: {}", err_msg);
    }

    /// Read the original PATH from /proc/self/environ.
    ///
    /// Other tests in this module call `std::env::set_var("PATH", ...)` which
    /// corrupts the process environment. /proc/self/environ is frozen at
    /// process startup so it always reflects the real PATH.
    pub(crate) fn original_path() -> String {
        if let Ok(environ) = std::fs::read("/proc/self/environ") {
            for entry in environ.split(|&b| b == 0) {
                if let Ok(s) = std::str::from_utf8(entry) {
                    if let Some(val) = s.strip_prefix("PATH=") {
                        return val.to_string();
                    }
                }
            }
        }
        String::new()
    }

    /// Resolve the absolute path to bash for test scripts.
    fn find_bash() -> String {
        let candidates = ["/bin/bash", "/usr/bin/bash"];
        for c in &candidates {
            if std::path::Path::new(c).exists() {
                return c.to_string();
            }
        }
        for dir in original_path().split(':') {
            let candidate = std::path::PathBuf::from(dir).join("bash");
            if candidate.exists() {
                return candidate.to_string_lossy().to_string();
            }
        }
        panic!("Cannot find bash binary for test");
    }

    /// Write a script file with proper shebang and ensure it's fully flushed before execution.
    /// Embeds the original PATH so scripts can find utilities like `cat`/`touch`
    /// even when other tests have corrupted the process PATH.
    fn write_script(path: &std::path::Path, body: &str) {
        let bash = find_bash();
        let orig_path = original_path();
        let content = format!("#!{}\nexport PATH='{}'\n{}", bash, orig_path, body);
        // Written by another process: a descriptor of ours could be inherited
        // by whatever other tests fork, keeping the script busy.
        let status = std::process::Command::new(&bash)
            .args(["-c", r#"printf %s "$1" > "$0""#])
            .arg(path)
            .arg(content)
            .status()
            .unwrap();
        assert!(status.success());
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn hook_wait_backoff_starts_at_one_ms_and_caps_at_fifty_ms() {
        let mut delay = std::time::Duration::from_millis(1);
        let remaining = std::time::Duration::from_secs(1);
        let waits: Vec<_> = (0..8)
            .map(|_| next_hook_wait(&mut delay, remaining).as_millis())
            .collect();
        assert_eq!(waits, [1, 2, 4, 8, 16, 32, 50, 50]);

        let short_remaining = std::time::Duration::from_millis(7);
        assert_eq!(next_hook_wait(&mut delay, short_remaining), short_remaining);
    }

    /// A hook running `body` under bash. Use it directly only in tests whose
    /// hook never reaches the runtime trust check; otherwise use
    /// [`bash_hook!`], which knows where that check cannot pass.
    fn bash_hook(body: &str) -> OciHook {
        let bash = Path::new(&find_bash()).canonicalize().unwrap();
        OciHook {
            path: bash.display().to_string(),
            args: vec!["bash".into(), "-c".into(), body.into()],
            env: vec![],
            timeout: Some(5),
        }
    }

    /// Set by the flake's nextest check, which runs inside the Nix build sandbox.
    const NIX_SANDBOX_ENV: &str = "NUCLEUS_TEST_NIX_SANDBOX";

    /// [`bash_hook`], or `None` where a runtime hook at that path cannot run.
    /// The Nix build sandbox maps only the build user into its user namespace,
    /// so `/nix`, which holds bash there, has an owner the runtime trust check
    /// cannot verify. Only there is that expected; anywhere else the test runs
    /// and fails on the refusal.
    fn runtime_bash_hook(body: &str) -> Option<OciHook> {
        let hook = bash_hook(body);
        if std::env::var_os(NIX_SANDBOX_ENV).is_some() {
            let dir = Path::new(&hook.path).parent().unwrap();
            if let Err(e) = crate::filesystem::trusted_directory(dir, false) {
                eprintln!("skipped in the Nix build sandbox: {e}");
                return None;
            }
        }
        Some(hook)
    }

    /// A bash hook for a test that runs it through the runtime trust check.
    /// Inside the Nix build sandbox, where that check cannot pass, the calling
    /// test returns early instead.
    macro_rules! bash_hook {
        ($body:expr $(,)?) => {
            match runtime_bash_hook($body) {
                Some(hook) => hook,
                None => return,
            }
        };
    }

    const USERNS_TEST_CHILD_ENV: &str = "NUCLEUS_TEST_USERNS_CHILD";

    /// Run `check` in an unmapped user namespace. `test` names the calling
    /// test, which is re-run alone in a fresh test process: forking straight
    /// from the parallel harness can copy a lock another test thread holds
    /// (environment, output capture) into the child, which then hangs while
    /// holding descriptors of other tests, such as a hook's stdin pipe.
    fn in_unmapped_user_namespace(test: &str, check: impl FnOnce()) {
        if std::env::var_os(USERNS_TEST_CHILD_ENV).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "--test-threads=1", "--nocapture"])
                .arg(format!("oci::tests::{test}"))
                .env(USERNS_TEST_CHILD_ENV, "1")
                // Other tests change PATH while running; start from the
                // original so the child finds bash.
                .env("PATH", original_path())
                .status()
                .unwrap();
            assert!(status.success(), "{test} failed in its own process");
            return;
        }
        // unshare(CLONE_NEWUSER) requires a single-threaded caller.
        match unsafe { nix::unistd::fork().unwrap() } {
            nix::unistd::ForkResult::Parent { child } => assert_eq!(
                nix::sys::wait::waitpid(child, None).unwrap(),
                nix::sys::wait::WaitStatus::Exited(child, 0)
            ),
            nix::unistd::ForkResult::Child => {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWUSER).unwrap();
                    check();
                }));
                unsafe { libc::_exit(i32::from(result.is_err())) };
            }
        }
    }

    fn creating_state() -> OciContainerState {
        OciContainerState {
            oci_version: "1.0.2".to_string(),
            id: "test".to_string(),
            status: OciStatus::Creating,
            pid: 1,
            bundle: String::new(),
        }
    }

    #[test]
    fn prepared_runtime_hook_runs_after_entering_user_namespace() {
        let hooks = [bash_hook!("exit 0")];
        let prepared = OciHooks::prepare_hooks(&hooks, "createRuntime").unwrap();
        in_unmapped_user_namespace(
            "prepared_runtime_hook_runs_after_entering_user_namespace",
            move || {
                let err = OciHooks::run_hooks(&hooks, &creating_state(), "createRuntime")
                    .unwrap_err()
                    .to_string();
                assert!(err.contains("not mapped into this user namespace"), "{err}");
                OciHooks::run_prepared_hooks(&prepared, &creating_state(), "createRuntime")
                    .unwrap();
            },
        );
    }

    #[test]
    fn container_hooks_trust_owners_outside_the_user_namespace() {
        in_unmapped_user_namespace(
            "container_hooks_trust_owners_outside_the_user_namespace",
            || {
                OciHooks::run_container_hooks(
                    &[bash_hook("exit 0")],
                    &creating_state(),
                    "startContainer",
                    HookWait::Sleep,
                )
                .unwrap();
            },
        );
    }

    #[test]
    fn container_hooks_refuse_an_owner_the_namespace_could_hold() {
        // A 65,536-ID mapping (root remapping) makes the overflow UID a real
        // user inside the namespace, so an overflow-UID owner proves nothing.
        let uid = nix::unistd::Uid::current();
        let overflow = std::fs::read_to_string("/proc/sys/kernel/overflowuid")
            .unwrap()
            .trim()
            .to_owned();
        in_unmapped_user_namespace(
            "container_hooks_refuse_an_owner_the_namespace_could_hold",
            move || {
                // Hosts that confine unprivileged user namespaces (AppArmor on
                // Ubuntu) refuse the map write; nothing to check there.
                if std::fs::write("/proc/self/uid_map", format!("{overflow} {uid} 1")).is_err() {
                    return;
                }
                let err = OciHooks::run_container_hooks(
                    &[bash_hook("exit 0")],
                    &creating_state(),
                    "startContainer",
                    HookWait::Sleep,
                )
                .unwrap_err()
                .to_string();
                assert!(
                    err.contains("cannot be verified") || err.contains("Cannot verify directory"),
                    "{err}"
                );
            },
        );
    }

    #[test]
    fn prepared_hook_rejects_replaced_executable() {
        let hook = bash_hook!("exit 0");
        let mut prepared = OciHooks::prepare_hooks(&[hook], "createRuntime").unwrap();
        prepared[0].identity.1 ^= 1;
        let err = OciHooks::run_prepared_hooks(&prepared, &creating_state(), "createRuntime")
            .unwrap_err()
            .to_string();
        assert!(err.contains("changed after validation"), "{err}");
    }

    #[test]
    fn hook_receives_state_with_unprivileged_credentials() {
        let hook = bash_hook!(
            r#"IFS= read -r state || [[ -n $state ]]
            [[ "$state" == '{"id":"test"}' && $EUID != 0 ]] || exit 1
            while read -r key value _; do
                case "$key" in
                    CapEff:|CapPrm:|CapInh:|CapAmb:) [[ $value == 0000000000000000 ]] || exit 2 ;;
                    NoNewPrivs:) [[ $value == 1 ]] || exit 3 ;;
                esac
            done </proc/self/status"#,
        );
        OciHooks::execute_hook(&hook, r#"{"id":"test"}"#, "createRuntime").unwrap();
    }

    #[test]
    fn hook_rejects_parent_components() {
        let mut hook = bash_hook("exit 0");
        hook.path = "/usr/bin/../../bin/true".into();
        assert!(OciHooks::execute_hook(&hook, "{}", "poststart")
            .unwrap_err()
            .to_string()
            .contains("Untrusted"));
    }

    #[test]
    fn test_oci_hook_retries_text_file_busy_spawn() {
        let temp_dir = TempDir::new().unwrap();
        let hook_script = temp_dir.path().join("hook.sh");
        let output_file = temp_dir.path().join("output.json");

        fs::set_permissions(temp_dir.path(), fs::Permissions::from_mode(0o711)).unwrap();
        fs::write(&output_file, "").unwrap();
        fs::set_permissions(&output_file, fs::Permissions::from_mode(0o666)).unwrap();
        write_script(
            &hook_script,
            &format!(
                r#"IFS= read -r state || [[ -n $state ]]; echo "$state" > {}"#,
                output_file.display()
            ),
        );

        // Held by another process: whatever other tests fork meanwhile would
        // inherit a descriptor of ours and keep the script busy.
        let mut holder = std::process::Command::new(find_bash())
            .args(["-c", r#"exec 9>>"$0"; echo ready; read -t 0.1"#])
            .arg(&hook_script)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut ready = [0; 6];
        std::io::Read::read_exact(holder.stdout.as_mut().unwrap(), &mut ready).unwrap();

        let hook = OciHook {
            path: hook_script.to_string_lossy().to_string(),
            args: vec![],
            env: vec![],
            timeout: Some(5),
        };
        let state = OciContainerState {
            oci_version: "1.0.2".to_string(),
            id: "test-container".to_string(),
            status: OciStatus::Creating,
            pid: 12345,
            bundle: "/tmp/test-bundle".to_string(),
        };

        let result = OciHooks::spawn_hook(
            &hook_script,
            &hook,
            &serde_json::to_string(&state).unwrap(),
            "createRuntime",
            HookWait::Drain,
        );
        holder.wait().unwrap();
        result.unwrap();

        let written = std::fs::read_to_string(&output_file).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&written).unwrap();
        assert_eq!(parsed["id"], "test-container");
    }

    #[test]
    fn test_oci_hook_nonzero_exit_is_error() {
        let hook = bash_hook!("exit 1");
        let state = OciContainerState {
            oci_version: "1.0.2".to_string(),
            id: "test".to_string(),
            status: OciStatus::Creating,
            pid: 1,
            bundle: "".to_string(),
        };

        let result = OciHooks::run_hooks(&[hook], &state, "test");
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("exited with status"));
    }

    // The hook bodies below use shell builtins only: hooks run with an empty
    // environment, so nothing guarantees `sleep` or `head` is on their PATH.

    #[test]
    fn test_oci_hook_timeout_kills_and_reaps_child() {
        let mut hook = bash_hook!("echo $$ >&2; while :; do :; done");
        // Long enough for bash to start on a busy machine.
        hook.timeout = Some(3);
        let err = OciHooks::execute_hook(&hook, "{}", "test")
            .unwrap_err()
            .to_string();
        assert!(err.contains("timed out after 3s"), "{err}");

        // The hook reported its pid on stderr. Signal 0 still reaches a
        // zombie, so "no such process" means it was killed and reaped.
        let pid: libc::pid_t = err
            .rsplit_once("(stderr: ")
            .and_then(|(_, rest)| rest.trim_end_matches(')').parse().ok())
            .unwrap_or_else(|| panic!("no hook pid in {err:?}"));
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ESRCH)
        );
    }

    #[test]
    fn test_oci_hook_output_beyond_pipe_buffer_does_not_stall() {
        // 200 kB on each stream is more than a pipe holds. Unread, the hook
        // would block on the write until its timeout.
        let hook =
            bash_hook!("printf 'boom%200000s' '' >&2; printf '%200000s' ''; echo done >&2; exit 3");
        let start = std::time::Instant::now();
        let err = OciHooks::execute_hook(&hook, "{}", "test")
            .unwrap_err()
            .to_string();
        let head: String = err.chars().take(200).collect();
        assert!(err.contains("exited with status"), "{head}");
        assert!(err.contains("(stderr: boom"), "{head}");
        assert!(err.len() < HOOK_STDERR_LIMIT + 1024, "stderr is capped");
        assert!(start.elapsed() < std::time::Duration::from_secs(4));
    }

    #[test]
    fn hook_output_collection_does_not_wait_for_descendants() {
        // The background subshell inherits stdout and stderr and outlives its
        // parent by three seconds; reading to end of file would wait for it.
        // Spawned directly because a hook's process limit can forbid the fork.
        use std::process::Stdio;
        let mut child = std::process::Command::new(find_bash())
            .args([
                "-c",
                "( SECONDS=0; while (( SECONDS < 3 )); do :; done ) & echo boom >&2; exit 7",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut output = HookOutput::take(&mut child);
        assert_eq!(child.wait().unwrap().code(), Some(7));

        let start = std::time::Instant::now();
        assert_eq!(output.stderr_so_far().trim(), "boom");
        assert!(output.is_open(), "the descendant still holds the pipes");
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn test_sleep_only_hook_reports_stderr_after_exit() {
        // A hook run under the seccomp filter is not drained while running;
        // its stderr is still read once it exits.
        let hook = bash_hook!("echo boom >&2; exit 4");
        let executable = OciHooks::validate_hook(&hook, "test", HookNamespace::Runtime).unwrap();
        let err = OciHooks::spawn_hook(&executable, &hook, "{}", "test", HookWait::Sleep)
            .unwrap_err()
            .to_string();
        assert!(err.contains("(stderr: boom)"), "{err}");
    }

    #[test]
    fn test_oci_hook_may_fork() {
        // The subshell is a fork. The hook's process limit must not count the
        // caller's other processes, or this fails on any busy account.
        let hook = bash_hook!("( exit 3 ); exit $?");
        let err = OciHooks::execute_hook(&hook, "{}", "test")
            .unwrap_err()
            .to_string();
        assert!(err.contains("exit status: 3"), "{err}");
    }

    #[test]
    fn test_oci_hook_zero_timeout_is_rejected() {
        let mut hook = bash_hook("exit 0");
        hook.timeout = Some(0);
        let err = OciHooks::execute_hook(&hook, "{}", "poststart")
            .unwrap_err()
            .to_string();
        assert!(err.contains("must be greater than zero"), "{err}");

        let hooks = OciHooks {
            poststop: vec![hook],
            ..Default::default()
        };
        let err = hooks.validate().unwrap_err().to_string();
        assert!(err.contains("poststop hook"), "{err}");

        let mut hook = bash_hook("exit 0");
        hook.timeout = None;
        let hooks = OciHooks {
            create_runtime: vec![hook],
            ..Default::default()
        };
        hooks.validate().unwrap();
    }

    #[test]
    fn test_oci_hooks_best_effort_continues_on_failure() {
        let temp_dir = TempDir::new().unwrap();
        let marker = temp_dir.path().join("ran");
        fs::set_permissions(temp_dir.path(), fs::Permissions::from_mode(0o711)).unwrap();
        fs::write(&marker, "").unwrap();
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o666)).unwrap();
        let hooks = vec![
            bash_hook!("exit 1"),
            bash_hook!(&format!("echo ran > {}", marker.display())),
        ];
        let state = OciContainerState {
            oci_version: "1.0.2".to_string(),
            id: "test".to_string(),
            status: OciStatus::Stopped,
            pid: 0,
            bundle: "".to_string(),
        };

        // best_effort should not panic or return error
        OciHooks::run_hooks_best_effort(&hooks, &state, "poststop");
        // Second hook should have run despite first failing
        assert_eq!(fs::read_to_string(marker).unwrap(), "ran\n");
    }
}
