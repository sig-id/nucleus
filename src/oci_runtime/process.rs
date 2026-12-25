//! Turning the calling process into the container's: terminal, identity,
//! capabilities, seccomp and finally `execve`. Shared by `create` and `exec`.

use super::harden::Hardening;
use super::mount_table::MountTable;
use super::placement;
use super::seccomp::Filter;
use super::spec::{Capabilities, Process, Spec};
use crate::error::{NucleusError, Result};
use crate::security::{parse_capability_name, restrict_bounding, NativeSeccomp};
use caps::{CapSet, Capability, CapsHashSet};
use nix::errno::Errno;
use nix::sys::signal::{SigSet, SigmaskHow};
use nix::sys::stat::{fstat, Mode};
use nix::unistd::{fchown, setgroups, setresgid, setresuid, Gid, Uid};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{IoSlice, Write};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

fn exec_err(what: impl std::fmt::Display, e: impl std::fmt::Display) -> NucleusError {
    NucleusError::ExecError(format!("{what}: {e}"))
}

fn selinux_enabled() -> bool {
    use nix::sys::statfs::{statfs, FsType};
    statfs("/sys/fs/selinux").is_ok_and(|fs| fs.filesystem_type() == FsType(0xf97c_ff8c))
}

/// Refuse labels no security module of this host would enforce.
pub fn check_host_support(process: &Process, mount_label: &str) -> Result<()> {
    let apparmor_enabled = || {
        fs::read_to_string("/sys/module/apparmor/parameters/enabled")
            .is_ok_and(|v| v.starts_with('Y'))
    };
    if !process.apparmor_profile.is_empty() && !apparmor_enabled() {
        return Err(NucleusError::ConfigError(format!(
            "AppArmor profile {:?} requested but AppArmor is not enabled",
            process.apparmor_profile
        )));
    }
    for label in [process.selinux_label.as_str(), mount_label] {
        if !label.is_empty() && !selinux_enabled() {
            return Err(NucleusError::ConfigError(format!(
                "SELinux label {label:?} requested but SELinux is not enabled"
            )));
        }
    }
    Ok(())
}

fn open_attribute(name: &str) -> Result<File> {
    let what = format!("security attribute {name:?}");
    let file = OpenOptions::new()
        .write(true)
        .open(Path::new("/proc/thread-self/attr").join(name))
        .map_err(|e| exec_err(&what, e))?;
    // `exec` sees the container's /proc. A plain file mounted there would
    // accept the label and confine nothing.
    let fs_type = nix::sys::statfs::fstatfs(&file)?.filesystem_type();
    if fs_type != nix::sys::statfs::PROC_SUPER_MAGIC {
        return Err(exec_err(what, "/proc is not procfs"));
    }
    Ok(file)
}

/// Label the keyrings this process creates like the workload, which could not
/// use them otherwise. An empty label restores the default.
pub fn label_new_keyrings(process: &Process) -> Result<Option<File>> {
    if process.selinux_label.is_empty() {
        return Ok(None);
    }
    let mut file = open_attribute("keycreate")?;
    file.write_all(process.selinux_label.as_bytes())
        .map_err(|e| exec_err("SELinux keyring label", e))?;
    Ok(Some(file))
}

pub struct Prepared {
    seccomp: Option<Filter>,
    /// Attributes confining the next `execve`, and what to write to them.
    labels: Vec<(File, String)>,
    /// What hardening adds, with its syscall filter.
    hardening: Option<(Hardening, NativeSeccomp)>,
}

impl Prepared {
    /// Call in the process that will exec: the security attributes belong to
    /// the thread that opens them.
    pub fn new(process: &Process, spec: &Spec, seccomp: Option<Filter>) -> Result<Self> {
        let mut labels = Vec::new();
        if !process.apparmor_profile.is_empty() {
            let file = open_attribute("apparmor/exec").or_else(|_| open_attribute("exec"))?;
            labels.push((file, format!("exec {}", process.apparmor_profile)));
        }
        if !process.selinux_label.is_empty() {
            labels.push((open_attribute("exec")?, process.selinux_label.clone()));
        }
        let hardening = match spec.hardening {
            Some(hardening) => Some((hardening, hardening.filter()?)),
            None => None,
        };
        Ok(Self {
            seccomp,
            labels,
            hardening,
        })
    }

    /// Confine this process as requested and leave it one `execve` away from
    /// the workload. `mounts` are the container's, for hardening. `listen` hands over the descriptor of a filter that asks
    /// an agent about syscalls. `gate` runs last, fully confined.
    pub fn exec(
        self,
        process: &Process,
        spec: &Spec,
        mounts: &MountTable,
        listen: impl FnOnce(OwnedFd) -> Result<()>,
        gate: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let linux = &spec.linux;
        if let Some(scheduler) = &process.scheduler {
            placement::set_scheduler(scheduler)?;
        }
        if let Some(priority) = &process.io_priority {
            placement::set_io_priority(priority)?;
        }
        if let Some(policy) = &linux.memory_policy {
            placement::set_memory_policy(policy)?;
        }
        if let Some(personality) = &linux.personality {
            placement::set_personality(personality)?;
        }
        // Installing a filter takes either no_new_privs or CAP_SYS_ADMIN,
        // which set_identity drops. Without no_new_privs the filter therefore
        // goes first and has to permit the remaining setup, as with runc.
        if process.no_new_privileges {
            // SAFETY: integer arguments only.
            Errno::result(unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) })?;
        }
        close_on_exec()?;
        let env = environment(process);
        let env = c_strings(&env)?;
        for (mut file, label) in self.labels {
            file.write_all(label.as_bytes())
                .map_err(|e| exec_err(format!("security label {label:?}"), e))?;
        }
        // Needs no_new_privs, which hardening always sets, and comes before
        // the engine's filter, which need not know Landlock.
        if let Some((hardening, _)) = &self.hardening {
            hardening.confine_files(mounts)?;
        }
        // The listener has to reach its agent before `gate`: the runtime that
        // passes it on does not stay until the container starts.
        // Hooks in `gate` run under the filter if the engine left it so, even
        // though hardening has set no_new_privs since.
        let first = self.hardening.as_ref().is_some_and(|(h, _)| h.filter_first);
        let early = |f: &&Filter| !process.no_new_privileges || first || f.notifies();
        let late = self.seccomp.as_ref().filter(|f| !early(f));
        if let Some(filter) = self.seccomp.as_ref().filter(early) {
            if let Some(listener) = filter.install()? {
                listen(listener)?;
            }
        }
        // Images have users whose working directory only root may enter.
        let entered = nix::unistd::chdir(process.cwd.as_str()).is_ok();
        set_identity(process, process.capabilities.as_ref())?;
        enter_cwd(&process.cwd, entered)?;
        let program = find_program(process)?;
        let program = CString::new(program.into_os_string().into_encoded_bytes())
            .map_err(|e| exec_err("program path", e))?;
        let args = c_strings(&process.args)?;

        gate()?;

        // SAFETY: restores the default disposition.
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
        if let Some(filter) = late {
            filter.install()?;
        }
        // Last: it does not permit installing another one.
        if let Some((_, filter)) = &self.hardening {
            filter.apply().map_err(|e| {
                exec_err(
                    "hardening filter (the engine's profile must allow seccomp)",
                    e,
                )
            })?;
        }
        match nix::unistd::execve(&program, &args, &env) {
            Ok(never) => match never {},
            Err(e) => {
                // The report of this may find nobody listening.
                // SAFETY: only ignores the signal again.
                unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) };
                Err(exec_err(format!("exec {:?}", process.args[0]), e))
            }
        }
    }
}

/// Undo what the Rust runtime and the caller left on this process.
pub fn reset_signals() -> Result<()> {
    // SIGPIPE stays ignored until `exec`: setup writes to hooks and the
    // runtime, which may be gone.
    for signal in (1..=64).filter(|s| *s != libc::SIGPIPE) {
        // SAFETY: restoring defaults; invalid and fixed signals just fail.
        unsafe { libc::signal(signal, libc::SIG_DFL) };
    }
    nix::sys::signal::sigprocmask(SigmaskHow::SIG_SETMASK, Some(&SigSet::empty()), None)?;
    Ok(())
}

/// Number of descriptors after stdio the caller wants the workload to have.
static PRESERVE_FDS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

pub fn preserve_fds(count: u32) {
    PRESERVE_FDS.store(count, std::sync::atomic::Ordering::Relaxed);
}

/// No descriptor of the host may survive into the workload.
fn close_on_exec() -> Result<()> {
    let keep = PRESERVE_FDS.load(std::sync::atomic::Ordering::Relaxed);
    // SAFETY: only sets the close-on-exec flag on a descriptor range.
    Errno::result(unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3 + keep,
            u32::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        )
    })?;
    Ok(())
}

fn c_strings(values: &[String]) -> Result<Vec<CString>> {
    values
        .iter()
        .map(|v| CString::new(v.as_bytes()).map_err(|e| exec_err("NUL in arguments", e)))
        .collect()
}

fn capability_set(names: &[String]) -> CapsHashSet {
    names
        .iter()
        .filter_map(|name| {
            // Engines may know capabilities newer than this build. Leaving
            // one out only ever grants less.
            parse_capability_name(name).ok()
        })
        .collect()
}

fn set_identity(process: &Process, requested: Option<&Capabilities>) -> Result<()> {
    let cap = |e: caps::errors::CapsError| NucleusError::CapabilityError(e.to_string());
    let empty = Capabilities::default();
    let requested = requested.unwrap_or(&empty);
    let bounding: Vec<Capability> = capability_set(&requested.bounding).into_iter().collect();
    restrict_bounding(&bounding)?;

    let user = &process.user;
    nix::sys::stat::umask(Mode::from_bits_truncate(user.umask.unwrap_or(0o022) as _));
    fix_stdio_owner(user.uid);
    // SAFETY: integer arguments only. Keep the permitted set across setuid.
    Errno::result(unsafe { libc::prctl(libc::PR_SET_KEEPCAPS, 1, 0, 0, 0) })?;
    let groups: Vec<Gid> = user
        .additional_gids
        .iter()
        .map(|g| Gid::from_raw(*g))
        .collect();
    let groups_denied =
        fs::read_to_string("/proc/self/setgroups").is_ok_and(|v| v.trim() == "deny");
    if !(groups_denied && groups.is_empty()) {
        setgroups(&groups).map_err(|e| exec_err("setgroups", e))?;
    }
    let gid = Gid::from_raw(user.gid);
    setresgid(gid, gid, gid).map_err(|e| exec_err(format!("setgid {gid}"), e))?;
    let uid = Uid::from_raw(user.uid);
    setresuid(uid, uid, uid).map_err(|e| exec_err(format!("setuid {uid}"), e))?;
    // SAFETY: as above.
    Errno::result(unsafe { libc::prctl(libc::PR_SET_KEEPCAPS, 0, 0, 0, 0) })?;

    caps::clear(None, CapSet::Ambient).map_err(cap)?;
    caps::set(
        None,
        CapSet::Inheritable,
        &capability_set(&requested.inheritable),
    )
    .map_err(cap)?;
    caps::set(
        None,
        CapSet::Effective,
        &capability_set(&requested.effective),
    )
    .map_err(cap)?;
    caps::set(
        None,
        CapSet::Permitted,
        &capability_set(&requested.permitted),
    )
    .map_err(cap)?;
    for ambient in capability_set(&requested.ambient) {
        caps::raise(None, CapSet::Ambient, ambient).map_err(cap)?;
    }
    Ok(())
}

/// Let the workload's user reopen its own stdio through /dev/stdout.
fn fix_stdio_owner(uid: u32) {
    for fd in 0..3 {
        // SAFETY: stdio stays open for the life of the process.
        let fd = unsafe { BorrowedFd::borrow_raw(fd) };
        let Ok(stat) = fstat(fd) else { continue };
        let shared_device = stat.st_mode & libc::S_IFMT == libc::S_IFCHR
            && stat.st_rdev == nix::sys::stat::makedev(1, 3);
        if stat.st_uid != uid && !shared_device {
            // Fails for unmapped or foreign files, which then stay as is.
            let _ = fchown(fd, Some(Uid::from_raw(uid)), None);
        }
    }
}

/// Stdio on the host's /dev/null would give the workload a descriptor into a
/// foreign mount. Move it to the container's own node.
pub fn reopen_null_stdio() -> Result<()> {
    let null_device = nix::sys::stat::makedev(1, 3);
    let is_null = |stat: &nix::sys::stat::FileStat| {
        stat.st_mode & libc::S_IFMT == libc::S_IFCHR && stat.st_rdev == null_device
    };
    let null = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")?;
    if !is_null(&fstat(&null)?) {
        return Err(exec_err("/dev/null", "not the null device"));
    }
    for fd in 0..3 {
        // SAFETY: a closed descriptor only makes fstat fail.
        let current = fstat(unsafe { BorrowedFd::borrow_raw(fd) });
        if current.is_ok_and(|stat| is_null(&stat)) {
            // SAFETY: replaces this process's own stdio.
            Errno::result(unsafe { libc::dup2(null.as_raw_fd(), fd) })?;
        }
    }
    Ok(())
}

/// Enter the working directory, unless done, as the workload's user. The check
/// afterwards rejects a directory outside the container's root, reachable through a
/// leaked descriptor (CVE-2024-21626).
fn enter_cwd(cwd: &str, entered: bool) -> Result<()> {
    if !entered {
        nix::unistd::chdir(cwd).map_err(|e| exec_err(format!("chdir to {cwd:?}"), e))?;
    }
    let actual = nix::unistd::getcwd().map_err(|e| exec_err(format!("cwd {cwd:?}"), e))?;
    if !actual.is_absolute() {
        return Err(exec_err(format!("cwd {cwd:?}"), "outside the container"));
    }
    Ok(())
}

/// Engines leave HOME to the runtime, which looks it up in the image.
fn environment(process: &Process) -> Vec<String> {
    let mut env = process.env.clone();
    if !env.iter().any(|v| v.starts_with("HOME=") && v != "HOME=") {
        env.retain(|v| v != "HOME=");
        let home = fs::read_to_string("/etc/passwd")
            .ok()
            .and_then(|passwd| home_of(&passwd, process.user.uid))
            .unwrap_or_else(|| "/".into());
        env.push(format!("HOME={home}"));
    }
    env
}

fn home_of(passwd: &str, uid: u32) -> Option<String> {
    passwd.lines().find_map(|line| {
        let fields: Vec<&str> = line.split(':').collect();
        (fields.len() >= 6 && fields[2].parse() == Ok(uid) && !fields[5].is_empty())
            .then(|| fields[5].to_string())
    })
}

/// Resolve the program as the workload's user would. The wording is what
/// Docker and Podman match on to report exit codes 126 and 127.
fn find_program(process: &Process) -> Result<PathBuf> {
    let name = &process.args[0];
    let usable = |path: &Path| -> std::result::Result<(), Errno> {
        nix::unistd::access(path, nix::unistd::AccessFlags::X_OK)?;
        match fs::metadata(path) {
            Ok(meta) if meta.is_dir() => Err(Errno::EISDIR),
            _ => Ok(()),
        }
    };
    let describe = |e: Errno| match e {
        Errno::ENOENT | Errno::ENOTDIR => format!("exec: {name:?}: no such file or directory"),
        Errno::EACCES => format!("exec: {name:?}: permission denied"),
        Errno::EISDIR => format!("exec: {name:?}: is a directory: permission denied"),
        e => format!("exec: {name:?}: {e}"),
    };
    if name.contains('/') {
        return usable(Path::new(name))
            .map(|()| PathBuf::from(name))
            .map_err(|e| NucleusError::ExecError(describe(e)));
    }
    let path = process
        .env
        .iter()
        .rev()
        .find_map(|v| v.strip_prefix("PATH="))
        .unwrap_or("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
    let mut denied = false;
    for dir in path.split(':') {
        let candidate = Path::new(if dir.is_empty() { "." } else { dir }).join(name);
        match usable(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(Errno::EACCES) => denied = true,
            Err(_) => (),
        }
    }
    Err(NucleusError::ExecError(if denied {
        describe(Errno::EACCES)
    } else {
        format!("exec: {name:?}: executable file not found in $PATH")
    }))
}

/// Give the container a terminal from its own devpts and hand the controlling
/// side to the engine. Returns the workload's side.
pub fn setup_terminal(process: &Process, console: UnixStream) -> Result<OwnedFd> {
    let tty = |e: Errno| exec_err("terminal", e);
    let open_pty = |path: &str| {
        OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY | libc::O_CLOEXEC)
            .open(path)
    };
    let master = open_pty("/dev/ptmx").map_err(|e| exec_err("/dev/ptmx", e))?;
    let unlock: libc::c_int = 0;
    // SAFETY: the request reads one int. TIOCGPTPEER returns a descriptor
    // for the peer without resolving a path the image controls.
    let slave = unsafe {
        Errno::result(libc::ioctl(master.as_raw_fd(), libc::TIOCSPTLCK, &unlock)).map_err(tty)?;
        let flags = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;
        let fd = Errno::result(libc::ioctl(master.as_raw_fd(), libc::TIOCGPTPEER, flags))
            .map_err(tty)?;
        OwnedFd::from_raw_fd(fd)
    };
    if let Some(size) = process.console_size {
        let size = libc::winsize {
            ws_row: size.height,
            ws_col: size.width,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: the request reads one winsize.
        Errno::result(unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ, &size) })
            .map_err(tty)?;
    }

    send_terminal(&console, &master)?;

    for fd in 0..3 as RawFd {
        // SAFETY: replaces this process's own stdio; TIOCSCTTY takes an int.
        Errno::result(unsafe { libc::dup2(slave.as_raw_fd(), fd) }).map_err(tty)?;
    }
    Errno::result(unsafe { libc::ioctl(0, libc::TIOCSCTTY, 0) }).map_err(tty)?;
    Ok(slave)
}

/// Hand the controlling side of a terminal to the engine.
pub fn send_terminal(console: &UnixStream, master: &impl AsRawFd) -> Result<()> {
    use nix::sys::socket::{sendmsg, ControlMessage, MsgFlags};
    let fds = [master.as_raw_fd()];
    sendmsg::<()>(
        console.as_raw_fd(),
        &[IoSlice::new(b"/dev/ptmx")],
        &[ControlMessage::ScmRights(&fds)],
        MsgFlags::empty(),
        None,
    )
    .map_err(|e| exec_err("console socket", e))?;
    Ok(())
}

/// Apply resource limits to `pid` from outside, where the privilege to raise
/// them does not depend on the container's user namespace.
pub fn set_rlimits(pid: i32, process: &Process) -> Result<()> {
    for limit in &process.rlimits {
        let resource = match limit.kind.as_str() {
            "RLIMIT_AS" => libc::RLIMIT_AS,
            "RLIMIT_CORE" => libc::RLIMIT_CORE,
            "RLIMIT_CPU" => libc::RLIMIT_CPU,
            "RLIMIT_DATA" => libc::RLIMIT_DATA,
            "RLIMIT_FSIZE" => libc::RLIMIT_FSIZE,
            "RLIMIT_LOCKS" => libc::RLIMIT_LOCKS,
            "RLIMIT_MEMLOCK" => libc::RLIMIT_MEMLOCK,
            "RLIMIT_MSGQUEUE" => libc::RLIMIT_MSGQUEUE,
            "RLIMIT_NICE" => libc::RLIMIT_NICE,
            "RLIMIT_NOFILE" => libc::RLIMIT_NOFILE,
            "RLIMIT_NPROC" => libc::RLIMIT_NPROC,
            "RLIMIT_RSS" => libc::RLIMIT_RSS,
            "RLIMIT_RTPRIO" => libc::RLIMIT_RTPRIO,
            "RLIMIT_RTTIME" => libc::RLIMIT_RTTIME,
            "RLIMIT_SIGPENDING" => libc::RLIMIT_SIGPENDING,
            "RLIMIT_STACK" => libc::RLIMIT_STACK,
            kind => {
                return Err(NucleusError::ConfigError(format!(
                    "unknown rlimit {kind:?}"
                )))
            }
        };
        let value = libc::rlimit {
            rlim_cur: limit.soft,
            rlim_max: limit.hard,
        };
        // SAFETY: value outlives the call and no old value is requested.
        Errno::result(unsafe { libc::prlimit(pid, resource, &value, std::ptr::null_mut()) })
            .map_err(|e| exec_err(&limit.kind, e))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn process(value: serde_json::Value) -> Process {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn home_comes_from_the_image_unless_the_engine_set_it() {
        let passwd = "root:x:0:0:root:/root:/bin/sh\npg:x:70:70::/var/lib/postgresql:/bin/sh\n";
        assert_eq!(home_of(passwd, 70).as_deref(), Some("/var/lib/postgresql"));
        assert_eq!(home_of(passwd, 71), None);
        let set = process(serde_json::json!({"env": ["HOME=/data"]}));
        assert_eq!(environment(&set), ["HOME=/data"]);
    }

    #[test]
    fn missing_programs_are_reported_in_the_wording_engines_match() {
        let message = |args: &str| {
            find_program(&process(serde_json::json!({
                "args": [args], "env": ["PATH=/nonexistent"]
            })))
            .unwrap_err()
            .to_string()
        };
        assert!(message("nope").contains("executable file not found in $PATH"));
        assert!(message("/nope").contains("no such file or directory"));
        assert!(message("/etc/passwd").contains("permission denied"));
    }

    #[test]
    fn unknown_capabilities_are_dropped_not_granted() {
        let set = capability_set(&["CAP_CHOWN".into(), "CAP_FROM_THE_FUTURE".into()]);
        assert_eq!(set.into_iter().collect::<Vec<_>>(), [Capability::CAP_CHOWN]);
    }
}
