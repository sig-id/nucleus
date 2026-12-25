//! Container lifecycle: `create`, `start`, `exec`, `kill` and `delete`.
//!
//! `create` runs in three processes. The *runtime* keeps the caller's view and
//! privileges. It forks a *stage* that joins and creates namespaces, because a
//! PID namespace only applies to later children. The stage forks *init* and
//! exits. The runtime adopts init until setup has succeeded, so the engine's
//! shim never sees a failed one, and by exiting then leaves init to the shim,
//! which is how the shim gets to reap it. Init builds the filesystem, confines itself and then waits on a
//! FIFO until `start` writes to it.

use super::cgroup::{self, Cgroup};
use super::harden::Hardening;
use super::mount_table::MountTable;
use super::placement::{self, RdtClass};
use super::process::{self, Prepared};
use super::seccomp::Filter;
use super::spec::{Hook, IdMap, Process, Resources, Seccomp, Spec};
use super::{mounts, rfc3339, warn};
use crate::error::{NucleusError, Result};
use crate::network::netlink;
use nix::errno::Errno;
use nix::fcntl::{Flock, FlockArg};
use nix::sched::{setns, unshare, CloneFlags};
use nix::sys::signal::{kill, Signal};
use nix::sys::socket::{socketpair, AddressFamily, SockFlag, SockType};
use nix::sys::stat::Mode;
use nix::sys::wait::{waitpid, WaitStatus};
use nix::unistd::{fork, setresgid, setresuid, ForkResult, Gid, Pid, Uid};
use serde::{Deserialize, Serialize};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const KILL_TIMEOUT: Duration = Duration::from_secs(10);

const NAMESPACES: &[(&str, &str, CloneFlags)] = &[
    // The user namespace comes first: it grants the rights over the others.
    ("user", "user", CloneFlags::CLONE_NEWUSER),
    ("cgroup", "cgroup", CloneFlags::CLONE_NEWCGROUP),
    ("ipc", "ipc", CloneFlags::CLONE_NEWIPC),
    ("uts", "uts", CloneFlags::CLONE_NEWUTS),
    ("network", "net", CloneFlags::CLONE_NEWNET),
    ("pid", "pid", CloneFlags::CLONE_NEWPID),
    (
        "time",
        "time",
        CloneFlags::from_bits_retain(libc::CLONE_NEWTIME),
    ),
    ("mount", "mnt", CloneFlags::CLONE_NEWNS),
];

fn exec_err(message: impl Into<String>) -> NucleusError {
    NucleusError::ExecError(message.into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Created,
    Running,
    Paused,
    Stopped,
}

impl Status {
    fn as_str(self) -> &'static str {
        match self {
            Status::Created => "created",
            Status::Running => "running",
            Status::Paused => "paused",
            Status::Stopped => "stopped",
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Record {
    id: String,
    pub pid: i32,
    /// Distinguishes init from a later process that reused its PID.
    start_ticks: u64,
    bundle: PathBuf,
    created: u64,
    pub cgroup: Cgroup,
    #[serde(default)]
    rdt: Option<RdtClass>,
    pub spec: Spec,
}

/// What to clean up if `create` itself is killed.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Unfinished {
    cgroup: Option<Cgroup>,
    rdt: Option<RdtClass>,
    /// PID and start time.
    processes: Vec<(i32, u64)>,
}

const UNFINISHED: &str = "creating.json";

/// Remove a container's state directory. Never descends: whatever else may be
/// mounted in there, such as the root of a failed restore, is not ours.
fn remove_state_dir(dir: &Path) -> Result<()> {
    let entries = match fs::read_dir(dir) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        result => result?,
    };
    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            fs::remove_dir(entry.path())?;
        } else {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(fs::remove_dir(dir)?)
}

/// Remove what a killed `create` left below its state directory, if it exists.
pub fn discard_unfinished(dir: &Path) -> Result<()> {
    let data = fs::read(dir.join(UNFINISHED)).unwrap_or_default();
    let left: Unfinished = serde_json::from_slice(&data).unwrap_or_default();
    for (pid, ticks) in left.processes {
        if process_stat(pid).is_some_and(|(_, current)| current == ticks) {
            send_signal(pid, libc::SIGKILL)?;
        }
    }
    if let Some(cgroup) = left.cgroup {
        cgroup.kill();
        cgroup.remove()?;
    }
    if let Some(rdt) = left.rdt {
        rdt.remove();
    }
    remove_state_dir(dir)
}

impl Record {
    fn save(&self, dir: &Path) -> Result<()> {
        let temporary = dir.join(".state.json");
        fs::write(&temporary, serde_json::to_vec(self)?)?;
        Ok(fs::rename(&temporary, dir.join("state.json"))?)
    }
}

pub struct Container {
    dir: PathBuf,
    pub record: Record,
}

fn validate_id(id: &str) -> Result<()> {
    let valid = |c: char| c.is_ascii_alphanumeric() || "_+-.".contains(c);
    if id.is_empty() || id.len() > 255 || id == "." || id == ".." || !id.chars().all(valid) {
        return Err(NucleusError::ConfigError(format!(
            "invalid container ID {id:?}"
        )));
    }
    Ok(())
}

/// Whether this runtime has a container of that ID below `root`.
pub fn exists(root: &Path, id: &str) -> bool {
    validate_id(id).is_ok() && root.join(id).is_dir()
}

/// `(state, start time)` of a process, or `None` once it is gone.
fn process_stat(pid: i32) -> Option<(char, u64)> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // The command name may contain anything, including parentheses.
    let mut fields = stat[stat.rfind(')')? + 1..].split_whitespace();
    let state = fields.next()?.chars().next()?;
    Some((state, fields.nth(18)?.parse().ok()?))
}

impl Container {
    pub fn load(root: &Path, id: &str) -> Result<Self> {
        validate_id(id)?;
        let dir = root.join(id);
        let data = match fs::read(dir.join("state.json")) {
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(NucleusError::ContainerNotFound(id.into()))
            }
            result => result?,
        };
        let record = serde_json::from_slice(&data)?;
        Ok(Self { dir, record })
    }

    pub fn rootfs(&self) -> Result<PathBuf> {
        mounts::rootfs(&self.record.spec, &self.record.bundle)
    }

    fn fifo(&self) -> PathBuf {
        self.dir.join("exec.fifo")
    }

    pub fn status(&self) -> Status {
        match process_stat(self.record.pid) {
            Some((state, ticks))
                if ticks == self.record.start_ticks && !matches!(state, 'Z' | 'X') =>
            {
                if self.fifo().exists() {
                    Status::Created
                } else if self.record.cgroup.is_frozen() {
                    Status::Paused
                } else {
                    Status::Running
                }
            }
            _ => Status::Stopped,
        }
    }

    pub fn require(&self, allowed: &[Status]) -> Result<()> {
        let status = self.status();
        if allowed.contains(&status) {
            return Ok(());
        }
        // containerd recognizes a finished container by this wording.
        Err(NucleusError::ContainerNotRunning(format!(
            "{}: container not running ({})",
            self.record.id,
            status.as_str()
        )))
    }

    /// The OCI state document, plus the fields runc adds and engines read.
    pub fn state(&self) -> serde_json::Value {
        let status = self.status();
        let mut state = hook_state(
            &self.record.spec,
            &self.record.id,
            &self.record.bundle,
            status.as_str(),
            if status == Status::Stopped {
                0
            } else {
                self.record.pid
            },
        );
        if let Some(root) = &self.record.spec.root {
            state["rootfs"] = self
                .record
                .bundle
                .join(&root.path)
                .display()
                .to_string()
                .into();
        }
        state["created"] = rfc3339(self.record.created).into();
        state
    }

    /// Serializes state changes between concurrent runtime invocations.
    pub fn lock(&self) -> Result<Flock<File>> {
        let dir = File::open(&self.dir)?;
        Flock::lock(dir, FlockArg::LockExclusive).map_err(|(_, e)| e.into())
    }

    pub fn start(&self) -> Result<()> {
        let _lock = self.lock()?;
        self.require(&[Status::Created])?;
        let mut fifo = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(self.fifo())
            // ENXIO: init, the only reader, is gone.
            .map_err(|e| exec_err(format!("container init is not waiting to start: {e}")))?;
        fifo.write_all(&[0])?;
        fs::remove_file(self.fifo())?;
        let state = self.state().to_string();
        for hook in &self.record.spec.hooks.poststart {
            // The workload runs already, so the spec only asks for a warning.
            if let Err(e) = run_hook(hook, &state) {
                warn(&format!("poststart: {e}"));
            }
        }
        Ok(())
    }

    /// Signal init, or with `all` every process of the container.
    pub fn kill(&self, signal: i32, all: bool) -> Result<()> {
        // Without its own PID namespace init's death leaves the others alive.
        let shared_pids = !self.record.spec.creates_namespace("pid");
        // Rootless containers may have no cgroup that lists their processes.
        let listed = self.record.cgroup.path.is_some();
        if listed && (all || (shared_pids && signal == libc::SIGKILL)) {
            if signal == libc::SIGKILL {
                // Also catches what is being forked right now.
                return self.record.cgroup.kill_all();
            }
            for pid in self.record.cgroup.processes()? {
                send_signal(pid, signal)?;
            }
            return Ok(());
        }
        self.require(&[Status::Created, Status::Running, Status::Paused])?;
        let pidfd = pidfd_open(self.record.pid)?;
        // Checked after pinning the process, so the PID cannot be recycled.
        self.require(&[Status::Created, Status::Running, Status::Paused])?;
        // SAFETY: pidfd is live and no siginfo is passed.
        Errno::result(unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd.as_raw_fd(),
                signal,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        })?;
        Ok(())
    }

    pub fn delete(&self, force: bool) -> Result<()> {
        let _lock = self.lock()?;
        let status = self.status();
        if status != Status::Stopped {
            if status != Status::Created && !force {
                return Err(exec_err(format!(
                    "cannot delete container {} that is not stopped: {}",
                    self.record.id,
                    status.as_str()
                )));
            }
            match self.kill(libc::SIGKILL, false) {
                Err(NucleusError::ContainerNotRunning(_)) => (),
                result => result?,
            }
            let deadline = Instant::now() + KILL_TIMEOUT;
            while self.status() != Status::Stopped {
                if Instant::now() > deadline {
                    return Err(exec_err("container init survived SIGKILL"));
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        self.record.cgroup.kill();
        self.record.cgroup.remove()?;
        if let Some(rdt) = &self.record.rdt {
            rdt.remove();
        }
        let state = self.state().to_string();
        run_poststop(None, &self.record.spec, &state);
        remove_state_dir(&self.dir)
    }

    pub fn set_paused(&self, paused: bool) -> Result<()> {
        let _lock = self.lock()?;
        self.require(&[if paused {
            Status::Running
        } else {
            Status::Paused
        }])?;
        self.record.cgroup.set_frozen(paused)
    }

    pub fn update(&self, resources: &Resources) -> Result<()> {
        let _lock = self.lock()?;
        self.require(&[Status::Created, Status::Running, Status::Paused])?;
        self.record.cgroup.update(resources)
    }

    pub fn processes(&self) -> Result<Vec<i32>> {
        self.record.cgroup.processes()
    }

    /// The process `create` was given, as the template for `exec` flags.
    pub fn process(&self) -> Result<&Process> {
        self.record.spec.process()
    }
}

fn send_signal(pid: i32, signal: i32) -> Result<()> {
    // SAFETY: kill takes integers. PIDs here are positive, never a group.
    match Errno::result(unsafe { libc::kill(pid, signal) }) {
        Ok(_) | Err(Errno::ESRCH) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

pub fn hook_state(
    spec: &Spec,
    id: &str,
    bundle: &Path,
    status: &str,
    pid: i32,
) -> serde_json::Value {
    serde_json::json!({
        "ociVersion": crate::oci::OCI_SPEC_VERSION,
        "id": id,
        "status": status,
        "pid": pid,
        "bundle": bundle,
        "annotations": spec.annotations,
    })
}

/// Run one hook with the runtime's privileges. Unlike the hooks of the
/// hardened modes, these come from the engine and configure the container's
/// network and devices, which takes the engine's rights.
pub fn run_hook(hook: &Hook, state: &str) -> Result<()> {
    run_hook_in(None, hook, state)
}

/// Run a hook in the given mount namespace instead of the caller's.
pub fn run_hook_in(mounts: Option<&File>, hook: &Hook, state: &str) -> Result<()> {
    let fail = |e: &dyn std::fmt::Display| {
        NucleusError::HookError(format!("{}: {e}", hook.path.display()))
    };
    if !hook.path.is_absolute() {
        return Err(fail(&"path is not absolute"));
    }
    let mut command = Command::new(&hook.path);
    if let Some((name, args)) = hook.args.split_first() {
        std::os::unix::process::CommandExt::arg0(&mut command, name);
        command.args(args);
    }
    if let Some(mounts) = mounts {
        let mounts = mounts.try_clone()?;
        // SAFETY: setns is a plain system call on a live descriptor.
        unsafe {
            std::os::unix::process::CommandExt::pre_exec(&mut command, move || {
                Ok(setns(&mounts, CloneFlags::CLONE_NEWNS)?)
            });
        }
    }
    let mut child = command
        .env_clear()
        .envs(hook.env.iter().filter_map(|v| v.split_once('=')))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| fail(&e))?;
    if let Some(mut stdin) = child.stdin.take() {
        match stdin.write_all(state.as_bytes()) {
            // Hooks are free to ignore their input.
            Err(e) if e.kind() != ErrorKind::BrokenPipe => return Err(fail(&e)),
            _ => (),
        }
    }
    let deadline = hook
        .timeout
        .map(|seconds| Instant::now() + Duration::from_secs(seconds));
    let status = loop {
        if deadline.is_none() {
            break child.wait()?;
        }
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if deadline.is_some_and(|d| Instant::now() > d) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(fail(&"timed out"));
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    if !status.success() {
        return Err(fail(&status));
    }
    Ok(())
}

/// Failures are logged only, so that the remaining hooks run.
fn run_poststop(mounts: Option<&File>, spec: &Spec, state: &str) {
    for hook in &spec.hooks.poststop {
        if let Err(e) = run_hook_in(mounts, hook, state) {
            warn(&format!("poststop: {e}"));
        }
    }
}

/// Message channel between the runtime and the processes it forks. Sequenced
/// packets keep message boundaries, and a dead peer reads as end of stream.
pub struct Channel(OwnedFd);

#[derive(Debug, PartialEq)]
pub enum Message {
    /// Go on: the first signal, and the reply to requests for something only
    /// the runtime can do.
    Continue,
    MapIds,
    SetClocks,
    /// Pass on the seccomp listener with this descriptor number.
    Listener(i32),
    Pid(i32),
    RunHooks,
    Ready,
    Failed(String),
}

impl Channel {
    pub fn pair() -> Result<(Self, Self)> {
        let (a, b) = socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::SOCK_CLOEXEC,
        )?;
        Ok((Self(a), Self(b)))
    }

    fn send(&self, message: &Message) -> Result<()> {
        let data = match message {
            Message::Continue => "C".into(),
            Message::MapIds => "U".into(),
            Message::SetClocks => "T".into(),
            Message::Listener(fd) => format!("L{fd}"),
            Message::Pid(pid) => format!("P{pid}"),
            Message::RunHooks => "H".into(),
            Message::Ready => "R".into(),
            Message::Failed(e) => format!("E{e}"),
        };
        let data = &data.as_bytes()[..data.len().min(4096)];
        // SIGPIPE is ignored here. Has to be write(), the one syscall a
        // seccomp profile may not redirect to an agent; see `Filter`.
        nix::unistd::write(&self.0, data)?;
        Ok(())
    }

    /// `None` once every process on the other side has closed its end.
    pub fn receive(&self) -> Result<Option<Message>> {
        let mut buffer = [0; 4096];
        let length = loop {
            match nix::unistd::read(&self.0, &mut buffer) {
                Err(Errno::EINTR) => continue,
                // Peer died with our last message unread.
                Err(Errno::ECONNRESET) => return Ok(None),
                result => break result?,
            }
        };
        let text = String::from_utf8_lossy(&buffer[..length]);
        let Some(kind) = text.chars().next() else {
            return Ok(None);
        };
        let number = |text: &str| {
            text.parse()
                .map_err(|_| exec_err("invalid message from container setup"))
        };
        Ok(Some(match (kind, &text[kind.len_utf8()..]) {
            ('C', _) => Message::Continue,
            ('U', _) => Message::MapIds,
            ('T', _) => Message::SetClocks,
            ('L', fd) => Message::Listener(number(fd)?),
            ('P', pid) => Message::Pid(number(pid)?),
            ('H', _) => Message::RunHooks,
            ('R', _) => Message::Ready,
            ('E', e) => Message::Failed(e.into()),
            _ => return Err(exec_err("invalid message from container setup")),
        }))
    }

    /// Ask the runtime for something and wait until it is done.
    fn request(&self, message: &Message) -> Result<()> {
        self.send(message)?;
        self.wait_continue()
    }

    fn wait_continue(&self) -> Result<()> {
        match self.receive()? {
            Some(Message::Continue) => Ok(()),
            _ => Err(exec_err("runtime went away during container setup")),
        }
    }
}

/// Fork a child that runs `body` and reports its error over `channel`. The
/// child never returns into the caller's code.
pub fn spawn(channel: &Channel, body: impl FnOnce() -> Result<()>) -> Result<Pid> {
    // SAFETY: the runtime is single-threaded, so the child may allocate.
    match unsafe { fork() }? {
        ForkResult::Parent { child } => Ok(child),
        ForkResult::Child => {
            let code = match body() {
                Ok(()) => 0,
                Err(e) => {
                    let message = e.to_string();
                    if channel.send(&Message::Failed(message.clone())).is_err() {
                        // Failed after `start`, when only the container's own
                        // output is left to tell anyone.
                        let line = format!("nucleus: {message}\n");
                        let _ = std::io::stderr().write_all(line.as_bytes());
                    }
                    1
                }
            };
            // SAFETY: skips exit handlers that belong to the parent.
            unsafe { libc::_exit(code) }
        }
    }
}

/// Become the parent of orphaned descendants, for as long as this runs.
fn adopt_orphans() -> Result<()> {
    // SAFETY: integer arguments only.
    Errno::result(unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) })?;
    Ok(())
}

/// Kill and reap processes of a failed setup.
fn abandon(pids: impl IntoIterator<Item = Pid>) {
    for pid in pids {
        let _ = kill(pid, Signal::SIGKILL);
        let _ = waitpid(pid, None);
    }
}

fn become_namespace_root() -> Result<()> {
    // Unreadable when joining a container: its /proc does not show us, as only
    // our children enter its PID namespace. They check again, in `set_identity`.
    let policy = fs::read_to_string("/proc/self/setgroups").ok();
    if policy.as_deref().map(str::trim) != Some("deny") {
        match nix::unistd::setgroups(&[]) {
            Err(Errno::EPERM) if policy.is_none() => (),
            result => result?,
        }
    }
    let (uid, gid) = (Uid::from_raw(0), Gid::from_raw(0));
    setresgid(gid, gid, gid)?;
    setresuid(uid, uid, uid)?;
    Ok(())
}

fn write_id_maps(pid: Pid, uids: &[IdMap], gids: &[IdMap]) -> Result<()> {
    let format = |maps: &[IdMap]| -> String {
        maps.iter()
            .map(|m| format!("{} {} {}\n", m.container_id, m.host_id, m.size))
            .collect()
    };
    let write = |file: &str, content: &str| {
        fs::write(format!("/proc/{pid}/{file}"), content).map_err(|e| {
            NucleusError::NamespaceError(format!("cannot write {file} {content:?}: {e}"))
        })
    };
    let gids = format(gids);
    if write("gid_map", &gids).is_err() {
        // Unprivileged callers must first give up on supplementary groups.
        write("setgroups", "deny")?;
        write("gid_map", &gids)?;
    }
    write("uid_map", &format(uids))
}

/// A user namespace that only exists to describe the mapping of a mount.
fn mapping_namespace(uids: &[IdMap], gids: &[IdMap]) -> Result<File> {
    let (ours, theirs) = Channel::pair()?;
    let holder = spawn(&theirs, || {
        // SAFETY: the parent's copy of the descriptor is unaffected.
        unsafe { libc::close(ours.0.as_raw_fd()) };
        unshare(CloneFlags::CLONE_NEWUSER)?;
        theirs.request(&Message::MapIds)
    })?;
    drop(theirs);
    let result = match ours.receive() {
        Ok(Some(Message::MapIds)) => write_id_maps(holder, uids, gids)
            .and_then(|()| Ok(File::open(format!("/proc/{holder}/ns/user"))?)),
        Ok(Some(Message::Failed(e))) => Err(NucleusError::NamespaceError(e)),
        _ => Err(exec_err("mount mapping process died")),
    };
    abandon([holder]);
    result
}

fn write_clock_offsets(pid: Pid, spec: &Spec) -> Result<()> {
    let path = format!("/proc/{pid}/timens_offsets");
    let offsets: String = spec
        .linux
        .time_offsets
        .iter()
        .map(|(clock, offset)| format!("{clock} {} {}\n", offset.secs, offset.nanosecs))
        .collect();
    fs::write(&path, &offsets)
        .map_err(|e| NucleusError::NamespaceError(format!("time offsets {offsets:?}: {e}")))
}

/// Give the agent at the profile's `listenerPath` the descriptor on which it
/// answers for syscalls of `pid`, together with the container's state.
fn forward_listener(seccomp: Option<&Seccomp>, pid: i32, fd: i32, state: &str) -> Result<()> {
    use nix::sys::socket::{sendmsg, ControlMessage, MsgFlags};
    let fail = |e: &dyn std::fmt::Display| {
        NucleusError::SeccompError(format!("cannot pass on the seccomp listener: {e}"))
    };
    let seccomp = seccomp.ok_or_else(|| fail(&"no profile"))?;
    let pidfd = pidfd_open(pid)?;
    // SAFETY: integer arguments; success returns a new descriptor.
    let listener = unsafe {
        let fd = libc::syscall(libc::SYS_pidfd_getfd, pidfd.as_raw_fd(), fd, 0);
        OwnedFd::from_raw_fd(Errno::result(fd).map_err(|e| fail(&e))? as i32)
    };
    let state: serde_json::Value = serde_json::from_str(state)?;
    let message = serde_json::json!({
        "ociVersion": crate::oci::OCI_SPEC_VERSION,
        "fds": ["seccompFd"],
        "pid": pid,
        "metadata": seccomp.listener_metadata,
        "state": state,
    })
    .to_string();
    let mut agent = UnixStream::connect(&seccomp.listener_path)
        .map_err(|e| fail(&format!("{:?}: {e}", seccomp.listener_path)))?;
    let sent = sendmsg::<()>(
        agent.as_raw_fd(),
        &[std::io::IoSlice::new(message.as_bytes())],
        &[ControlMessage::ScmRights(&[listener.as_raw_fd()])],
        MsgFlags::MSG_NOSIGNAL,
        None,
    )
    .map_err(|e| fail(&e))?;
    agent.write_all(&message.as_bytes()[sent..])?;
    Ok(())
}

fn pidfd_open(pid: i32) -> Result<OwnedFd> {
    // SAFETY: pidfd_open takes integers and returns a new descriptor.
    unsafe {
        let fd = libc::syscall(libc::SYS_pidfd_open, pid, 0);
        Ok(OwnedFd::from_raw_fd(Errno::result(fd)? as i32))
    }
}

/// Keep other processes, possibly in a shared PID namespace, away from this
/// one's memory and descriptors until it execs the workload.
fn hide_from_ptrace() -> Result<()> {
    // SAFETY: integer arguments only.
    Errno::result(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) })?;
    Ok(())
}

fn loopback_up() -> Result<()> {
    let socket = nix::sys::socket::socket(
        AddressFamily::Inet,
        SockType::Datagram,
        SockFlag::SOCK_CLOEXEC,
        None,
    )?;
    // SAFETY: zero is a valid ifreq; both requests use this one interface.
    unsafe {
        let mut request: libc::ifreq = std::mem::zeroed();
        request.ifr_name[0] = b'l' as libc::c_char;
        request.ifr_name[1] = b'o' as libc::c_char;
        Errno::result(libc::ioctl(
            socket.as_raw_fd(),
            libc::SIOCGIFFLAGS as _,
            &mut request,
        ))?;
        request.ifr_ifru.ifru_flags |= libc::IFF_UP as libc::c_short;
        Errno::result(libc::ioctl(
            socket.as_raw_fd(),
            libc::SIOCSIFFLAGS as _,
            &request,
        ))?;
    }
    Ok(())
}

pub struct CreateOptions<'a> {
    pub root: &'a Path,
    pub id: &'a str,
    pub bundle: &'a Path,
    pub pid_file: Option<&'a Path>,
    pub console_socket: Option<&'a Path>,
    pub systemd_cgroup: bool,
    pub new_keyring: bool,
    pub hardened: bool,
}

pub fn connect_console(process: &Process, socket: Option<&Path>) -> Result<Option<UnixStream>> {
    match (process.terminal, socket) {
        (false, None) => Ok(None),
        (true, Some(path)) => UnixStream::connect(path)
            .map(Some)
            .map_err(|e| exec_err(format!("console socket {path:?}: {e}"))),
        (true, None) => Err(exec_err("a terminal needs --console-socket")),
        (false, Some(_)) => Err(exec_err("--console-socket needs process.terminal")),
    }
}

pub fn write_pid_file(path: &Path, pid: i32) -> Result<()> {
    // Engines watch for the file, so it must never be seen empty.
    let name = path
        .file_name()
        .ok_or_else(|| exec_err(format!("invalid pid file {path:?}")))?;
    let temporary = path.with_file_name(format!(".{}", name.to_string_lossy()));
    fs::write(&temporary, pid.to_string())
        .and_then(|()| fs::rename(&temporary, path))
        .map_err(|e| exec_err(format!("pid file {path:?}: {e}")))
}

pub fn bundle(path: &Path) -> Result<PathBuf> {
    fs::canonicalize(path).map_err(|e| NucleusError::ConfigError(format!("bundle {path:?}: {e}")))
}

pub fn create(options: &CreateOptions) -> Result<()> {
    validate_id(options.id)?;
    let bundle = bundle(options.bundle)?;
    let spec = Spec::load(&bundle, options.hardened)?;
    let process = spec.process()?;
    mounts::check_sysctls(&spec)?;
    process::check_host_support(process, &spec.linux.mount_label)?;
    let seccomp = spec
        .linux
        .seccomp
        .as_ref()
        .map(Filter::compile)
        .transpose()?;

    let mut setup = Setup::new(options, &bundle, &spec)?;
    let result = setup.run(process, seccomp);
    if result.is_err() {
        setup.undo();
    }
    result
}

/// A container on its way into existence, and how to take it back.
pub struct Setup<'a> {
    options: &'a CreateOptions<'a>,
    pub bundle: &'a Path,
    pub spec: &'a Spec,
    pub dir: PathBuf,
    stage: Option<Pid>,
    pub init: Option<i32>,
    pub cgroup: Option<Cgroup>,
    pub rdt: Option<RdtClass>,
    /// Hooks have started, so `poststop` hooks owe their part.
    pub hooked: bool,
    /// The mount namespace for hooks, if the runtime has left it.
    pub host_mounts: Option<File>,
}

impl<'a> Setup<'a> {
    /// Claim the container's ID.
    pub fn new(options: &'a CreateOptions, bundle: &'a Path, spec: &'a Spec) -> Result<Self> {
        validate_id(options.id)?;
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(options.root)?;
        let dir = options.root.join(options.id);
        match DirBuilder::new().mode(0o700).create(&dir) {
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                return Err(NucleusError::ConfigError(format!(
                    "container with ID {} already exists",
                    options.id
                )))
            }
            result => result?,
        }
        Ok(Self {
            options,
            bundle,
            spec,
            dir,
            stage: None,
            init: None,
            cgroup: None,
            rdt: None,
            hooked: false,
            host_mounts: None,
        })
    }

    pub fn undo(&mut self) {
        // The stage first: until it is gone, init is its child and not ours.
        abandon(
            self.stage
                .take()
                .into_iter()
                .chain(self.init.map(Pid::from_raw)),
        );
        if let Some(cgroup) = &self.cgroup {
            cgroup.kill();
            if let Err(e) = cgroup.remove() {
                warn(&e.to_string());
            }
        }
        if let Some(rdt) = &self.rdt {
            rdt.remove();
        }
        if self.hooked {
            let state = hook_state(self.spec, self.options.id, self.bundle, "stopped", 0);
            run_poststop(self.host_mounts.as_ref(), self.spec, &state.to_string());
        }
        if let Err(e) = remove_state_dir(&self.dir) {
            warn(&format!("cannot remove {:?}: {e}", self.dir));
        }
    }

    fn run(&mut self, process: &Process, seccomp: Option<Filter>) -> Result<()> {
        let spec = self.spec;
        let console = connect_console(process, self.options.console_socket)?;
        let fifo_path = self.dir.join("exec.fifo");
        nix::unistd::mkfifo(&fifo_path, Mode::from_bits_truncate(0o600))?;
        // Read-write, so waiting for the first writer never reports a hangup.
        let fifo = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&fifo_path)?;

        let mut join = Vec::new();
        let mut new = CloneFlags::empty();
        for (kind, _, flag) in NAMESPACES {
            match spec.namespace(kind).map(|ns| ns.join_path()) {
                None => (),
                Some(None) => new |= *flag,
                Some(Some(path)) => {
                    let file = File::open(path).map_err(|e| {
                        NucleusError::NamespaceError(format!("{kind} namespace {path:?}: {e}"))
                    })?;
                    join.push((*flag, file));
                }
            }
        }

        // createContainer hooks run in init, which does not report them.
        self.hooked = !spec.hooks.create_container.is_empty();
        let sources = mounts::open_sources(spec, self.bundle, mapping_namespace)?;

        adopt_orphans()?;
        let (ours, theirs) = Channel::pair()?;
        let stage = spawn(&theirs, || {
            // Holding the runtime's end would hide its death from init.
            // SAFETY: the parent's copy of the descriptor is unaffected.
            unsafe { libc::close(ours.0.as_raw_fd()) };
            theirs.wait_continue()?;
            let init = InitContext {
                channel: &theirs,
                spec,
                process,
                bundle: self.bundle,
                id: self.options.id,
                new_keyring: self.options.new_keyring,
                sources: &sources,
            };
            enter_namespaces(&theirs, &join, new)?;
            if !spec.linux.time_offsets.is_empty() {
                // Fixed once the first process, init, enters the namespace.
                theirs.request(&Message::SetClocks)?;
            }
            // Read now: the mount below may need the path from the host.
            let cgroup = cgroup::of_process_self(new.contains(CloneFlags::CLONE_NEWCGROUP))?;
            if new.contains(CloneFlags::CLONE_NEWCGROUP) {
                unshare(CloneFlags::CLONE_NEWCGROUP)?;
            }
            let pid = spawn(&theirs, || init.run(seccomp, console, fifo, cgroup))?;
            theirs.send(&Message::Pid(pid.as_raw()))
        })?;
        self.stage = Some(stage);
        drop(theirs);
        drop(sources);

        self.cgroup = Some(Cgroup::create(
            &spec.linux.cgroups_path,
            self.options.id,
            self.options.systemd_cgroup,
            stage.as_raw(),
            spec.linux
                .resources
                .as_ref()
                .unwrap_or(&Resources::default()),
        )?);
        self.record_progress()?;
        if let Some(rdt) = &spec.linux.intel_rdt {
            self.rdt = Some(RdtClass::create(rdt, self.options.id, stage.as_raw())?);
        }
        if let Some(score) = process.oom_score_adj {
            set_oom_score(stage, score)?;
        }
        ours.send(&Message::Continue)?;

        let state =
            |pid| hook_state(spec, self.options.id, self.bundle, "creating", pid).to_string();
        loop {
            match ours.receive()? {
                Some(Message::MapIds) => {
                    write_id_maps(stage, &spec.linux.uid_mappings, &spec.linux.gid_mappings)?;
                    ours.send(&Message::Continue)?;
                }
                Some(Message::SetClocks) => {
                    write_clock_offsets(stage, spec)?;
                    ours.send(&Message::Continue)?;
                }
                Some(Message::Listener(fd)) => {
                    let pid = self.init.unwrap_or_default();
                    forward_listener(spec.linux.seccomp.as_ref(), pid, fd, &state(pid))?;
                    ours.send(&Message::Continue)?;
                }
                Some(Message::Pid(pid)) => {
                    self.init = Some(pid);
                    self.record_progress()?;
                    process::set_rlimits(pid, process)?;
                    waitpid(stage, None)?;
                    self.stage = None;
                    if !spec.linux.net_devices.is_empty() {
                        let namespace = File::open(format!("/proc/{pid}/ns/net"))?;
                        for (name, device) in &spec.linux.net_devices {
                            let new = Some(&device.name).filter(|n| !n.is_empty());
                            netlink::give_link(name, new.unwrap_or(name), &namespace)?;
                        }
                    }
                    ours.send(&Message::Continue)?;
                }
                Some(Message::RunHooks) => {
                    let pid = self.init.unwrap_or_default();
                    let state = state(pid);
                    self.hooked = true;
                    for hook in spec.hooks.prestart.iter().chain(&spec.hooks.create_runtime) {
                        run_hook(hook, &state)?;
                    }
                    ours.send(&Message::Continue)?;
                }
                Some(Message::Ready) => break,
                Some(Message::Failed(e)) => return Err(NucleusError::ContainerSetup(e)),
                Some(Message::Continue) | None => {
                    return Err(exec_err("container init died during setup"))
                }
            }
        }

        let pid = self
            .init
            .ok_or_else(|| exec_err("container setup reported no init process"))?;
        self.record(pid)?;
        if let Some(path) = self.options.pid_file {
            write_pid_file(path, pid)?;
        }
        Ok(())
    }

    /// Write down what exists so far, for `delete --force` to find.
    pub fn record_progress(&self) -> Result<()> {
        let pids = self.stage.map(Pid::as_raw).into_iter().chain(self.init);
        let left = Unfinished {
            cgroup: self.cgroup.clone(),
            rdt: self.rdt.clone(),
            processes: pids
                .filter_map(|pid| Some((pid, process_stat(pid)?.1)))
                .collect(),
        };
        let temporary = self.dir.join(".creating.json");
        fs::write(&temporary, serde_json::to_vec(&left)?)?;
        Ok(fs::rename(&temporary, self.dir.join(UNFINISHED))?)
    }

    /// Write down the container, which exists from then on.
    pub fn record(&self, pid: i32) -> Result<()> {
        let (_, start_ticks) =
            process_stat(pid).ok_or_else(|| exec_err("container init died during setup"))?;
        let record = Record {
            id: self.options.id.into(),
            pid,
            start_ticks,
            bundle: self.bundle.into(),
            created: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            cgroup: self
                .cgroup
                .clone()
                .ok_or_else(|| exec_err("container has no cgroup record"))?,
            rdt: self.rdt.clone(),
            spec: self.spec.clone(),
        };
        record.save(&self.dir)?;
        let _ = fs::remove_file(self.dir.join(UNFINISHED));
        Ok(())
    }
}

fn set_oom_score(pid: Pid, score: i32) -> Result<()> {
    match fs::write(format!("/proc/{pid}/oom_score_adj"), score.to_string()) {
        // Lowering it takes host privileges rootless engines do not have.
        Err(e)
            if e.kind() == ErrorKind::PermissionDenied
                && crate::isolation::in_nontrivial_userns() =>
        {
            warn(&format!("cannot set oom_score_adj {score}: {e}"));
            Ok(())
        }
        result => result.map_err(|e| exec_err(format!("oom_score_adj {score}: {e}"))),
    }
}

fn enter_namespaces(channel: &Channel, join: &[(CloneFlags, File)], new: CloneFlags) -> Result<()> {
    let namespace = |what: &str, e: Errno| NucleusError::NamespaceError(format!("{what}: {e}"));
    let user = CloneFlags::CLONE_NEWUSER;
    for (flag, file) in join {
        setns(file, *flag).map_err(|e| namespace(&format!("join {flag:?}"), e))?;
        if *flag == user {
            become_namespace_root()?;
        }
    }
    if new.contains(user) {
        unshare(user).map_err(|e| namespace("new user namespace", e))?;
        channel.request(&Message::MapIds)?;
        become_namespace_root()?;
    }
    // The cgroup namespace is entered by the caller, after its path is read.
    let rest = new - user - CloneFlags::CLONE_NEWCGROUP;
    unshare(rest).map_err(|e| namespace(&format!("new namespaces {rest:?}"), e))
}

struct InitContext<'a> {
    channel: &'a Channel,
    spec: &'a Spec,
    process: &'a Process,
    bundle: &'a Path,
    id: &'a str,
    new_keyring: bool,
    sources: &'a mounts::Sources,
}

impl InitContext<'_> {
    fn run(
        self,
        seccomp: Option<Filter>,
        console: Option<UnixStream>,
        mut fifo: File,
        cgroup: Option<PathBuf>,
    ) -> Result<()> {
        let spec = self.spec;
        hide_from_ptrace()?;
        process::reset_signals()?;
        nix::unistd::setsid()?;
        // The runtime applies resource limits before anything depends on them.
        self.channel.wait_continue()?;
        if self.new_keyring {
            new_session_keyring(self.process)?;
        }
        if spec.creates_namespace("network") {
            loopback_up()?;
        }
        if !spec.hostname.is_empty() {
            nix::unistd::sethostname(&spec.hostname)?;
        }
        if !spec.domainname.is_empty() {
            let name = spec.domainname.as_bytes();
            // SAFETY: the pointer and length describe one live buffer.
            Errno::result(unsafe { libc::setdomainname(name.as_ptr().cast(), name.len()) })?;
        }

        let prepared = Prepared::new(self.process, spec, seccomp)?;
        let (root, placed) = mounts::prepare(spec, self.bundle, cgroup.as_deref(), self.sources)?;
        if !spec.hooks.prestart.is_empty() || !spec.hooks.create_runtime.is_empty() {
            self.channel.request(&Message::RunHooks)?;
        }
        let pid = std::process::id() as i32;
        let state = |status| hook_state(spec, self.id, self.bundle, status, pid).to_string();
        for hook in &spec.hooks.create_container {
            run_hook(hook, &state("creating"))?;
        }
        // The container's own /proc takes the place of this one.
        let own_proc = File::open("/proc/thread-self")?;
        mounts::enter(&root)?;
        drop(root);
        if let Some(console) = console {
            let slave = process::setup_terminal(self.process, console)?;
            mounts::bind_console(&slave)?;
        }
        mounts::finish(spec)?;
        let table = || -> Result<MountTable> {
            let file = nix::fcntl::openat(
                &own_proc,
                "mountinfo",
                nix::fcntl::OFlag::O_RDONLY | nix::fcntl::OFlag::O_CLOEXEC,
                Mode::empty(),
            )?;
            let mut data = Vec::new();
            File::from(file).read_to_end(&mut data)?;
            MountTable::parse(&data)
        };
        let mounts = if spec.hardening.is_some() {
            mounts::seal(spec, &table()?, &placed)?;
            table()?
        } else {
            MountTable::default()
        };
        drop(own_proc);
        process::reopen_null_stdio()?;

        let listen = |fd: OwnedFd| self.channel.request(&Message::Listener(fd.as_raw_fd()));
        prepared.exec(self.process, spec, &mounts, listen, || {
            self.channel.send(&Message::Ready)?;
            // `start` writes one byte. Until then the container is `created`.
            fifo.read_exact(&mut [0])?;
            for hook in &spec.hooks.start_container {
                run_hook(hook, &state("created"))?;
            }
            Ok(())
        })
    }
}

/// Keep keys of the engine's session out of the container.
fn new_session_keyring(process: &Process) -> Result<()> {
    let label = process::label_new_keyrings(process)?;
    // SAFETY: a null name requests an anonymous keyring.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            libc::KEYCTL_JOIN_SESSION_KEYRING,
            std::ptr::null::<libc::c_char>(),
        )
    };
    let result = Errno::result(rc);
    if let Some(mut label) = label {
        // Writing nothing resets it, which takes a write of a terminator.
        label.write_all(&[0])?;
    }
    match result {
        // No keyrings in this kernel, or an outer seccomp policy forbids them.
        Ok(_) | Err(Errno::ENOSYS | Errno::EPERM) => Ok(()),
        Err(e) => Err(exec_err(format!("session keyring: {e}"))),
    }
}

/// The exit code of a child, as a shell reports it.
pub fn wait_exit(pid: i32) -> Result<i32> {
    loop {
        match waitpid(Pid::from_raw(pid), None) {
            Ok(WaitStatus::Exited(_, code)) => return Ok(code),
            Ok(WaitStatus::Signaled(_, signal, _)) => return Ok(128 + signal as i32),
            Ok(_) | Err(Errno::EINTR) => (),
            Err(e) => return Err(e.into()),
        }
    }
}

pub struct ExecOptions<'a> {
    pub pid_file: Option<&'a Path>,
    pub console_socket: Option<&'a Path>,
    pub detach: bool,
    pub new_keyring: bool,
    pub hardened: bool,
}

impl Container {
    /// Run another process in the container. Returns its exit code, or 0 as
    /// soon as it runs when detached.
    pub fn exec(&self, process: &Process, options: &ExecOptions) -> Result<i32> {
        process.validate()?;
        let mut process = process.clone();
        if self.record.spec.hardening.is_some() {
            // `docker exec --privileged` asks for more than the container has.
            Hardening::restrict_process(&mut process);
        } else if options.hardened {
            return Err(NucleusError::ConfigError(format!(
                "--hardened, but container {} was created without it; create it again",
                self.record.id
            )));
        }
        let process = &process;
        process::check_host_support(process, "")?;
        self.require(&[Status::Created, Status::Running])?;
        let spec = &self.record.spec;
        let seccomp = spec
            .linux
            .seccomp
            .as_ref()
            .map(Filter::compile)
            .transpose()?;
        let console = connect_console(process, options.console_socket)?;
        let init = self.record.pid;
        let pidfd = pidfd_open(init)?;
        let mut join = CloneFlags::empty();
        for (_, file, flag) in NAMESPACES {
            let inode = |pid: &str| fs::metadata(format!("/proc/{pid}/ns/{file}")).map(|m| m.ino());
            // Joining one's own user namespace is an error, not a no-op.
            if inode(&init.to_string())? != inode("self")? {
                join |= *flag;
            }
        }
        // Read from outside, where the container has no say in it.
        let mounts = match spec.hardening {
            Some(_) => MountTable::parse(&fs::read(format!("/proc/{init}/mountinfo"))?)?,
            None => MountTable::default(),
        };
        // Only after pinning init and reading its namespaces is this check
        // proof that they are the container's.
        self.require(&[Status::Created, Status::Running])?;

        adopt_orphans()?;
        let (ours, theirs) = Channel::pair()?;
        let stage = spawn(&theirs, || {
            // SAFETY: the parent's copy of the descriptor is unaffected.
            unsafe { libc::close(ours.0.as_raw_fd()) };
            theirs.wait_continue()?;
            // Before entering: the container can inspect us from then on.
            hide_from_ptrace()?;
            setns(&pidfd, join)
                .map_err(|e| NucleusError::NamespaceError(format!("join container: {e}")))?;
            if join.contains(CloneFlags::CLONE_NEWUSER) {
                become_namespace_root()?;
                hide_from_ptrace()?;
            }
            let pid = spawn(&theirs, || {
                process::reset_signals()?;
                nix::unistd::setsid()?;
                theirs.wait_continue()?;
                if options.new_keyring {
                    new_session_keyring(process)?;
                }
                if let Some(console) = console {
                    process::setup_terminal(process, console)?;
                }
                let prepared = Prepared::new(process, spec, seccomp)?;
                let listen = |fd: OwnedFd| theirs.request(&Message::Listener(fd.as_raw_fd()));
                prepared.exec(process, spec, &mounts, listen, || {
                    theirs.send(&Message::Ready)
                })
            })?;
            theirs.send(&Message::Pid(pid.as_raw()))
        })?;
        drop(theirs);

        let mut child = None;
        let mut serve = || -> Result<()> {
            let default = spec.process()?.exec_cpu_affinity.as_ref();
            let affinity = process.exec_cpu_affinity.as_ref().or(default);
            let affinity = affinity.cloned().unwrap_or_default();
            placement::set_affinity(stage.as_raw(), &affinity.initial)?;
            self.join_cgroup(stage)?;
            placement::set_affinity(stage.as_raw(), &affinity.last)?;
            if let Some(rdt) = &self.record.rdt {
                rdt.add(stage.as_raw())?;
            }
            if let Some(score) = process.oom_score_adj {
                set_oom_score(stage, score)?;
            }
            ours.send(&Message::Continue)?;
            let mut ready = false;
            loop {
                match ours.receive()? {
                    Some(Message::Pid(pid)) => {
                        child = Some(pid);
                        process::set_rlimits(pid, process)?;
                        ours.send(&Message::Continue)?;
                    }
                    Some(Message::Listener(fd)) => {
                        let pid = child.unwrap_or_default();
                        let state = self.state().to_string();
                        forward_listener(spec.linux.seccomp.as_ref(), pid, fd, &state)?;
                        ours.send(&Message::Continue)?;
                    }
                    Some(Message::Ready) => ready = true,
                    Some(Message::Failed(e)) => return Err(NucleusError::ContainerSetup(e)),
                    // A successful execve closes the last descriptor.
                    None if ready => return Ok(()),
                    _ => return Err(exec_err("exec process died during setup")),
                }
            }
        };
        if let Err(e) = serve() {
            abandon([stage].into_iter().chain(child.map(Pid::from_raw)));
            return Err(e);
        }
        waitpid(stage, None)?;
        let pid = child.ok_or_else(|| exec_err("exec reported no process"))?;
        if let Some(path) = options.pid_file {
            if let Err(e) = write_pid_file(path, pid) {
                // The engine takes this for a process that never started.
                abandon([Pid::from_raw(pid)]);
                return Err(e);
            }
        }
        if options.detach {
            return Ok(0);
        }
        wait_exit(pid)
    }

    fn join_cgroup(&self, pid: Pid) -> Result<()> {
        self.record.cgroup.add_process(pid.as_raw()).or_else(|e| {
            // An init that manages cgroups moves itself into a child cgroup,
            // after which the kernel refuses processes in the parent.
            let current = cgroup::of_process(self.record.pid)?;
            let inside = self.record.cgroup.path.as_ref();
            if !inside.is_some_and(|path| current.starts_with(path)) {
                return Err(e);
            }
            fs::write(current.join("cgroup.procs"), pid.to_string()).map_err(Into::into)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_cannot_name_other_directories() {
        for id in ["", ".", "..", "a/b", "../x", "a b", "a\0"] {
            assert!(validate_id(id).is_err(), "{id:?}");
        }
        validate_id("f84c0f79409d_1.a+b-c").unwrap();
    }

    #[test]
    fn channel_keeps_messages_apart_and_reports_a_dead_peer() {
        let (a, b) = Channel::pair().unwrap();
        a.send(&Message::Pid(42)).unwrap();
        a.send(&Message::Failed("mount: no".into())).unwrap();
        assert_eq!(b.receive().unwrap(), Some(Message::Pid(42)));
        assert_eq!(
            b.receive().unwrap(),
            Some(Message::Failed("mount: no".into()))
        );
        drop(a);
        assert_eq!(b.receive().unwrap(), None);
    }

    #[test]
    fn state_removal_never_descends() {
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("id");
        fs::create_dir_all(state.join("criu-root/etc")).unwrap();
        fs::write(state.join("criu-root/etc/passwd"), "x").unwrap();
        fs::write(state.join("state.json"), "{}").unwrap();
        assert!(remove_state_dir(&state).is_err());
        assert!(state.join("criu-root/etc/passwd").exists());
        fs::remove_dir_all(state.join("criu-root/etc")).unwrap();
        remove_state_dir(&state).unwrap();
        remove_state_dir(&state).unwrap();
    }

    #[test]
    fn process_identity_survives_odd_command_names() {
        let (state, ticks) = process_stat(std::process::id() as i32).unwrap();
        assert!(!matches!(state, 'Z' | 'X'));
        assert!(ticks > 0);
        assert!(process_stat(i32::MAX).is_none());
    }
}
