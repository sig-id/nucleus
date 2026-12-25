//! `checkpoint` and `restore`: saving a container's processes with CRIU and
//! bringing them back, possibly in a container created anew from the image.
//!
//! CRIU saves what belongs to the container. What the engine provides, such as
//! volumes, stdio and namespaces it owns, is declared external by name when
//! saving and supplied again under that name when restoring.

use super::cgroup::{self, Cgroup};
use super::container::{
    self, connect_console, hook_state, run_hook_in, spawn, wait_exit, write_pid_file, Channel,
    Container, CreateOptions, Setup, Status,
};
use super::criu::{Message, Request, Service};
use super::spec::{relative_destination, Mount, Resources, Spec};
use super::{mounts, process, warn};
use crate::error::{NucleusError, Result};
use nix::sched::{unshare, CloneFlags};
use nix::sys::wait::{waitpid, WaitStatus};
use std::fs::{self, DirBuilder, File};
use std::io::ErrorKind;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

/// Where the stdio of a saved init pointed, in the format runc uses.
const DESCRIPTORS: &str = "descriptors.json";

/// Where, below the state directory, CRIU finds the rootfs.
const ROOT_MOUNT: &str = "criu-root";

fn err(message: impl Into<String>) -> NucleusError {
    NucleusError::CheckpointError(message.into())
}

/// Options of both commands, named like CRIU's own.
#[derive(clap::Args, Debug)]
pub struct CriuArgs {
    /// Directory of the checkpoint
    #[arg(long)]
    pub image_path: PathBuf,
    /// Directory for CRIU's log [default: the checkpoint's]
    #[arg(long)]
    pub work_path: Option<PathBuf>,
    /// Include established TCP connections
    #[arg(long)]
    pub tcp_established: bool,
    /// Allow unix sockets connected to processes outside
    #[arg(long)]
    pub ext_unix_sk: bool,
    /// Allow a session or terminal from outside
    #[arg(long)]
    pub shell_job: bool,
    #[arg(long)]
    pub file_locks: bool,
    #[arg(long, default_value = "", value_parser = ["", "soft", "full", "strict", "ignore"])]
    pub manage_cgroups_mode: String,
    /// Leave the content of a namespace to the engine. Always so for
    /// `network`, the only supported value
    #[arg(long, value_parser = ["network"])]
    pub empty_ns: Vec<String>,
    /// Deduplicate memory images
    #[arg(long)]
    pub auto_dedup: bool,
}

fn open_dir(path: &Path) -> Result<File> {
    match DirBuilder::new().mode(0o700).create(path) {
        Err(e) if e.kind() != ErrorKind::AlreadyExists => {
            return Err(err(format!("cannot create {path:?}: {e}")))
        }
        _ => (),
    }
    File::open(path).map_err(|e| err(format!("{path:?}: {e}")))
}

/// Open directories and the options both requests share. CRIU reaches the
/// directories through our descriptors, so they must outlive the request.
struct Session {
    options: Message,
    log: PathBuf,
    _directories: Vec<File>,
}

impl Session {
    fn new(args: &CriuArgs, log: &str, spec: &Spec) -> Result<Self> {
        let images = open_dir(&args.image_path)?;
        let mut options = Message::default();
        options
            .number(1, images.as_raw_fd().into())
            .flag(4, args.ext_unix_sk)
            .flag(5, args.tcp_established)
            .flag(7, args.shell_job)
            .flag(8, args.file_locks)
            .number(9, 4)
            .text(10, log)
            .flag(12, true)
            .flag(16, args.auto_dedup)
            .flag(24, true)
            .number(
                34,
                match args.manage_cgroups_mode.as_str() {
                    "ignore" => 0,
                    "soft" => 3,
                    "full" => 4,
                    "strict" => 5,
                    _ => 6,
                },
            )
            .flag(50, true)
            // Devices, addresses and firewall rules are the engine's to set
            // up again, whether or not it says so with --empty-ns.
            .number(38, libc::CLONE_NEWNET.into());
        // The file through which administrators configure CRIU for runc.
        match spec.annotations.get("org.criu.config").map(String::as_str) {
            Some("") => (),
            Some(file) => drop(options.text(51, file)),
            None => drop(options.text(51, "/etc/criu/runc.conf")),
        }
        let mut directories = vec![images];
        let mut log_dir = &args.image_path;
        if let Some(path) = &args.work_path {
            let work = open_dir(path)?;
            options.number(17, work.as_raw_fd().into());
            directories.push(work);
            log_dir = path;
        }
        Ok(Self {
            options,
            log: log_dir.join(log),
            _directories: directories,
        })
    }

    /// CRIU's replies carry an error number at most. Its log has the reason.
    fn explain(&self, error: NucleusError) -> NucleusError {
        let log = fs::read(&self.log).unwrap_or_default();
        let log = String::from_utf8_lossy(&log);
        let reasons: Vec<&str> = log
            .lines()
            .filter(|l| l.contains("Error"))
            .take(4)
            .collect();
        if reasons.is_empty() {
            return error;
        }
        let NucleusError::CheckpointError(error) = error else {
            return error;
        };
        err(format!("{error}; {:?}: {}", self.log, reasons.join("; ")))
    }
}

fn is_bind(mount: &Mount) -> bool {
    mount.kind == "bind" || mount.options.iter().any(|o| o == "bind" || o == "rbind")
}

/// Names under which CRIU knows namespaces the container joined.
const EXTERNAL_NAMESPACES: &[(&str, &str, &str)] = &[
    ("network", "net", "extRootNetNS"),
    ("pid", "pid", "extRootPidNS"),
];

/// Host paths mounted into the container besides those in `mounts`: device
/// nodes that a user namespace makes us bind.
fn device_paths(spec: &Spec) -> impl Iterator<Item = &str> {
    spec.linux.devices.iter().map(|d| d.path.as_str())
}

pub struct CheckpointOptions<'a> {
    pub criu: &'a CriuArgs,
    pub leave_running: bool,
    pub pre_dump: bool,
    pub parent_path: Option<&'a Path>,
    pub link_remap: bool,
    pub tcp_skip_in_flight: bool,
}

/// CRIU does not save Landlock rules, so the restored container would run
/// without them.
fn refuse_hardened(spec: &Spec) -> Result<()> {
    if spec.hardening.is_some() {
        return Err(err(
            "hardened containers cannot be checkpointed or restored",
        ));
    }
    Ok(())
}

pub fn checkpoint(container: &Container, wanted: &CheckpointOptions) -> Result<()> {
    let lock = container.lock()?;
    container.require(&[Status::Running, Status::Paused])?;
    let spec = &container.record.spec;
    refuse_hardened(spec)?;
    let pid = container.record.pid;
    let mut session = Session::new(wanted.criu, "dump.log", spec)?;
    let options = &mut session.options;
    options
        .number(2, pid.into())
        .flag(3, wanted.leave_running)
        .text(13, &container.rootfs()?.to_string_lossy())
        .flag(18, wanted.link_remap)
        .flag(46, wanted.tcp_skip_in_flight);
    if let Some(parent) = wanted.parent_path {
        if parent.is_absolute() {
            return Err(err("--parent-path must be relative to --image-path"));
        }
        options.text(14, &parent.to_string_lossy()).flag(15, true);
    } else if wanted.pre_dump {
        options.flag(15, true);
    }
    if let Some(path) = &container.record.cgroup.path {
        options.text(44, &path.to_string_lossy());
    }
    for (kind, file, key) in EXTERNAL_NAMESPACES {
        if spec
            .namespace(kind)
            .is_some_and(|ns| ns.join_path().is_some())
        {
            let inode = fs::metadata(format!("/proc/{pid}/ns/{file}"))?.ino();
            options.text(37, &format!("{file}[{inode}]:{key}"));
        }
    }
    if !wanted.pre_dump {
        // Keyed by the mountpoint, wherever symlinks of the image put it, and
        // named by the path the configuration uses.
        let root = File::open(format!("/proc/{pid}/root"))?.into();
        let binds = spec.mounts.iter().filter(|m| is_bind(m));
        let destinations = binds.map(|m| m.destination.as_str());
        for path in destinations.chain(device_paths(spec)) {
            if let Some((at, _)) = mounts::locate(&root, path)? {
                options.pair(23, &at.to_string_lossy(), path);
            }
        }
        // Files are masked with /dev/null, directories with their own tmpfs.
        for path in &spec.linux.masked_paths {
            if let Some((at, false)) = mounts::locate(&root, path)? {
                options.pair(23, &at.to_string_lossy(), "/dev/null");
            }
        }
        let descriptors: Vec<String> = (0..3)
            .map(|fd| {
                let target = fs::read_link(format!("/proc/{pid}/fd/{fd}"));
                target.map_or_else(|_| String::new(), |t| t.to_string_lossy().into())
            })
            .collect();
        let file = wanted.criu.image_path.join(DESCRIPTORS);
        fs::write(file, serde_json::to_vec(&descriptors)?)?;
    }

    let request = if wanted.pre_dump {
        Request::PreDump
    } else {
        Request::Dump
    };
    Service::start(&[])?
        .run(request, &session.options, |_| Ok(()))
        .map_err(|e| session.explain(e))?;
    drop(lock);
    if !wanted.leave_running && !wanted.pre_dump {
        container.delete(true)?;
    }
    Ok(())
}

pub struct RestoreOptions<'a> {
    pub criu: &'a CriuArgs,
    pub create: CreateOptions<'a>,
    pub detach: bool,
    pub lsm_profile: Option<&'a str>,
    pub lsm_mount_context: Option<&'a str>,
}

/// Returns the exit code of the container's init, or 0 when detached.
pub fn restore(wanted: &RestoreOptions) -> Result<i32> {
    let bundle = container::bundle(wanted.create.bundle)?;
    let spec = Spec::load(&bundle, wanted.create.hardened)?;
    refuse_hardened(&spec)?;
    mounts::check_sysctls(&spec)?;
    process::check_host_support(spec.process()?, &spec.linux.mount_label)?;
    let mut setup = Setup::new(&wanted.create, &bundle, &spec)?;
    let result = run_restore(&mut setup, wanted);
    if result.is_err() {
        // Before anything is cleaned up: this is the container's own rootfs.
        let _ = mounts::detach(&setup.dir.join(ROOT_MOUNT));
    }
    let pid = match result {
        Ok(pid) => pid,
        Err(e) => {
            setup.undo();
            return Err(e);
        }
    };
    if wanted.detach {
        return Ok(0);
    }
    wait_exit(pid)
}

fn run_restore(setup: &mut Setup, wanted: &RestoreOptions) -> Result<i32> {
    let spec = setup.spec;
    let process = spec.process()?;
    let console = connect_console(process, wanted.create.console_socket)?;

    // CRIU wants the root to be a mount whose parent nothing is mounted over.
    // Preparations stay in a mount namespace that vanishes with us.
    prepare_mountpoints(setup.bundle, spec)?;
    // Hooks belong to the host and may mount things there.
    setup.host_mounts = Some(File::open("/proc/self/ns/mnt")?);
    unshare(CloneFlags::CLONE_NEWNS)?;
    // Only now: CRIU mounts below these directories, which the kernel refuses
    // through descriptors that belong to another mount namespace.
    let mut session = Session::new(wanted.criu, "restore.log", spec)?;
    let root = setup.dir.join(ROOT_MOUNT);
    fs::create_dir(&root)?;
    mounts::bind_private(&mounts::rootfs(spec, setup.bundle)?, &root)?;

    let options = &mut session.options;
    options
        .flag(6, true)
        .text(13, &fs::canonicalize(&root)?.to_string_lossy())
        .flag(26, true);
    if let Some(profile) = wanted.lsm_profile {
        options.text(53, profile);
    }
    if let Some(context) = wanted.lsm_mount_context {
        options.text(63, context);
    }
    let mut extra: Vec<OwnedFd> = Vec::new();
    for ns in &spec.linux.namespaces {
        let Some(path) = ns.join_path() else { continue };
        let external = EXTERNAL_NAMESPACES
            .iter()
            .find(|(kind, ..)| *kind == ns.kind);
        if let Some((_, _, key)) = external {
            let file = File::open(path)
                .map_err(|e| err(format!("{} namespace {path:?}: {e}", ns.kind)))?;
            options.inherited(key, 4 + extra.len() as i32);
            extra.push(file.into());
        } else if matches!(ns.kind.as_str(), "ipc" | "uts" | "user") {
            options.pair(39, &ns.kind, &path.to_string_lossy());
        } else {
            return Err(err(format!("cannot restore into a {} namespace", ns.kind)));
        }
    }
    for mount in spec.mounts.iter().filter(|m| is_bind(m)) {
        let source = setup.bundle.join(&mount.source);
        options.pair(23, &mount.destination, &source.to_string_lossy());
    }
    if !spec.linux.masked_paths.is_empty() {
        options.pair(23, "/dev/null", "/dev/null");
    }
    for path in device_paths(spec) {
        options.pair(23, path, path);
    }
    let descriptors = fs::read(wanted.criu.image_path.join(DESCRIPTORS))
        .map_err(|e| err(format!("incomplete checkpoint: {DESCRIPTORS}: {e}")))?;
    let descriptors: Vec<String> = serde_json::from_slice(&descriptors)?;
    for (fd, target) in descriptors.iter().take(3).enumerate() {
        if target.starts_with("pipe:") {
            options.inherited(target, fd as i32);
        }
    }

    let service = Service::start(&extra)?;
    let cgroup = Cgroup::create(
        &spec.linux.cgroups_path,
        wanted.create.id,
        wanted.create.systemd_cgroup,
        service.pid(),
        spec.linux
            .resources
            .as_ref()
            .unwrap_or(&Resources::default()),
    )?;
    setup.cgroup = Some(cgroup);
    if let Some(rdt) = &spec.linux.intel_rdt {
        // Before CRIU forks the container's processes, which then follow.
        let class = super::placement::RdtClass::create(rdt, wanted.create.id, service.pid())?;
        setup.rdt = Some(class);
    }
    setup.record_progress()?;
    // Restored processes start in the new cgroup, wherever the old one was.
    let member = cgroup::of_process(service.pid())?;
    let below = Path::new("/").join(member.strip_prefix(cgroup::ROOT).unwrap_or(&member));
    let mut cgroup_root = Message::default();
    cgroup_root.text(1, "").text(2, &below.to_string_lossy());
    options.message(25, &cgroup_root);

    let host_mounts = setup.host_mounts.take();
    let mut restored = None;
    let mut hooked = false;
    let result = service.run(Request::Restore, &session.options, |event| {
        match event.name {
            "setup-namespaces" => {
                let state = hook_state(spec, wanted.create.id, setup.bundle, "creating", event.pid);
                let state = state.to_string();
                hooked = true;
                for hook in spec.hooks.prestart.iter().chain(&spec.hooks.create_runtime) {
                    run_hook_in(host_mounts.as_ref(), hook, &state)?;
                }
            }
            "orphan-pts-master" => {
                let (Some(master), Some(console)) = (&event.fd, &console) else {
                    return Err(err("a container with a terminal needs --console-socket"));
                };
                process::send_terminal(console, master)?;
            }
            "post-restore" => restored = Some(event.pid),
            _ => (),
        }
        Ok(())
    });
    setup.init = restored;
    setup.hooked = hooked;
    setup.host_mounts = host_mounts;
    let pid = result.map_err(|e| session.explain(e))?;
    setup.init = Some(pid);
    mounts::detach(&root)?;
    if let Err(e) = fs::remove_dir(&root) {
        warn(&format!("cannot remove {root:?}: {e}"));
    }
    setup.record(pid)?;
    if let Some(path) = wanted.create.pid_file {
        write_pid_file(path, pid)?;
    }
    Ok(pid)
}

/// Create missing mountpoints in the rootfs, as `create` does on its way. A
/// volume may hold the mountpoints of others, so binds are made meanwhile, in
/// a process whose mounts nobody else sees.
fn prepare_mountpoints(bundle: &Path, spec: &Spec) -> Result<()> {
    let (ours, theirs) = Channel::pair()?;
    let child = spawn(&theirs, || {
        unshare(CloneFlags::CLONE_NEWNS)?;
        mounts::mountpoints(spec, bundle)
    })?;
    drop(theirs);
    let status = waitpid(child, None)?;
    match ours.receive()? {
        Some(container::Message::Failed(e)) => Err(NucleusError::ContainerSetup(e)),
        _ if status == WaitStatus::Exited(child, 0) => Ok(()),
        _ => Err(err("preparing the root filesystem failed")),
    }
}

/// CRIU restores the contents of in-memory filesystems, mountpoints included.
pub fn on_tmpfs(spec: &Spec, destination: &Path) -> bool {
    spec.mounts.iter().any(|m| {
        m.kind == "tmpfs"
            && relative_destination(&m.destination)
                .is_ok_and(|d| d != destination && destination.starts_with(d))
    })
}
