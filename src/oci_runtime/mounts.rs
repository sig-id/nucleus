//! Builds the container's filesystem from the engine's mount list.
//!
//! Runs in the container's fresh mount namespace while the host is still
//! reachable, on a rootfs whose contents are untrusted. Every path below it is
//! resolved by the kernel with `RESOLVE_IN_ROOT` and then used through the
//! resulting descriptor, so image symlinks cannot redirect a mount to the host.

use super::mount_table::MountTable;
use super::spec::{relative_destination, unsupported, Device, IdMap, Mount, Spec};
use crate::error::{NucleusError, Result};
use nix::errno::Errno;
use nix::fcntl::{open, openat, readlinkat, OFlag};
use nix::mount::{mount, umount2, MntFlags, MsFlags};
use nix::sys::stat::{fstat, makedev, mkdirat, mknodat, umask, Mode, SFlag};
use nix::unistd::{fchdir, fchownat, pivot_root, symlinkat, unlinkat, Gid, Uid, UnlinkatFlags};
use std::ffi::{CString, OsString};
use std::fs;
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

fn fail(what: impl std::fmt::Display, e: impl std::fmt::Display) -> NucleusError {
    NucleusError::FilesystemError(format!("{what}: {e}"))
}

fn fd_path(fd: &OwnedFd) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}

/// Open `path` as the container would, with symlinks confined to `root`.
fn open_in_root(root: &OwnedFd, path: &Path, extra_resolve: u64) -> nix::Result<OwnedFd> {
    if path.as_os_str().is_empty() {
        return openat(root, ".", OFlag::O_PATH | OFlag::O_CLOEXEC, Mode::empty());
    }
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| Errno::EINVAL)?;
    // SAFETY: zero is valid for every open_how field.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_IN_ROOT | libc::RESOLVE_NO_MAGICLINKS | extra_resolve;
    loop {
        // SAFETY: the path is terminated and how is initialized for its size.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                root.as_raw_fd(),
                c_path.as_ptr(),
                &how,
                std::mem::size_of_val(&how),
            )
        };
        match Errno::result(fd) {
            // SAFETY: a successful openat2 returns a new descriptor.
            Ok(fd) => return Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) }),
            // The kernel reports a racing rename anywhere on the system.
            Err(Errno::EAGAIN) => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Follow symlinks in `path` within `root` by hand. Unlike the kernel's, this
/// works for links to something that does not exist yet.
fn follow_links(root: &OwnedFd, path: &Path) -> nix::Result<PathBuf> {
    let mut resolved = PathBuf::new();
    let mut rest: Vec<OsString> = Vec::new();
    let push = |rest: &mut Vec<OsString>, path: &Path| {
        rest.extend(path.components().rev().map(|c| c.as_os_str().to_owned()));
    };
    push(&mut rest, path);
    let mut links = 0;
    while let Some(name) = rest.pop() {
        match Path::new(&name).components().next() {
            Some(Component::Normal(_)) => (),
            Some(Component::ParentDir) => {
                resolved.pop();
                continue;
            }
            Some(Component::RootDir) => {
                resolved.clear();
                continue;
            }
            _ => continue,
        }
        let parent = match open_in_root(root, &resolved, 0) {
            Ok(parent) => parent,
            Err(Errno::ENOENT) => {
                resolved.push(name);
                continue;
            }
            Err(e) => return Err(e),
        };
        match readlinkat(&parent, name.as_os_str()) {
            Ok(target) => {
                links += 1;
                if links > 40 {
                    return Err(Errno::ELOOP);
                }
                push(&mut rest, Path::new(&target));
            }
            Err(_) => resolved.push(name),
        }
    }
    Ok(resolved)
}

/// Open a mountpoint, creating what is missing below the rootfs.
fn ensure(root: &OwnedFd, path: &Path, directory: bool) -> nix::Result<OwnedFd> {
    match open_in_root(root, path, 0) {
        Err(Errno::ENOENT) => create_missing(root, &follow_links(root, path)?, directory),
        result => result,
    }
}

fn create_missing(root: &OwnedFd, path: &Path, directory: bool) -> nix::Result<OwnedFd> {
    match open_in_root(root, path, 0) {
        Err(Errno::ENOENT) => (),
        result => return result,
    }
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(Errno::ENOENT);
    };
    let parent = create_missing(root, parent, true)?;
    let created = if directory {
        mkdirat(&parent, name, Mode::from_bits_truncate(0o755))
    } else {
        let flags = OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_WRONLY | OFlag::O_CLOEXEC;
        openat(&parent, name, flags, Mode::from_bits_truncate(0o644)).map(drop)
    };
    match created {
        Ok(()) | Err(Errno::EEXIST) => (),
        Err(e) => return Err(e),
    }
    open_in_root(root, path, 0)
}

/// What a mount's option strings ask for.
#[derive(Debug, Default, PartialEq)]
struct Options {
    flags: libc::c_ulong,
    /// Per-mount attributes to set and clear, on this mount and recursively.
    set: u64,
    clear: u64,
    rec_set: u64,
    rec_clear: u64,
    propagation: Vec<MsFlags>,
    data: Vec<String>,
    copy_up: bool,
    /// ID-map this mount; `true` includes the mounts below it.
    idmap: Option<bool>,
}

const ATIME_MASK: u64 = 0x70;

fn parse_options(options: &[String]) -> Result<Options> {
    let mut out = Options::default();
    for option in options {
        // Attribute options come as `x` for one mount and `rx` for its tree.
        let attribute = |name: &str| -> Option<(u64, u64)> {
            Some(match name {
                "ro" => (libc::MOUNT_ATTR_RDONLY, 0),
                "rw" => (0, libc::MOUNT_ATTR_RDONLY),
                "nosuid" => (libc::MOUNT_ATTR_NOSUID, 0),
                "suid" => (0, libc::MOUNT_ATTR_NOSUID),
                "nodev" => (libc::MOUNT_ATTR_NODEV, 0),
                "dev" => (0, libc::MOUNT_ATTR_NODEV),
                "noexec" => (libc::MOUNT_ATTR_NOEXEC, 0),
                "exec" => (0, libc::MOUNT_ATTR_NOEXEC),
                "nodiratime" => (libc::MOUNT_ATTR_NODIRATIME, 0),
                "diratime" => (0, libc::MOUNT_ATTR_NODIRATIME),
                "relatime" => (0, ATIME_MASK),
                "noatime" => (libc::MOUNT_ATTR_NOATIME, ATIME_MASK),
                "strictatime" => (libc::MOUNT_ATTR_STRICTATIME, ATIME_MASK),
                "nosymfollow" => (libc::MOUNT_ATTR_NOSYMFOLLOW, 0),
                "symfollow" => (0, libc::MOUNT_ATTR_NOSYMFOLLOW),
                _ => return None,
            })
        };
        let apply = |set: &mut u64, clear: &mut u64, (add, remove): (u64, u64)| {
            // The last option wins over earlier ones it contradicts.
            *set = (*set & !remove) | add;
            *clear = (*clear & !(add & !ATIME_MASK)) | remove;
        };
        if let Some(change) = attribute(option) {
            apply(&mut out.set, &mut out.clear, change);
            continue;
        }
        if let Some(change) = option.strip_prefix('r').and_then(attribute) {
            apply(&mut out.rec_set, &mut out.rec_clear, change);
            continue;
        }
        match option.as_str() {
            "bind" => out.flags |= libc::MS_BIND,
            "rbind" => out.flags |= libc::MS_BIND | libc::MS_REC,
            "sync" => out.flags |= libc::MS_SYNCHRONOUS,
            "dirsync" => out.flags |= libc::MS_DIRSYNC,
            "mand" => out.flags |= libc::MS_MANDLOCK,
            "iversion" => out.flags |= libc::MS_I_VERSION,
            "lazytime" => out.flags |= libc::MS_LAZYTIME,
            "silent" => out.flags |= libc::MS_SILENT,
            "defaults" | "async" | "nomand" | "noiversion" | "nolazytime" | "loud" => (),
            "private" => out.propagation.push(MsFlags::MS_PRIVATE),
            "shared" => out.propagation.push(MsFlags::MS_SHARED),
            "slave" => out.propagation.push(MsFlags::MS_SLAVE),
            "unbindable" => out.propagation.push(MsFlags::MS_UNBINDABLE),
            "rprivate" => out.propagation.push(MsFlags::MS_PRIVATE | MsFlags::MS_REC),
            "rshared" => out.propagation.push(MsFlags::MS_SHARED | MsFlags::MS_REC),
            "rslave" => out.propagation.push(MsFlags::MS_SLAVE | MsFlags::MS_REC),
            "runbindable" => {
                out.propagation
                    .push(MsFlags::MS_UNBINDABLE | MsFlags::MS_REC);
            }
            "tmpcopyup" => out.copy_up = true,
            "idmap" => out.idmap = Some(false),
            "ridmap" => out.idmap = Some(true),
            "remount" | "z" | "Z" => return Err(unsupported(format!("mount option {option:?}"))),
            _ => out.data.push(option.clone()),
        }
    }
    Ok(out)
}

fn set_attributes(fd: &OwnedFd, set: u64, clear: u64, recursive: bool) -> nix::Result<()> {
    if set == 0 && clear == 0 {
        return Ok(());
    }
    // SAFETY: zero leaves every mount_attr field unchanged.
    let mut attr: libc::mount_attr = unsafe { std::mem::zeroed() };
    attr.attr_set = set;
    attr.attr_clr = clear;
    mount_setattr(fd, attr, recursive)
}

fn mount_setattr(fd: &OwnedFd, attr: libc::mount_attr, recursive: bool) -> nix::Result<()> {
    let flags = libc::AT_EMPTY_PATH | if recursive { libc::AT_RECURSIVE } else { 0 };
    // SAFETY: fd is live, the path is terminated and attr is initialized.
    Errno::result(unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            fd.as_raw_fd(),
            c"".as_ptr(),
            flags,
            &attr,
            std::mem::size_of_val(&attr),
        )
    })
    .map(drop)
}

const NONE: Option<&str> = None;

/// Detached copies of bind sources init could not open or map itself, by index
/// in `spec.mounts`.
pub type Sources = Vec<Option<OwnedFd>>;

/// Open the bind sources that need the runtime's rights: those to be ID-mapped,
/// which takes privileges over their filesystem, and with a user namespace all
/// of them, since its root may not reach them. `user_namespace` makes a
/// namespace with the given mappings.
pub fn open_sources(
    spec: &Spec,
    bundle: &Path,
    user_namespace: impl Fn(&[IdMap], &[IdMap]) -> Result<fs::File>,
) -> Result<Sources> {
    let remapped = spec.namespace("user").is_some();
    let open_source = |entry: &Mount| -> Result<Option<OwnedFd>> {
        let options = parse_options(&entry.options)?;
        let explicit = !entry.uid_mappings.is_empty() || !entry.gid_mappings.is_empty();
        let mapped = explicit || options.idmap.is_some();
        let bind = options.flags & libc::MS_BIND != 0 || entry.kind == "bind";
        let describe = |e: &dyn std::fmt::Display| {
            let kind = if mapped { "ID-mapped" } else { "bind" };
            fail(format!("{kind} mount at {:?}", entry.destination), e)
        };
        if mapped && !bind {
            return Err(describe(&"only bind mounts can be ID-mapped"));
        }
        if !bind || !(mapped || remapped) {
            return Ok(None);
        }
        let source = bundle.join(&entry.source);
        let source = open(&source, OFlag::O_PATH | OFlag::O_CLOEXEC, Mode::empty())
            .map_err(|e| describe(&format!("source {source:?}: {e}")))?;
        let tree = match clone_tree(&source, options.flags & libc::MS_REC != 0) {
            // An ordinary user calls directly. Init has the same access to
            // the source, and the privilege to clone it once in its namespace.
            Err(Errno::EPERM) if !mapped => return Ok(None),
            result => result.map_err(|e| describe(&e))?,
        };
        // The kernel cuts the mounts of a new user namespace off from the
        // host's. This one enters from outside, so do the same.
        if remapped {
            // SAFETY: zero leaves every mount_attr field unchanged.
            let mut attr: libc::mount_attr = unsafe { std::mem::zeroed() };
            attr.propagation = libc::MS_SLAVE;
            mount_setattr(&tree, attr, true).map_err(|e| describe(&e))?;
        }
        if !mapped {
            return Ok(Some(tree));
        }
        let joined = spec.namespace("user").and_then(|ns| ns.join_path());
        let namespace = if explicit {
            if entry.uid_mappings.is_empty() || entry.gid_mappings.is_empty() {
                return Err(describe(&"needs both uidMappings and gidMappings"));
            }
            user_namespace(&entry.uid_mappings, &entry.gid_mappings)?
        } else if let Some(path) = joined {
            fs::File::open(path).map_err(|e| describe(&e))?
        } else if spec.creates_namespace("user") {
            user_namespace(&spec.linux.uid_mappings, &spec.linux.gid_mappings)?
        } else {
            return Err(describe(&"needs mappings or a user namespace"));
        };
        // SAFETY: zero leaves every mount_attr field unchanged.
        let mut attr: libc::mount_attr = unsafe { std::mem::zeroed() };
        attr.attr_set = libc::MOUNT_ATTR_IDMAP;
        attr.userns_fd = namespace.as_raw_fd() as u64;
        mount_setattr(&tree, attr, options.idmap == Some(true))
            .map_err(|e| describe(&format!("{e} (does the filesystem support it?)")))?;
        Ok(Some(tree))
    };
    spec.mounts.iter().map(open_source).collect()
}

fn attach_tree(tree: &OwnedFd, target: &OwnedFd) -> nix::Result<()> {
    // SAFETY: both descriptors are live and both paths are terminated.
    Errno::result(unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            tree.as_raw_fd(),
            c"".as_ptr(),
            target.as_raw_fd(),
            c"".as_ptr(),
            libc::MOVE_MOUNT_F_EMPTY_PATH | libc::MOVE_MOUNT_T_EMPTY_PATH,
        )
    })
    .map(drop)
}

fn has_mode(data: &[String]) -> bool {
    data.iter()
        .any(|o| o.split(',').any(|o| o.starts_with("mode=")))
}

/// Mount data giving every file of a new filesystem the container's label.
/// Labels contain commas, hence the quotes.
fn with_label(mut data: Vec<String>, kind: &str, label: &str) -> String {
    // These label their own files, and mqueue does not know the option.
    if !label.is_empty() && !matches!(kind, "proc" | "sysfs" | "mqueue") {
        data.push(format!("context=\"{label}\""));
    }
    data.join(",")
}

/// Returns the ID of the new mount.
fn mount_one(
    root: &OwnedFd,
    bundle: &Path,
    spec: &Spec,
    cgroup: Option<&Path>,
    entry: &Mount,
    opened: Option<&OwnedFd>,
) -> Result<u64> {
    let destination = relative_destination(&entry.destination)?;
    let mut options = parse_options(&entry.options)?;
    let describe = || format!("mount {:?} at {:?}", entry.source, entry.destination);
    if destination.as_os_str().is_empty() {
        return Err(unsupported("mounting over the container root"));
    }

    let bind = options.flags & libc::MS_BIND != 0 || entry.kind == "bind";
    // Engines populate /dev before it becomes read-only; see `finish`.
    if destination == Path::new("dev") {
        options.set &= !libc::MOUNT_ATTR_RDONLY;
    }

    // Everything below works on the mount itself, never on what is found at
    // its path afterwards: another container may be renaming directories of a
    // volume the path leads through.
    let mounted = if bind {
        if !options.data.is_empty() {
            return Err(unsupported(format!("bind options {:?}", options.data)));
        }
        let source = bundle.join(&entry.source);
        let tree = match opened {
            Some(tree) => tree.try_clone()?,
            None => open(&source, OFlag::O_PATH | OFlag::O_CLOEXEC, Mode::empty())
                .and_then(|file| clone_tree(&file, options.flags & libc::MS_REC != 0))
                .map_err(|e| fail(format!("bind source {source:?}"), e))?,
        };
        let is_dir =
            fstat(&tree).map_err(|e| fail(describe(), e))?.st_mode & libc::S_IFMT == libc::S_IFDIR;
        // Restricted before it is reachable. The descriptor stays valid for
        // the mount once attached.
        restrict(&tree, &options).map_err(|e| fail(format!("options of {}", describe()), e))?;
        let target = ensure(root, &destination, is_dir).map_err(|e| fail(describe(), e))?;
        attach_tree(&tree, &target).map_err(|e| fail(describe(), e))?;
        tree
    } else {
        let mounted = mount_new(root, &destination, spec, cgroup, entry, &mut options)?;
        restrict(&mounted, &options).map_err(|e| fail(format!("options of {}", describe()), e))?;
        mounted
    };

    if entry.kind == "mqueue" && !spec.linux.mount_label.is_empty() {
        set_label(&mounted, &spec.linux.mount_label).map_err(|e| fail(describe(), e))?;
    }
    for flags in options.propagation {
        mount(NONE, &fd_path(&mounted), NONE, flags, NONE)
            .map_err(|e| fail(format!("propagation of {}", describe()), e))?;
    }
    mount_id(&mounted)
}

fn restrict(mounted: &OwnedFd, options: &Options) -> nix::Result<()> {
    set_attributes(mounted, options.set, options.clear, false)?;
    set_attributes(mounted, options.rec_set, options.rec_clear, true)
}

/// Mount a filesystem of its own and return the top of it.
fn mount_new(
    root: &OwnedFd,
    destination: &Path,
    spec: &Spec,
    cgroup: Option<&Path>,
    entry: &Mount,
    options: &mut Options,
) -> Result<OwnedFd> {
    let describe = || format!("mount {:?} at {:?}", entry.source, entry.destination);
    let covered = open_in_root(root, destination, 0).and_then(|dir| fstat(&dir));
    let covered_mode = covered.ok().map(|stat| stat.st_mode & 0o7777);
    let mut target = ensure(root, destination, true).map_err(|e| fail(describe(), e))?;
    // procfs and sysfs back later security decisions (sysctls, masked paths),
    // so an image must not be able to move them with a symlink.
    if matches!(entry.kind.as_str(), "proc" | "sysfs") {
        target = open_in_root(root, destination, libc::RESOLVE_NO_SYMLINKS)
            .map_err(|e| fail(format!("{} mountpoint is a symlink", entry.kind), e))?;
    }
    let before = mount_ids()?;
    // The descriptor above refers to the directory underneath.
    let reopen = || -> Result<OwnedFd> {
        let mounted = open_in_root(root, destination, 0).map_err(|e| fail(describe(), e))?;
        if before.contains(&mount_id(&mounted)?) {
            return Err(fail(describe(), "the mountpoint was moved meanwhile"));
        }
        Ok(mounted)
    };

    if entry.kind == "cgroup" || entry.kind == "cgroup2" {
        // With its own cgroup namespace the container sees only its subtree.
        let visible = cgroup.filter(|_| spec.namespace("cgroup").is_some());
        mount_cgroup(&target, visible).map_err(|e| fail(describe(), e))?;
        return reopen();
    }
    if entry.kind == "tmpfs" {
        // An existing directory keeps its mode; the default is 1777.
        if let Some(mode) = covered_mode.filter(|_| !has_mode(&options.data)) {
            options.data.push(format!("mode={mode:o}"));
        }
    }
    let copy_from = options
        .copy_up
        .then(|| clone_tree(&target, false))
        .transpose()?;
    let data = std::mem::take(&mut options.data);
    let data = with_label(data, &entry.kind, &spec.linux.mount_label);
    // Restrictive attributes are set atomically with the mount; the kernel
    // requires some of them for proc and sysfs in user namespaces.
    let flags = MsFlags::from_bits_retain(options.flags) | mount_flags(options.set);
    let deferred = if copy_from.is_some() {
        MsFlags::MS_RDONLY
    } else {
        MsFlags::empty()
    };
    mount(
        Some(entry.source.as_str()),
        &fd_path(&target),
        Some(entry.kind.as_str()),
        flags & !deferred,
        Some(data.as_str()).filter(|d| !d.is_empty()),
    )
    .map_err(|e| fail(describe(), e))?;
    let mounted = reopen()?;
    if let Some(source) = copy_from {
        copy_tree(&fd_path(&source), &fd_path(&mounted)).map_err(|e| fail(describe(), e))?;
    }
    Ok(mounted)
}

/// IDs of the mounts in this namespace.
fn mount_ids() -> Result<Vec<u64>> {
    let mounts = fs::read_to_string("/proc/self/mountinfo")?;
    let id = |line: &str| line.split_whitespace().next()?.parse().ok();
    Ok(mounts.lines().filter_map(id).collect())
}

/// The ID of the mount `file` is on, as in mountinfo. Does not need /proc, which
/// is the container's once its root is entered.
fn mount_id(file: &OwnedFd) -> Result<u64> {
    // SAFETY: zero is valid for every field; the kernel fills in the rest.
    let mut stat: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: file is live, the path is terminated and stat is writable.
    Errno::result(unsafe {
        libc::syscall(
            libc::SYS_statx,
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_MNT_ID,
            &mut stat,
        )
    })
    .map_err(|e| fail("mount ID", e))?;
    if stat.stx_mask & libc::STATX_MNT_ID == 0 {
        return Err(fail("mount ID", "not reported by the kernel"));
    }
    Ok(stat.stx_mnt_id)
}

/// Open an absolute path of the entered root that contains no symlinks, on the
/// mount with the given ID if there is one. `None` if something else is there.
pub fn open_exact(path: &Path, mount: Option<u64>) -> Result<Option<OwnedFd>> {
    let dir = OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC;
    let root = open("/", dir, Mode::empty())?;
    let relative = path.strip_prefix("/").unwrap_or(path);
    let file = match open_in_root(&root, relative, libc::RESOLVE_NO_SYMLINKS) {
        Ok(file) => file,
        Err(Errno::ENOENT | Errno::ENOTDIR | Errno::ELOOP | Errno::EACCES) => return Ok(None),
        Err(e) => return Err(fail(format!("{path:?}"), e)),
    };
    match mount {
        Some(id) if mount_id(&file)? != id => Ok(None),
        _ => Ok(Some(file)),
    }
}

/// What hardening has to know about the mounts it finds later, by mount ID.
#[derive(Debug, Default)]
pub struct Placed {
    /// The image's state directories, see `separate_state`.
    pub state: Vec<u64>,
    /// Mounts of the configuration, and whether it asks for `exec` on them.
    pub configured: Vec<(u64, bool)>,
}

/// Turn the image's state directories into mounts of their own. Landlock alone
/// does not stop the dynamic loader from running a program in them; a mount can.
fn separate_state(root: &OwnedFd, spec: &Spec) -> Result<Vec<u64>> {
    let mut used = Vec::new();
    for entry in &spec.mounts {
        used.push(relative_destination(&entry.destination)?);
    }
    if let Some(process) = &spec.process {
        used.push(relative_destination(&process.cwd)?);
    }
    let mut ids = Vec::new();
    for name in super::harden::STATE_DIRS {
        let describe = |e: Errno| fail(format!("/{name}"), e);
        // Mounts below it would create it later, as part of the image.
        if used.iter().any(|path| path.starts_with(name)) {
            ensure(root, Path::new(name), true).map_err(describe)?;
        }
        let dir = match open_in_root(root, Path::new(name), libc::RESOLVE_NO_SYMLINKS) {
            Ok(dir) => dir,
            // A link leads to another of them, or to where nothing is written.
            Err(Errno::ENOENT | Errno::ELOOP) => continue,
            Err(e) => return Err(describe(e)),
        };
        if fstat(&dir)?.st_mode & libc::S_IFMT != libc::S_IFDIR {
            continue;
        }
        let tree = clone_tree(&dir, true).map_err(describe)?;
        attach_tree(&tree, &dir).map_err(describe)?;
        ids.push(mount_id(&tree)?);
    }
    Ok(ids)
}

/// Let nothing be executed from writable mounts, unless the configuration has an
/// explicit `exec` for the mount or the one it came with.
pub fn seal(spec: &Spec, table: &MountTable, placed: &Placed) -> Result<()> {
    let readonly = spec.root.as_ref().is_some_and(|r| r.readonly);
    for entry in table.visible() {
        // Landlock keeps the image itself from being written.
        if entry.path == Path::new("/") {
            continue;
        }
        let chosen = table
            .ancestry(entry)
            .find_map(|e| placed.configured.iter().find(|(id, _)| *id == e.id))
            .is_some_and(|(_, exec)| *exec);
        let mut set = 0;
        if entry.writable && entry.executable && !chosen {
            set |= libc::MOUNT_ATTR_NOEXEC;
        }
        // Part of the image, so `finish` would have included them.
        if readonly && placed.state.contains(&entry.id) {
            set |= libc::MOUNT_ATTR_RDONLY;
        }
        if set != 0 {
            let describe = || format!("hardening the mount at {:?}", entry.path);
            let mounted = open_exact(&entry.path, Some(entry.id))?
                .ok_or_else(|| fail(describe(), "it cannot be reached"))?;
            set_attributes(&mounted, set, 0, false).map_err(|e| fail(describe(), e))?;
        }
    }
    Ok(())
}

/// Where a container path leads within `root`, absolute there and free of
/// symlinks, and whether a directory is there. `None` if nothing is.
pub fn locate(root: &OwnedFd, path: &str) -> Result<Option<(PathBuf, bool)>> {
    let path = follow_links(root, &relative_destination(path)?)?;
    match open_in_root(root, &path, 0) {
        Ok(file) => {
            let is_dir = fstat(&file)?.st_mode & libc::S_IFMT == libc::S_IFDIR;
            Ok(Some((Path::new("/").join(path), is_dir)))
        }
        Err(Errno::ENOENT | Errno::ENOTDIR) => Ok(None),
        Err(e) => Err(fail(format!("{path:?}"), e)),
    }
}

fn mount_flags(attributes: u64) -> MsFlags {
    [
        (libc::MOUNT_ATTR_RDONLY, MsFlags::MS_RDONLY),
        (libc::MOUNT_ATTR_NOSUID, MsFlags::MS_NOSUID),
        (libc::MOUNT_ATTR_NODEV, MsFlags::MS_NODEV),
        (libc::MOUNT_ATTR_NOEXEC, MsFlags::MS_NOEXEC),
        (
            libc::MOUNT_ATTR_NOSYMFOLLOW,
            MsFlags::from_bits_retain(libc::MS_NOSYMFOLLOW),
        ),
    ]
    .into_iter()
    .filter(|(attribute, _)| attributes & attribute != 0)
    .fold(MsFlags::empty(), |all, (_, flag)| all | flag)
}

fn mount_cgroup(target: &OwnedFd, visible: Option<&Path>) -> Result<()> {
    let restrictions = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
    let target = fd_path(target);
    // A new mount made in the initial namespace would change the options of
    // the host's own hierarchy, such as nsdelegate. Bind that one instead.
    let own_namespace = {
        use std::os::unix::fs::MetadataExt;
        const INITIAL: u64 = 0xeffffffb;
        fs::metadata("/proc/self/ns/cgroup")?.ino() != INITIAL
    };
    let new = if own_namespace {
        mount(Some("cgroup"), &target, Some("cgroup2"), restrictions, NONE)
    } else {
        Err(Errno::EPERM)
    };
    match new {
        // Not permitted without owning the cgroup namespace. Bind the part of
        // the hierarchy this container may see instead.
        Err(Errno::EPERM | Errno::EBUSY) => (),
        result => return Ok(result?),
    }
    let source = visible.unwrap_or(Path::new("/sys/fs/cgroup"));
    let flags = MsFlags::MS_BIND | MsFlags::MS_REC;
    Ok(mount(Some(source), &target, NONE, flags, NONE)?)
}

fn set_label(file: &OwnedFd, label: &str) -> Result<()> {
    let path = CString::new(fd_path(file).as_os_str().as_bytes()).map_err(|e| fail(label, e))?;
    let name = c"security.selinux".as_ptr();
    // SAFETY: both strings are terminated; the value has the stated length.
    Errno::result(unsafe {
        libc::setxattr(path.as_ptr(), name, label.as_ptr().cast(), label.len(), 0)
    })?;
    Ok(())
}

/// Detached copy of the tree at `fd`, reachable after it is mounted over.
fn clone_tree(fd: &OwnedFd, recursive: bool) -> nix::Result<OwnedFd> {
    let recursive = if recursive { libc::AT_RECURSIVE } else { 0 };
    // SAFETY: fd is live and the empty path is terminated.
    let tree = unsafe {
        libc::syscall(
            libc::SYS_open_tree,
            fd.as_raw_fd(),
            c"".as_ptr(),
            libc::OPEN_TREE_CLONE
                | libc::OPEN_TREE_CLOEXEC
                | (libc::AT_EMPTY_PATH | recursive) as u32,
        )
    };
    let tree = Errno::result(tree)?;
    // SAFETY: a successful open_tree returns a new descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(tree as i32) })
}

/// Copy a directory's contents, never following links found in it.
fn copy_tree(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{lchown, symlink, MetadataExt};
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        let meta = entry.metadata()?;
        if meta.is_dir() {
            fs::create_dir(&target)?;
            copy_tree(&entry.path(), &target)?;
        } else if meta.is_symlink() {
            symlink(fs::read_link(entry.path())?, &target)?;
        } else if meta.is_file() {
            fs::copy(entry.path(), &target)?;
        } else {
            continue;
        }
        lchown(&target, Some(meta.uid()), Some(meta.gid()))?;
        if !meta.is_symlink() {
            fs::set_permissions(&target, meta.permissions())?;
        }
    }
    Ok(())
}

fn default_devices() -> Vec<Device> {
    [
        ("/dev/null", 1, 3),
        ("/dev/zero", 1, 5),
        ("/dev/full", 1, 7),
        ("/dev/random", 1, 8),
        ("/dev/urandom", 1, 9),
        ("/dev/tty", 5, 0),
    ]
    .map(|(path, major, minor)| Device {
        kind: "c".into(),
        path: path.into(),
        major,
        minor,
        file_mode: Some(0o666),
        uid: Some(0),
        gid: Some(0),
    })
    .into()
}

fn create_device(root: &OwnedFd, device: &Device) -> Result<()> {
    let describe = || format!("device {:?}", device.path);
    let path = relative_destination(&device.path)?;
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(fail(describe(), "invalid path"));
    };
    let kind = match device.kind.as_str() {
        "c" | "u" => SFlag::S_IFCHR,
        "b" => SFlag::S_IFBLK,
        "p" => SFlag::S_IFIFO,
        kind => return Err(fail(describe(), format!("invalid type {kind:?}"))),
    };
    let mode = Mode::from_bits_truncate(device.file_mode.unwrap_or(0o666) & 0o7777);
    let number = makedev(device.major as u64, device.minor as u64);
    let parent = ensure(root, parent, true).map_err(|e| fail(describe(), e))?;
    match mknodat(&parent, name, kind, mode, number) {
        Ok(()) => {
            let owner = (device.uid.unwrap_or(0), device.gid.unwrap_or(0));
            let no_follow = nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW;
            fchownat(
                &parent,
                name,
                Some(Uid::from_raw(owner.0)),
                Some(Gid::from_raw(owner.1)),
                no_follow,
            )
            .map_err(|e| fail(describe(), e))
        }
        // The engine mounted its own node here.
        Err(Errno::EEXIST) => Ok(()),
        // User namespaces cannot create device nodes; bind the host's.
        Err(Errno::EPERM) if kind != SFlag::S_IFIFO => {
            let source = open(
                Path::new(&device.path),
                OFlag::O_PATH | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW,
                Mode::empty(),
            )
            .map_err(|e| fail(describe(), e))?;
            let stat = fstat(&source).map_err(|e| fail(describe(), e))?;
            if stat.st_mode & libc::S_IFMT != kind.bits() || stat.st_rdev != number {
                return Err(fail(describe(), "host node is a different device"));
            }
            let target = ensure(root, &path, false).map_err(|e| fail(describe(), e))?;
            mount(
                Some(&fd_path(&source)),
                &fd_path(&target),
                NONE,
                MsFlags::MS_BIND,
                NONE,
            )
            .map_err(|e| fail(describe(), e))
        }
        Err(e) => Err(fail(describe(), e)),
    }
}

fn setup_dev(root: &OwnedFd, spec: &Spec) -> Result<()> {
    // An engine that binds a whole /dev has populated it already.
    let provided = spec.mounts.iter().any(|m| {
        relative_destination(&m.destination).is_ok_and(|d| d == Path::new("dev"))
            && (m.kind == "bind" || m.options.iter().any(|o| o == "bind" || o == "rbind"))
    });
    if provided {
        return Ok(());
    }
    let old = umask(Mode::empty());
    let result = (|| -> Result<()> {
        for device in &spec.linux.devices {
            create_device(root, device)?;
        }
        for device in default_devices() {
            create_device(root, &device)?;
        }
        Ok(())
    })();
    umask(old);
    result?;

    let dev = ensure(root, Path::new("dev"), true).map_err(|e| fail("/dev", e))?;
    let core = Path::new("/proc/kcore")
        .exists()
        .then_some(("/proc/kcore", "core"));
    for (target, name) in core.into_iter().chain([
        ("/proc/self/fd", "fd"),
        ("/proc/self/fd/0", "stdin"),
        ("/proc/self/fd/1", "stdout"),
        ("/proc/self/fd/2", "stderr"),
    ]) {
        match symlinkat(target, &dev, name) {
            Ok(()) | Err(Errno::EEXIST) => (),
            Err(e) => return Err(fail(format!("/dev/{name}"), e)),
        }
    }
    // Always the container's own devpts instance, whatever the image ships.
    if readlinkat(&dev, "ptmx").map_or(true, |link| link != "pts/ptmx") {
        match unlinkat(&dev, "ptmx", UnlinkatFlags::NoRemoveDir) {
            Ok(()) | Err(Errno::ENOENT) => (),
            Err(e) => return Err(fail("/dev/ptmx", e)),
        }
        symlinkat("pts/ptmx", &dev, "ptmx").map_err(|e| fail("/dev/ptmx", e))?;
    }
    Ok(())
}

/// The host path of the container's root filesystem.
pub fn rootfs(spec: &Spec, bundle: &Path) -> Result<PathBuf> {
    let config = spec
        .root
        .as_ref()
        .ok_or_else(|| NucleusError::ConfigError("config.json has no root".into()))?;
    let path = fs::canonicalize(bundle.join(&config.path))
        .map_err(|e| fail(format!("rootfs {:?}", config.path), e))?;
    if path == Path::new("/") {
        return Err(unsupported("using the host root as the rootfs"));
    }
    Ok(path)
}

/// Mount `source` at `target` without anything propagating back to the host.
pub fn bind_private(source: &Path, target: &Path) -> Result<()> {
    mount(NONE, "/", NONE, MsFlags::MS_SLAVE | MsFlags::MS_REC, NONE)
        .map_err(|e| fail("root propagation", e))?;
    let flags = MsFlags::MS_BIND | MsFlags::MS_REC;
    mount(Some(source), target, NONE, flags, NONE).map_err(|e| fail(format!("{source:?}"), e))
}

/// The file at `path` through a read-only mount nobody can find or change.
pub fn read_only_view(path: &Path) -> nix::Result<OwnedFd> {
    let file = open(path, OFlag::O_PATH | OFlag::O_CLOEXEC, Mode::empty())?;
    let view = clone_tree(&file, false)?;
    set_attributes(&view, libc::MOUNT_ATTR_RDONLY, 0, false)?;
    Ok(view)
}

pub fn detach(target: &Path) -> Result<()> {
    umount2(target, MntFlags::MNT_DETACH).map_err(|e| fail(format!("unmount {target:?}"), e))
}

/// Create the mountpoints a restore needs, in a mount namespace of our own.
pub fn mountpoints(spec: &Spec, bundle: &Path) -> Result<()> {
    let path = rootfs(spec, bundle)?;
    bind_private(&path, &path)?;
    let dir = OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC;
    let root = open(&path, dir, Mode::empty()).map_err(|e| fail("rootfs", e))?;
    for entry in &spec.mounts {
        let destination = relative_destination(&entry.destination)?;
        if super::checkpoint::on_tmpfs(spec, &destination) {
            continue;
        }
        let bind = parse_options(&entry.options)?.flags & libc::MS_BIND != 0;
        if bind || entry.kind == "bind" {
            mount_one(&root, bundle, spec, None, entry, None)?;
        } else if !matches!(entry.kind.as_str(), "cgroup" | "cgroup2") {
            ensure(&root, &destination, true)
                .map_err(|e| fail(format!("mountpoint {:?}", entry.destination), e))?;
        }
    }
    Ok(())
}

/// Assemble everything below the rootfs. The caller still sees the host.
pub fn prepare(
    spec: &Spec,
    bundle: &Path,
    cgroup: Option<&Path>,
    sources: &Sources,
) -> Result<(OwnedFd, Placed)> {
    let initial = match spec.linux.rootfs_propagation.as_str() {
        "private" | "rprivate" => MsFlags::MS_PRIVATE,
        "" | "slave" | "rslave" | "unbindable" | "runbindable" => MsFlags::MS_SLAVE,
        // Volumes with shared propagation keep passing mounts to the host.
        "shared" | "rshared" => MsFlags::MS_SHARED,
        other => return Err(unsupported(format!("rootfsPropagation {other:?}"))),
    };
    mount(NONE, "/", NONE, initial | MsFlags::MS_REC, NONE)
        .map_err(|e| fail("root propagation", e))?;

    // The rootfs is the container's alone, so nothing mounted in it may reach
    // the host, whatever the propagation of the rest.
    let path = rootfs(spec, bundle)?;
    let root_fail = |e| fail(format!("rootfs {path:?}"), e);
    for ancestor in path.ancestors() {
        match mount(NONE, ancestor, NONE, MsFlags::MS_PRIVATE, NONE) {
            // Not a mountpoint: part of the mount further up.
            Err(Errno::EINVAL) => (),
            result => {
                result.map_err(root_fail)?;
                break;
            }
        }
    }
    let recursive = MsFlags::MS_REC;
    mount(Some(&path), &path, NONE, MsFlags::MS_BIND | recursive, NONE).map_err(root_fail)?;
    mount(NONE, &path, NONE, MsFlags::MS_PRIVATE | recursive, NONE).map_err(root_fail)?;
    let dir = OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC;
    let root = open(&path, dir, Mode::empty()).map_err(|e| fail("rootfs", e))?;
    let mut placed = Placed::default();
    if spec.hardening.is_some() {
        placed.state = separate_state(&root, spec)?;
    }
    for (entry, tree) in spec.mounts.iter().zip(sources) {
        let id = mount_one(&root, bundle, spec, cgroup, entry, tree.as_ref())?;
        let options = parse_options(&entry.options)?;
        let exec = (options.clear | options.rec_clear) & libc::MOUNT_ATTR_NOEXEC != 0;
        placed.configured.push((id, exec));
    }
    setup_dev(&root, spec)?;
    // Engines may name a working directory the image does not have.
    if let Some(process) = &spec.process {
        ensure(&root, &relative_destination(&process.cwd)?, true)
            .map_err(|e| fail(format!("cwd {:?}", process.cwd), e))?;
    }
    if spec.process.as_ref().is_some_and(|p| p.terminal) {
        ensure(&root, Path::new("dev/console"), false).map_err(|e| fail("/dev/console", e))?;
    }
    Ok((root, placed))
}

/// Switch to the prepared root and detach the host's.
pub fn enter(root: &OwnedFd) -> Result<()> {
    let old = open(
        "/",
        OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?;
    let pivot = |e| NucleusError::PivotRootError(format!("{e}"));
    fchdir(root).map_err(pivot)?;
    // Stacks the old root on the new one, so no directory in it is needed.
    pivot_root(".", ".").map_err(pivot)?;
    fchdir(&old).map_err(pivot)?;
    mount(NONE, ".", NONE, MsFlags::MS_SLAVE | MsFlags::MS_REC, NONE).map_err(pivot)?;
    umount2(".", MntFlags::MNT_DETACH).map_err(pivot)?;
    nix::unistd::chdir("/").map_err(pivot)
}

/// Lock down the entered root: propagation, sysctls, masked and read-only paths.
pub fn finish(spec: &Spec) -> Result<()> {
    let propagation = parse_options(std::slice::from_ref(&spec.linux.rootfs_propagation))?;
    for flags in propagation.propagation {
        mount(NONE, "/", NONE, flags, NONE).map_err(|e| fail("rootfsPropagation", e))?;
    }

    for (key, value) in &spec.linux.sysctl {
        let path = Path::new("/proc/sys").join(key.replace('.', "/"));
        fs::write(&path, value).map_err(|e| fail(format!("sysctl {key}={value}"), e))?;
    }

    let open_path = |path: &str| {
        open(
            Path::new(path),
            OFlag::O_PATH | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
    };
    for path in &spec.linux.readonly_paths {
        let target = match open_path(path) {
            Ok(fd) => fd,
            Err(Errno::ENOENT) => continue,
            Err(e) => return Err(fail(format!("read-only path {path:?}"), e)),
        };
        let flags = MsFlags::MS_BIND | MsFlags::MS_REC;
        mount(
            Some(&fd_path(&target)),
            &fd_path(&target),
            NONE,
            flags,
            NONE,
        )
        .map_err(Into::into)
        .and_then(|()| read_only(path, true))
        .map_err(|e: NucleusError| fail(format!("read-only path {path:?}"), e))?;
    }

    let null = open_path("/dev/null").map_err(|e| fail("/dev/null", e))?;
    for path in &spec.linux.masked_paths {
        let target = match open_path(path) {
            Ok(fd) => fd,
            Err(Errno::ENOENT | Errno::ENOTDIR) => continue,
            Err(e) => return Err(fail(format!("masked path {path:?}"), e)),
        };
        let is_dir = fstat(&target)?.st_mode & libc::S_IFMT == libc::S_IFDIR;
        if is_dir {
            let data = with_label(Vec::new(), "tmpfs", &spec.linux.mount_label);
            mount(
                Some("tmpfs"),
                &fd_path(&target),
                Some("tmpfs"),
                MsFlags::MS_RDONLY | MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
                Some(data.as_str()).filter(|d| !d.is_empty()),
            )
        } else {
            // An image's /dev/null could be a readable file of its own.
            let stat = fstat(&null)?;
            if stat.st_mode & libc::S_IFMT != libc::S_IFCHR || stat.st_rdev != makedev(1, 3) {
                return Err(fail("/dev/null", "not the null device"));
            }
            mount(
                Some(&fd_path(&null)),
                &fd_path(&target),
                NONE,
                MsFlags::MS_BIND,
                NONE,
            )
        }
        .map_err(|e| fail(format!("masked path {path:?}"), e))?;
    }

    for entry in &spec.mounts {
        let is_dev = relative_destination(&entry.destination)? == Path::new("dev");
        if is_dev && parse_options(&entry.options)?.set & libc::MOUNT_ATTR_RDONLY != 0 {
            read_only("/dev", false)?;
        }
    }
    if spec.root.as_ref().is_some_and(|r| r.readonly) {
        read_only("/", false)?;
    }
    Ok(())
}

fn read_only(path: &str, recursive: bool) -> Result<()> {
    let fd = open(
        Path::new(path),
        OFlag::O_PATH | OFlag::O_CLOEXEC,
        Mode::empty(),
    )?;
    set_attributes(&fd, libc::MOUNT_ATTR_RDONLY, 0, recursive)
        .map_err(|e| fail(format!("read-only {path:?}"), e))
}

/// The container has a namespace of this kind apart from the runtime's own. A
/// path may well lead back to that one, as with a pod on the host's network.
pub fn isolated(spec: &Spec, kind: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Some(namespace) = spec.namespace(kind) else {
        return false;
    };
    namespace.join_path().is_none_or(|path| {
        let file = match kind {
            "network" => "net",
            other => other,
        };
        match (
            fs::metadata(path),
            fs::metadata(format!("/proc/self/ns/{file}")),
        ) {
            (Ok(a), Ok(b)) => (a.dev(), a.ino()) != (b.dev(), b.ino()),
            _ => false,
        }
    })
}

/// Refuse sysctls that would change the host: only those kept per namespace,
/// and only when the container does not share that namespace with the runtime.
pub fn check_sysctls(spec: &Spec) -> Result<()> {
    for key in spec.linux.sysctl.keys() {
        let name = key.replace('/', ".");
        if name.split('.').any(str::is_empty) {
            return Err(NucleusError::ConfigError(format!("invalid sysctl {key:?}")));
        }
        let kind = match name.as_str() {
            "kernel.msgmax"
            | "kernel.msgmnb"
            | "kernel.msgmni"
            | "kernel.sem"
            | "kernel.shmall"
            | "kernel.shmmax"
            | "kernel.shmmni"
            | "kernel.shm_rmid_forced" => "ipc",
            "kernel.domainname" => "uts",
            n if n.starts_with("fs.mqueue.") => "ipc",
            n if n.starts_with("net.") => "network",
            _ => {
                return Err(NucleusError::ConfigError(format!(
                    "sysctl {key:?} is not namespaced and would change the host"
                )))
            }
        };
        if !isolated(spec, kind) {
            return Err(NucleusError::ConfigError(format!(
                "sysctl {key:?} needs a {kind} namespace separate from the host's"
            )));
        }
    }
    Ok(())
}

/// Bind the container's terminal over its `/dev/console`.
pub fn bind_console(slave: impl AsFd) -> Result<()> {
    let source = PathBuf::from(format!("/proc/self/fd/{}", slave.as_fd().as_raw_fd()));
    mount(Some(&source), "/dev/console", NONE, MsFlags::MS_BIND, NONE)
        .map_err(|e| fail("/dev/console", e))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(list: &[&str]) -> Options {
        parse_options(&list.iter().map(ToString::to_string).collect::<Vec<_>>()).unwrap()
    }

    #[test]
    fn mount_options_split_into_attributes_flags_and_data() {
        let parsed = options(&["nosuid", "strictatime", "mode=755", "size=65536k"]);
        assert_eq!(
            parsed.set,
            libc::MOUNT_ATTR_NOSUID | libc::MOUNT_ATTR_STRICTATIME
        );
        assert_eq!(parsed.clear, ATIME_MASK);
        assert_eq!(parsed.data, ["mode=755", "size=65536k"]);

        let parsed = options(&["rbind", "rro", "rprivate"]);
        assert_eq!(parsed.flags, libc::MS_BIND | libc::MS_REC);
        assert_eq!((parsed.set, parsed.rec_set), (0, libc::MOUNT_ATTR_RDONLY));
        assert_eq!(parsed.propagation, [MsFlags::MS_PRIVATE | MsFlags::MS_REC]);
        assert!(parsed.data.is_empty());
    }

    #[test]
    fn the_last_contradicting_option_wins() {
        let parsed = options(&["ro", "rw"]);
        assert_eq!((parsed.set, parsed.clear), (0, libc::MOUNT_ATTR_RDONLY));
        let parsed = options(&["rw", "ro"]);
        assert_eq!((parsed.set, parsed.clear), (libc::MOUNT_ATTR_RDONLY, 0));
    }

    #[test]
    fn image_symlinks_resolve_inside_the_rootfs() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("absolute")).unwrap();
        std::os::unix::fs::symlink("../../../../run", dir.path().join("climb")).unwrap();
        fs::create_dir(dir.path().join("run")).unwrap();
        let root = open(
            dir.path(),
            OFlag::O_PATH | OFlag::O_DIRECTORY,
            Mode::empty(),
        )
        .unwrap();

        // Dangling inside the rootfs: the target is created there, not outside.
        ensure(&root, Path::new("absolute/file"), false).unwrap();
        assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);
        let inside = outside.path().strip_prefix("/").unwrap().join("file");
        assert!(dir.path().join(inside).is_file());

        std::os::unix::fs::symlink("loop", dir.path().join("loop")).unwrap();
        assert!(ensure(&root, Path::new("loop/file"), false).is_err());

        ensure(&root, Path::new("climb/deep/file"), false).unwrap();
        assert!(dir.path().join("run/deep/file").is_file());
    }

    #[test]
    fn only_namespaced_sysctls_are_accepted() {
        let check = |key: &str, namespaces: serde_json::Value| {
            let mut spec = Spec::default();
            spec.linux.namespaces = serde_json::from_value(namespaces).unwrap();
            spec.linux.sysctl.insert(key.into(), "1".into());
            check_sysctls(&spec)
        };
        let net = serde_json::json!([{"type": "network"}]);
        let host = serde_json::json!([{"type": "network", "path": "/proc/self/ns/net"}]);
        check("net.ipv4.ip_forward", net.clone()).unwrap();
        assert!(check("net.ipv4.ip_forward", host).is_err());
        assert!(check("net.ipv4.ip_forward", serde_json::json!([])).is_err());
        assert!(check("kernel.core_pattern", net.clone()).is_err());
        assert!(check("net/../kernel/core_pattern", net.clone()).is_err());
        assert!(check("net..ipv4", net).is_err());
    }
}
