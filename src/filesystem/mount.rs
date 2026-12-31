use super::{bind_tree, fd_path, mount_target, READ_ONLY};
use crate::error::{NucleusError, Result};
use nix::fcntl::{open, OFlag};
use nix::mount::{mount, MsFlags};
use nix::sys::stat::{fstat, makedev, mknod, Mode, SFlag};
use nix::unistd::chroot;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use tracing::{debug, info, warn};

/// Expected mount flags for audit verification.
struct ExpectedMount {
    path: &'static str,
    required_flags: &'static [&'static str],
    /// If true, the mount *must* exist in production mode. A missing critical
    /// mount (e.g. /proc) is treated as a violation rather than silently skipped.
    critical: bool,
}

/// Known mount paths and the flags they must carry in production mode.
const PRODUCTION_MOUNT_EXPECTATIONS: &[ExpectedMount] = &[
    ExpectedMount {
        path: "/bin",
        required_flags: &["ro", "nosuid", "nodev"],
        critical: true,
    },
    ExpectedMount {
        path: "/usr",
        required_flags: &["ro", "nosuid", "nodev"],
        critical: true,
    },
    ExpectedMount {
        path: "/lib",
        required_flags: &["ro", "nosuid", "nodev"],
        critical: false, // not all rootfs layouts have /lib
    },
    ExpectedMount {
        path: "/lib64",
        required_flags: &["ro", "nosuid", "nodev"],
        critical: false, // not all rootfs layouts have /lib64
    },
    ExpectedMount {
        path: "/etc",
        required_flags: &["ro", "nosuid", "nodev"],
        critical: true,
    },
    ExpectedMount {
        path: "/nix",
        required_flags: &["ro", "nosuid", "nodev"],
        critical: false, // only present on NixOS-based rootfs
    },
    ExpectedMount {
        path: "/nix/store",
        required_flags: &["ro", "nosuid", "nodev"],
        critical: false,
    },
    ExpectedMount {
        path: "/sbin",
        required_flags: &["ro", "nosuid", "nodev"],
        critical: false, // not all rootfs layouts have /sbin
    },
    ExpectedMount {
        path: "/proc",
        required_flags: &["nosuid", "nodev", "noexec"],
        critical: true,
    },
    ExpectedMount {
        path: "/tmp",
        required_flags: &["nosuid", "nodev", "noexec"],
        critical: false, // scratch tmpfs; keeps W^X closed for file-backed pages
    },
    ExpectedMount {
        path: "/run/secrets",
        required_flags: &["nosuid", "nodev", "noexec"],
        critical: false, // only present when secrets are configured
    },
];

/// Normalize an absolute container destination path and reject traversal.
///
/// Returns a normalized absolute path containing only `RootDir` and `Normal`
/// components. `.` segments are ignored; `..` and relative paths are rejected.
pub fn normalize_container_destination(dest: &Path) -> Result<PathBuf> {
    if !dest.is_absolute() {
        return Err(NucleusError::ConfigError(format!(
            "Container destination must be absolute: {:?}",
            dest
        )));
    }

    let mut normalized = PathBuf::from("/");
    let mut saw_component = false;

    for component in dest.components() {
        match component {
            Component::RootDir => {}
            Component::CurDir => {}
            Component::Normal(part) => {
                normalized.push(part);
                saw_component = true;
            }
            Component::ParentDir => {
                return Err(NucleusError::ConfigError(format!(
                    "Container destination must not contain parent traversal: {:?}",
                    dest
                )));
            }
            Component::Prefix(_) => {
                return Err(NucleusError::ConfigError(format!(
                    "Unsupported container destination prefix: {:?}",
                    dest
                )));
            }
        }
    }

    if !saw_component {
        return Err(NucleusError::ConfigError(format!(
            "Container destination must not be the root directory: {:?}",
            dest
        )));
    }

    Ok(normalized)
}

/// Resolve a validated container destination under a host-side root directory.
pub fn resolve_container_destination(root: &Path, dest: &Path) -> Result<PathBuf> {
    let normalized = normalize_container_destination(dest)?;
    let relative = normalized.strip_prefix("/").map_err(|_| {
        NucleusError::ConfigError(format!(
            "Container destination is not absolute after normalization: {:?}",
            normalized
        ))
    })?;
    Ok(root.join(relative))
}

fn validate_rootfs_path_under_store(rootfs_path: &Path, store_root: &Path) -> Result<PathBuf> {
    if !rootfs_path.is_absolute() {
        return Err(NucleusError::ConfigError(format!(
            "Production rootfs path must be absolute: {}",
            rootfs_path.display()
        )));
    }

    for component in rootfs_path.components() {
        match component {
            Component::ParentDir => {
                return Err(NucleusError::ConfigError(format!(
                    "Production rootfs path must not contain parent traversal: {}",
                    rootfs_path.display()
                )));
            }
            Component::Prefix(_) => {
                return Err(NucleusError::ConfigError(format!(
                    "Unsupported production rootfs path prefix: {}",
                    rootfs_path.display()
                )));
            }
            Component::RootDir | Component::CurDir | Component::Normal(_) => {}
        }
    }

    let canonical = std::fs::canonicalize(rootfs_path).map_err(|e| {
        NucleusError::ConfigError(format!(
            "Failed to canonicalize production rootfs path '{}': {}",
            rootfs_path.display(),
            e
        ))
    })?;

    if super::is_immediate_nix_store_object_path(rootfs_path) && rootfs_path != canonical {
        return Err(NucleusError::ConfigError(format!(
            "Configured store rootfs changed identity: {rootfs_path:?}"
        )));
    }
    if !canonical.starts_with(store_root) {
        return Err(NucleusError::ConfigError(format!(
            "Production mode requires rootfs path to resolve under {}: {} -> {}",
            store_root.display(),
            rootfs_path.display(),
            canonical.display()
        )));
    }

    if !canonical.is_dir() {
        return Err(NucleusError::ConfigError(format!(
            "Production rootfs path must resolve to a directory: {}",
            canonical.display()
        )));
    }

    Ok(canonical)
}

/// Validate a production rootfs path and return the canonical path to use.
///
/// Production rootfs paths must not contain parent traversal, and the resolved
/// target must be a directory under the immutable Nix store.
pub fn validate_production_rootfs_path(rootfs_path: &Path) -> Result<PathBuf> {
    validate_rootfs_path_under_store(rootfs_path, Path::new("/nix/store"))
}

/// Validate an agent toolchain rootfs path and return the canonical path to use.
///
/// Agent toolchain rootfs paths are not restricted to `/nix/store` because
/// local development and tests may build them elsewhere, but they must be
/// absolute, traversal-free, and resolve to an existing directory.
pub fn validate_agent_toolchain_rootfs_path(rootfs_path: &Path) -> Result<PathBuf> {
    if !rootfs_path.is_absolute() {
        return Err(NucleusError::ConfigError(format!(
            "Agent toolchain rootfs path must be absolute: {}",
            rootfs_path.display()
        )));
    }

    for component in rootfs_path.components() {
        match component {
            Component::ParentDir => {
                return Err(NucleusError::ConfigError(format!(
                    "Agent toolchain rootfs path must not contain parent traversal: {}",
                    rootfs_path.display()
                )));
            }
            Component::Prefix(_) => {
                return Err(NucleusError::ConfigError(format!(
                    "Unsupported agent toolchain rootfs path prefix: {}",
                    rootfs_path.display()
                )));
            }
            Component::RootDir | Component::CurDir | Component::Normal(_) => {}
        }
    }

    let canonical = std::fs::canonicalize(rootfs_path).map_err(|e| {
        NucleusError::ConfigError(format!(
            "Failed to canonicalize agent toolchain rootfs path '{}': {}",
            rootfs_path.display(),
            e
        ))
    })?;

    if !canonical.is_dir() {
        return Err(NucleusError::ConfigError(format!(
            "Agent toolchain rootfs path must resolve to a directory: {}",
            canonical.display()
        )));
    }

    Ok(canonical)
}

pub(crate) fn read_regular_file_nofollow(path: &Path) -> Result<Vec<u8>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            NucleusError::FilesystemError(format!(
                "Failed to open file {:?} with O_NOFOLLOW: {}",
                path, e
            ))
        })?;

    let metadata = file.metadata().map_err(|e| {
        NucleusError::FilesystemError(format!("Failed to stat file {:?}: {}", path, e))
    })?;
    if !metadata.is_file() {
        return Err(NucleusError::FilesystemError(format!(
            "Expected regular file for {:?}, found non-file source",
            path
        )));
    }

    let mut content = Vec::new();
    file.read_to_end(&mut content).map_err(|e| {
        NucleusError::FilesystemError(format!("Failed to read file {:?}: {}", path, e))
    })?;
    Ok(content)
}

pub(crate) fn decode_mountinfo_field(field: &str) -> String {
    let mut decoded = String::with_capacity(field.len());
    let mut chars = field.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let code: String = chars.by_ref().take(3).collect();
            match code.as_str() {
                "040" => decoded.push(' '),
                "011" => decoded.push('\t'),
                "012" => decoded.push('\n'),
                "134" => decoded.push('\\'),
                _ => {
                    decoded.push('\\');
                    decoded.push_str(&code);
                }
            }
        } else {
            decoded.push(ch);
        }
    }

    decoded
}

fn parse_mountinfo_line(line: &str) -> Option<(String, std::collections::HashSet<String>)> {
    let (left, _) = line.split_once(" - ")?;
    let fields: Vec<&str> = left.split_ascii_whitespace().collect();
    if fields.len() < 6 {
        return None;
    }

    let mount_point = decode_mountinfo_field(fields[4]);
    let options = fields[5]
        .split(',')
        .map(str::trim)
        .filter(|opt| !opt.is_empty())
        .map(str::to_string)
        .collect();

    Some((mount_point, options))
}

/// Verify every procfs mount handed to a native workload keeps its hardening
/// flags (nosuid, nodev, noexec).
///
/// Execution through procfs descriptor links is denied by the layer that owns
/// it: seccomp rejects `execveat(AT_EMPTY_PATH)`, Landlock's execute allowlist
/// is evaluated against the link target's own path, and MNT_NOEXEC follows the
/// resolved file's mount. A mount-wide `nosymfollow` flag was previously
/// applied here, but it also broke `/proc/self`, `/proc/thread-self` and
/// `/dev/fd` resolution (ELOOP) for every legitimate reader — anything
/// reading `/proc/self/maps` or `/proc/self/exe` — so it is no longer set.
/// Seccomp denies `mount_setattr`, `unshare` and `setns`, so the workload
/// cannot weaken these flags itself.
pub(crate) fn verify_procfs_mount_flags() -> Result<()> {
    let table = format!("/proc/{}/mountinfo", std::process::id());
    let offending = || -> Result<Vec<String>> {
        let mut file = std::fs::File::open(&table)?;
        if nix::sys::statfs::fstatfs(&file)?.filesystem_type() != nix::sys::statfs::PROC_SUPER_MAGIC
        {
            return Err(NucleusError::FilesystemError(
                "Expected procfs mount information".into(),
            ));
        }
        let mut contents = String::new();
        file.read_to_string(&mut contents)?;
        let mut targets = Vec::new();
        for line in contents.lines() {
            if line
                .split_once(" - ")
                .is_some_and(|(_, right)| right.starts_with("proc "))
            {
                let (path, flags) = parse_mountinfo_line(line).ok_or_else(|| {
                    NucleusError::FilesystemError("Invalid procfs mount record".into())
                })?;
                if !["nosuid", "nodev", "noexec"]
                    .iter()
                    .all(|required| flags.contains(*required))
                {
                    targets.push(path);
                }
            }
        }
        Ok(targets)
    };
    let targets = offending()?;
    if !targets.is_empty() {
        return Err(NucleusError::FilesystemError(format!(
            "Unrestricted procfs mounts remain in the workload namespace: {targets:?}"
        )));
    }
    Ok(())
}

/// Audit all mounts in the container's mount namespace.
///
/// Reads `/proc/self/mountinfo` and verifies that each known mount point carries
/// its expected per-mount flags. In production mode, any missing flag is fatal.
/// Returns Ok(()) if all checks pass, or a list of violations.
pub fn audit_mounts(production_mode: bool) -> Result<()> {
    let mounts_content = std::fs::read_to_string("/proc/self/mountinfo").map_err(|e| {
        NucleusError::FilesystemError(format!("Failed to read /proc/self/mountinfo: {}", e))
    })?;
    let mount_table: std::collections::HashMap<String, std::collections::HashSet<String>> =
        mounts_content
            .lines()
            .filter_map(parse_mountinfo_line)
            .collect();

    let mut violations = Vec::new();

    for expectation in PRODUCTION_MOUNT_EXPECTATIONS {
        if let Some(options) = mount_table.get(expectation.path) {
            for &flag in expectation.required_flags {
                if !options.contains(flag) {
                    let rendered = options
                        .iter()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(",");
                    violations.push(format!(
                        "Mount {} missing required flag '{}' (has: {})",
                        expectation.path, flag, rendered
                    ));
                }
            }
        } else if expectation.critical && production_mode {
            violations.push(format!(
                "Critical mount {} is missing from the mount namespace",
                expectation.path
            ));
        }
    }

    if violations.is_empty() {
        info!("Mount audit passed: all expected flags verified");
        Ok(())
    } else if production_mode {
        Err(NucleusError::FilesystemError(format!(
            "Mount audit failed in production mode:\n  {}",
            violations.join("\n  ")
        )))
    } else {
        for v in &violations {
            warn!("Mount audit: {}", v);
        }
        Ok(())
    }
}

/// Create minimal filesystem structure in the new root
pub fn create_minimal_fs(root: &Path) -> Result<()> {
    info!("Creating minimal filesystem structure at {:?}", root);

    // Create essential directories
    let dirs = vec![
        "dev",
        "proc",
        "sys",
        "tmp",
        "bin",
        "sbin",
        "usr",
        "lib",
        "lib64",
        "etc",
        "nix",
        "nix/store",
        "run",
        "context",
        "workspace",
        "home",
        "home/agent",
    ];

    for dir in dirs {
        // FHS executables/libraries may be symlinks in a Nix-built image.
        // They are data until a mount is requested, which pins its own target.
        if matches!(dir, "bin" | "sbin" | "lib" | "lib64") && root.join(dir).is_symlink() {
            continue;
        }
        mount_target(root, Path::new(dir), true)?;
    }

    info!("Created minimal filesystem structure");

    Ok(())
}

/// Create essential device nodes in /dev
///
/// In rootless mode, device node creation will fail gracefully
pub fn create_dev_nodes(dev_path: &Path, include_tty: bool) -> Result<()> {
    create_base_dev_nodes(dev_path, include_tty, None)
}

fn base_devices(include_tty: bool) -> impl Iterator<Item = (&'static str, u64, u64)> {
    [
        ("null", 1, 3),
        ("zero", 1, 5),
        ("full", 1, 7),
        ("random", 1, 8),
        ("urandom", 1, 9),
    ]
    .into_iter()
    .chain(include_tty.then_some(("tty", 5, 0)))
}

pub(crate) fn populate_native_dev(
    dev: &Path,
    include_tty: bool,
    rootless: bool,
    identity: &crate::container::ProcessIdentity,
) -> Result<()> {
    if !rootless {
        return create_base_dev_nodes(dev, include_tty, Some((identity.uid, identity.gid)));
    }
    // Linux forces nodev on tmpfs created in a user namespace. Import only the
    // exact base character devices, each on its own nosuid/noexec mount.
    for (name, major, minor) in base_devices(include_tty) {
        let fd = open(
            &Path::new("/dev").join(name),
            OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )?;
        let stat = fstat(&fd)?;
        if SFlag::from_bits_truncate(stat.st_mode) != SFlag::S_IFCHR
            || stat.st_rdev != makedev(major, minor)
        {
            return Err(NucleusError::FilesystemError(format!(
                "Unexpected host device /dev/{name}"
            )));
        }
        let target = mount_target(dev, Path::new(name), false)?;
        bind_tree(
            &fd_path(&fd),
            &target,
            false,
            libc::MOUNT_ATTR_NOSUID | libc::MOUNT_ATTR_NOEXEC,
        )?;
    }
    Ok(())
}

fn create_base_dev_nodes(
    dev_path: &Path,
    include_tty: bool,
    owner: Option<(u32, u32)>,
) -> Result<()> {
    info!("Creating device nodes at {:?}", dev_path);

    let mut created_count = 0;
    let mut failed_count = 0;

    for (name, major, minor) in base_devices(include_tty) {
        let path = dev_path.join(name);
        let mode = Mode::from_bits_truncate(0o660);
        let dev = makedev(major, minor);

        match mknod(&path, SFlag::S_IFCHR, mode, dev) {
            Ok(_) => {
                if let Some((uid, gid)) = owner {
                    nix::unistd::chown(
                        &path,
                        Some(nix::unistd::Uid::from_raw(uid)),
                        Some(nix::unistd::Gid::from_raw(gid)),
                    )?;
                }
                info!("Created device node: {:?}", path);
                created_count += 1;
            }
            Err(e) if owner.is_some() => return Err(e.into()),
            Err(e) => {
                // In rootless mode, mknod fails - this is expected
                warn!(
                    "Failed to create device node {:?}: {} (this is normal in rootless mode)",
                    path, e
                );
                failed_count += 1;
            }
        }
    }

    if created_count > 0 {
        info!("Successfully created {} device nodes", created_count);
    }
    if failed_count > 0 {
        info!("Skipped {} device nodes (rootless mode)", failed_count);
    }

    Ok(())
}

/// Prepare a private device filesystem while the native setup child can still
/// mknod. A user-namespace tmpfs is nodev. This mount is inherited through
/// unshare and disappears with the child's mount namespace.
pub(crate) fn prepare_mapped_dev(
    include_tty: bool,
    gpu: Option<&super::GpuDeviceSet>,
    uid: u32,
    gid: u32,
) -> Result<PathBuf> {
    use nix::sched::{unshare, CloneFlags};
    use nix::sys::stat::umask;

    unshare(CloneFlags::CLONE_NEWNS)?;
    mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_REC | MsFlags::MS_PRIVATE,
        None::<&str>,
    )?;
    // /run/nucleus is the root-owned runtime parent. Concurrent children
    // share only the empty mountpoint, each has its own tmpfs.
    let stage = Path::new("/run/nucleus/device-stage");
    std::fs::create_dir_all(stage)?;
    mount(
        Some("tmpfs"),
        stage,
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
        Some("size=1m,mode=0755"),
    )?;
    // Only this single-threaded setup child sees the temporary mask. On
    // preparation errors the child exits before executing a workload.
    let prior_mask = umask(Mode::from_bits_truncate(0o022));
    let dev = stage.join("dev");
    std::fs::create_dir(&dev)?;
    create_base_dev_nodes(&dev, include_tty, Some((uid, gid)))?;
    if let Some(set) = gpu {
        super::create_gpu_nodes(
            stage,
            set,
            &crate::container::ProcessIdentity {
                uid,
                gid,
                additional_gids: vec![],
            },
        )?;
    }
    std::fs::create_dir(dev.join("shm"))?;
    umask(prior_mask);
    Ok(dev)
}

/// Bind mount a pre-built rootfs (e.g. a Nix store closure) into the container.
///
/// Instead of exposing the full host /bin, /usr, /lib, /lib64, /nix, this mounts
/// a minimal, purpose-built root filesystem. Suitable for production services.
pub fn bind_mount_rootfs(root: &Path, rootfs_path: &Path) -> Result<()> {
    info!(
        "Bind mounting production rootfs {:?} into container {:?}",
        rootfs_path, root
    );

    let sources = super::RootfsSources::load(rootfs_path)?;
    for name in ["bin", "sbin", "lib", "lib64", "usr", "etc", "nix"] {
        if let Some(source) = sources.open_subdir(name)? {
            let target = mount_target(root, Path::new(name), true)?;
            bind_tree(&fd_path(&source), &target, true, READ_ONLY)?;
        }
    }
    bind_store_paths(root, &sources)?;
    Ok(())
}

/// Mount a pre-built rootfs through overlayfs with a persistent writable upperdir.
///
/// The lowerdir is the Nix-built rootfs. Individual `/nix/store/<hash>-name`
/// paths are re-bound read-only after the overlay mount, preserving the same
/// store-object validation as `bind_mount_rootfs`.
pub fn overlay_mount_rootfs(
    root: &Path,
    rootfs_path: &Path,
    upperdir: &Path,
    workdir: &Path,
) -> Result<()> {
    let (upper, work) = open_overlay_dirs(upperdir, workdir)?;
    overlay_mount_rootfs_pinned(root, rootfs_path, &upper, &work)
}

pub(crate) fn open_overlay_dirs(upper: &Path, work: &Path) -> Result<(OwnedFd, OwnedFd)> {
    let open_dir = |path: &Path| {
        nix::fcntl::open(
            path,
            nix::fcntl::OFlag::O_PATH
                | nix::fcntl::OFlag::O_DIRECTORY
                | nix::fcntl::OFlag::O_CLOEXEC
                | nix::fcntl::OFlag::O_NOFOLLOW,
            nix::sys::stat::Mode::empty(),
        )
    };
    Ok((open_dir(upper)?, open_dir(work)?))
}

pub(crate) fn overlay_mount_rootfs_pinned(
    root: &Path,
    rootfs_path: &Path,
    upper: &OwnedFd,
    work: &OwnedFd,
) -> Result<()> {
    let lowerdir = validate_overlay_mount_dir(rootfs_path, "rootfs lowerdir")?;
    let upperdir = fd_path(upper);
    let workdir = fd_path(work);
    validate_overlay_mount_dir(root, "container root")?;

    let options = format!(
        "lowerdir={},upperdir={},workdir={}",
        overlay_option_path(&lowerdir, "rootfs lowerdir")?,
        overlay_option_path(&upperdir, "rootfs overlay upperdir")?,
        overlay_option_path(&workdir, "rootfs overlay workdir")?
    );

    mount(
        Some("overlay"),
        root,
        Some("overlay"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        Some(options.as_str()),
    )
    .map_err(|e| {
        NucleusError::FilesystemError(format!(
            "Failed to overlay mount rootfs {:?} -> {:?}: {}",
            lowerdir, root, e
        ))
    })?;

    bind_mount_rootfs_store_paths(root, rootfs_path)?;

    Ok(())
}

fn validate_overlay_mount_dir(path: &Path, label: &str) -> Result<PathBuf> {
    let metadata = std::fs::symlink_metadata(path).map_err(|e| {
        NucleusError::FilesystemError(format!("Failed to stat {} {:?}: {}", label, path, e))
    })?;
    if metadata.file_type().is_symlink() {
        return Err(NucleusError::FilesystemError(format!(
            "{} must not be a symlink: {:?}",
            label, path
        )));
    }
    if !metadata.is_dir() {
        return Err(NucleusError::FilesystemError(format!(
            "{} must be a directory: {:?}",
            label, path
        )));
    }
    std::fs::canonicalize(path).map_err(|e| {
        NucleusError::FilesystemError(format!(
            "Failed to canonicalize {} {:?}: {}",
            label, path, e
        ))
    })
}

fn overlay_option_path(path: &Path, label: &str) -> Result<String> {
    let rendered = path.to_str().ok_or_else(|| {
        NucleusError::FilesystemError(format!("{} path is not valid UTF-8: {:?}", label, path))
    })?;
    if rendered.contains(',') || rendered.contains(':') {
        return Err(NucleusError::FilesystemError(format!(
            "{} path contains a character unsupported in overlay mount options: {}",
            label, rendered
        )));
    }
    Ok(rendered.to_string())
}

fn bind_mount_rootfs_store_paths(root: &Path, rootfs_path: &Path) -> Result<()> {
    bind_store_paths(root, &super::RootfsSources::load(rootfs_path)?)
}

fn bind_store_paths(root: &Path, sources: &super::RootfsSources) -> Result<()> {
    for source in &sources.store_paths {
        let relative = source.strip_prefix("/").expect("validated store path");
        let target = mount_target(root, relative, source.is_dir())?;
        bind_tree(source, &target, source.is_dir(), READ_ONLY)?;
    }
    Ok(())
}

// Nix binaries refer to store paths. The sibling /nix/var holds host daemon state.
const AGENT_HOST_PATHS: &[&str] = &["/bin", "/usr", "/lib", "/lib64", "/nix/store"];

/// Bind mount essential host directories into container
///
/// This allows host binaries to be accessible inside the container.
/// Used in agent mode. Production mode should use bind_mount_rootfs() instead.
pub fn bind_mount_host_paths(root: &Path, best_effort: bool) -> Result<()> {
    info!("Bind mounting host paths into container");

    for &host_path in AGENT_HOST_PATHS {
        let host = Path::new(host_path);

        // Only mount if the path exists on the host
        if !host.exists() {
            debug!("Skipping {} (not present on host)", host_path);
            continue;
        }

        let target = mount_target(root, Path::new(host_path.trim_start_matches('/')), true)?;
        // A failed detached bind cannot leave a writable mount behind.
        if let Err(error) = bind_tree(host, &target, true, READ_ONLY) {
            if !best_effort {
                return Err(error);
            }
            warn!("Skipping unavailable host bind {host_path}: {error}");
        }
    }

    Ok(())
}

/// H7: Sensitive host paths that must not be bind-mounted into containers.
const DENIED_BIND_MOUNT_SOURCES_EXACT: &[&str] = &["/"];

/// Sensitive host subtrees that must not be exposed to a container at all.
const DENIED_BIND_MOUNT_SOURCE_PREFIXES: &[&str] = &[
    "/boot",
    "/dev",
    "/etc",
    "/home",
    "/proc",
    "/root",
    "/run",
    "/sys",
    "/var/log",
    "/var/run",
    "/var/lib",
    "/var/spool",
    "/nix/var",
    "/tmp",
];

/// Sensitive host paths still denied for explicit provider config mounts.
///
/// Provider config mounts intentionally allow specific host-home credential
/// directories (for example `$HOME/.aws`) that generic volumes reject, but they
/// must not become a broad host filesystem escape hatch.
const DENIED_PROVIDER_CONFIG_SOURCE_EXACT: &[&str] = &["/", "/home", "/root"];

const DENIED_PROVIDER_CONFIG_SOURCE_PREFIXES: &[&str] = &[
    "/boot",
    "/dev",
    "/etc",
    "/proc",
    "/run",
    "/sys",
    "/var/log",
    "/var/run",
    "/var/lib",
    "/var/spool",
    "/nix/var",
    "/tmp",
];

/// Container destinations where user-supplied volumes must not be mounted.
///
/// These paths carry trusted runtime/rootfs state. Allowing a volume over them
/// would let a caller replace attested container contents or pseudo-filesystems
/// after validation has completed.
const RESERVED_VOLUME_DESTINATION_PREFIXES: &[&str] = &[
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/lib",
    "/lib64",
    "/nix",
    "/proc",
    "/run/secrets",
    "/sbin",
    "/sys",
    "/tmp",
    "/usr",
];

fn normalize_bind_mount_source_for_policy(source: &Path) -> Result<PathBuf> {
    if !source.is_absolute() {
        return Err(NucleusError::ConfigError(format!(
            "Bind mount source must be absolute: {:?}",
            source
        )));
    }

    let mut normalized = PathBuf::from("/");

    for component in source.components() {
        match component {
            Component::RootDir => {}
            Component::CurDir => {}
            Component::Normal(part) => normalized.push(part),
            Component::ParentDir => {
                normalized.pop();
                if normalized.as_os_str().is_empty() {
                    normalized.push("/");
                }
            }
            Component::Prefix(_) => {
                return Err(NucleusError::ConfigError(format!(
                    "Unsupported bind mount source prefix: {:?}",
                    source
                )));
            }
        }
    }

    Ok(normalized)
}

fn reject_denied_bind_mount_source(source: &Path) -> Result<()> {
    for denied in DENIED_BIND_MOUNT_SOURCES_EXACT {
        if source == Path::new(denied) {
            return Err(NucleusError::ConfigError(format!(
                "Bind mount source '{}' is a sensitive host path and cannot be mounted into containers",
                source.display()
            )));
        }
    }

    for denied in DENIED_BIND_MOUNT_SOURCE_PREFIXES {
        let denied_path = Path::new(denied);
        if denied_path.starts_with(source) || source.starts_with(denied_path) {
            return Err(NucleusError::ConfigError(format!(
                "Bind mount source '{}' is under sensitive host path '{}' and cannot be mounted into containers",
                source.display(),
                denied
            )));
        }
    }

    Ok(())
}

fn reject_denied_provider_config_source(source: &Path) -> Result<()> {
    for denied in DENIED_PROVIDER_CONFIG_SOURCE_EXACT {
        if source == Path::new(denied) {
            return Err(NucleusError::ConfigError(format!(
                "Provider config source '{}' is too broad; mount a specific provider config file or directory",
                source.display()
            )));
        }
    }

    if source.parent() == Some(Path::new("/home")) {
        return Err(NucleusError::ConfigError(format!(
            "Provider config source '{}' is a whole host home directory; mount a specific provider config subdirectory",
            source.display()
        )));
    }

    for denied in DENIED_PROVIDER_CONFIG_SOURCE_PREFIXES {
        let denied_path = Path::new(denied);
        if denied_path.starts_with(source) || source.starts_with(denied_path) {
            return Err(NucleusError::ConfigError(format!(
                "Provider config source '{}' is under sensitive host path '{}' and cannot be mounted into containers",
                source.display(),
                denied
            )));
        }
    }

    Ok(())
}

/// Validate bind-mount source policy without requiring the source to exist.
///
/// Topology persistent volumes use this before creating missing host paths, so
/// sensitive host locations are rejected before any mkdir/chown side effects.
pub fn validate_bind_mount_source_policy(source: &Path) -> Result<PathBuf> {
    let normalized = normalize_bind_mount_source_for_policy(source)?;
    reject_denied_bind_mount_source(&normalized)?;
    Ok(normalized)
}

/// Validate that a bind mount source exists and is not a sensitive host path or subtree.
pub fn validate_bind_mount_source(source: &Path) -> Result<()> {
    pin_volume_source(source).map(drop)
}

pub(crate) fn pin_volume_source(source: &Path) -> Result<OwnedFd> {
    validate_bind_mount_source_policy(source)?;
    pin_checked_source(source, reject_denied_bind_mount_source)
}

pub(crate) fn pin_provider_source(source: &Path) -> Result<OwnedFd> {
    reject_denied_provider_config_source(&normalize_bind_mount_source_for_policy(source)?)?;
    pin_checked_source(source, reject_denied_provider_config_source)
}

/// Host subtrees that stay off limits even for a caller-owned volume.
///
/// The shared and per-user data trees (`/home`, `/tmp`, `/run`, `/var/lib`)
/// are deliberately absent: a caller-owned volume may live under them.
const DENIED_CALLER_OWNED_SOURCE_PREFIXES: &[&str] = &[
    "/boot",
    "/dev",
    "/etc",
    "/proc",
    "/root",
    "/sys",
    "/var/log",
    "/var/run",
    "/var/spool",
    "/nix/var",
    // Nucleus' own state when run as root: container records, runtime
    // mounts, signing keys. Rootless locations are resolved at run time by
    // `nucleus_private_paths`.
    "/var/lib/nucleus",
    "/run/nucleus",
    "/run/nucleus-gvisor",
];

/// Where this caller's Nucleus keeps state that a workload must never see:
/// container records, gVisor artifacts, and the image and checkpoint keys.
///
/// These are the rootless counterparts of the fixed `/var/lib/nucleus` and
/// `/run/nucleus` entries. They live in directories the caller owns, so the
/// ownership test alone would admit them.
fn nucleus_private_paths() -> Vec<PathBuf> {
    let uid = nix::unistd::Uid::effective().as_raw();
    let mut paths = vec![
        PathBuf::from(format!("/tmp/nucleus-{uid}")),
        std::env::temp_dir().join(format!("nucleus-gvisor-{uid}")),
        PathBuf::from("/tmp/nucleus-checkpoint-hmac.key"),
    ];
    if let Some(runtime) = dirs::runtime_dir() {
        paths.extend([runtime.join("nucleus"), runtime.join("nucleus-gvisor")]);
    }
    if let Some(data) = dirs::data_local_dir() {
        paths.push(data.join("nucleus"));
    }
    if let Some(home) = dirs::home_dir() {
        paths.push(home.join(".nucleus"));
    }
    // Operator-chosen locations for the same state.
    paths.extend(
        [
            "NUCLEUS_STATE_DIR",
            "NUCLEUS_GVISOR_ARTIFACT_BASE",
            crate::image::IMAGE_SIGNING_KEY_ENV,
            crate::image::IMAGE_VERIFY_KEY_ENV,
        ]
        .into_iter()
        .filter_map(std::env::var_os)
        .filter(|value| !value.is_empty())
        .filter_map(|value| std::path::absolute(value).ok()),
    );
    // Match however the caller spelled the source: compare the resolved
    // form of each location as well.
    let resolved: Vec<_> = paths
        .iter()
        .filter_map(|path| path.canonicalize().ok())
        .collect();
    paths.extend(resolved);
    paths
}

/// Refuse a caller-owned volume that would expose `private`, or part of it.
pub(crate) fn reject_overlap_with_private_path(source: &Path, private: &Path) -> Result<()> {
    if private.starts_with(source) || source.starts_with(private) {
        return Err(NucleusError::ConfigError(format!(
            "Caller-owned volume source '{}' would expose Nucleus state at '{}'",
            source.display(),
            private.display()
        )));
    }
    Ok(())
}

/// Shared parents whose own contents belong to many owners. A caller-owned
/// volume must be a directory or a file strictly below them.
const SHARED_CALLER_OWNED_SOURCE_PARENTS: &[&str] =
    &["/home", "/tmp", "/var/tmp", "/var/lib", "/run/user"];

/// Parents whose direct children are a whole user's files (a home directory,
/// an XDG runtime directory with its session sockets), never one mount.
const PER_USER_ROOT_PARENTS: &[&str] = &["/home", "/run/user"];

/// Proof that a bind source was verified as a directory or a file the caller owns.
///
/// Only [`verify_caller_owned_volume_source`] creates it, in the launching
/// process, where the caller's host identity is still visible. Later stages
/// run inside a user namespace that renumbers owners, so they match the
/// pinned inode against this record instead of repeating the ownership check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallerOwnedSource {
    dev: u64,
    ino: u64,
}

fn reject_denied_caller_owned_source(source: &Path) -> Result<()> {
    for denied in DENIED_CALLER_OWNED_SOURCE_PREFIXES {
        let denied_path = Path::new(denied);
        if denied_path.starts_with(source) || source.starts_with(denied_path) {
            return Err(NucleusError::ConfigError(format!(
                "Bind mount source '{}' is under sensitive host path '{}' and cannot be mounted into containers",
                source.display(),
                denied
            )));
        }
    }
    for private in nucleus_private_paths() {
        reject_overlap_with_private_path(source, &private)?;
    }
    for shared in SHARED_CALLER_OWNED_SOURCE_PARENTS {
        if Path::new(shared).starts_with(source) {
            return Err(NucleusError::ConfigError(format!(
                "Caller-owned volume source '{}' is a shared host directory; mount a directory you own below it",
                source.display()
            )));
        }
    }
    let per_user_root = PER_USER_ROOT_PARENTS
        .iter()
        .any(|parent| source.parent() == Some(Path::new(parent)))
        || dirs::home_dir().is_some_and(|home| home == source);
    if per_user_root {
        return Err(NucleusError::ConfigError(format!(
            "Caller-owned volume source '{}' is a whole home or runtime directory; mount a specific subdirectory",
            source.display()
        )));
    }
    Ok(())
}

fn pin_caller_owned_source(source: &Path) -> Result<(OwnedFd, libc::stat)> {
    reject_denied_caller_owned_source(&normalize_bind_mount_source_for_policy(source)?)?;
    let fd = open(
        source,
        OFlag::O_PATH | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        NucleusError::ConfigError(format!(
            "Caller-owned volume source {source:?} must be an existing directory or regular file: {e}"
        ))
    })?;
    // The descriptor, not the name, is what gets mounted: apply the policy to
    // where it actually resolved.
    reject_denied_caller_owned_source(&std::fs::read_link(fd_path(&fd))?)?;
    let stat = fstat(&fd)?;
    let kind = SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT;
    if !matches!(kind, SFlag::S_IFREG | SFlag::S_IFDIR) {
        return Err(NucleusError::ConfigError(format!(
            "Caller-owned volume source {source:?} must be an existing directory or regular file"
        )));
    }
    Ok((fd, stat))
}

/// Verify an explicitly caller-owned bind volume source.
///
/// Generic volumes refuse everything under `/home`, `/tmp`, `/run` and
/// `/var/lib`, because those trees mix many owners' data. A caller that marks
/// a volume `caller-owned` vouches for one directory or file of its own there, such
/// as an orchestrator's per-attempt directory. It must be owned by
/// the calling user, must not be world-writable, and must not be a whole home
/// or runtime directory; system trees stay denied as for every volume.
pub fn verify_caller_owned_volume_source(source: &Path) -> Result<CallerOwnedSource> {
    let (_fd, stat) = pin_caller_owned_source(source)?;
    let caller = nix::unistd::Uid::current();
    if stat.st_uid != caller.as_raw() {
        return Err(NucleusError::ConfigError(format!(
            "Caller-owned volume source {source:?} is owned by uid {}, not the calling uid {caller}",
            stat.st_uid
        )));
    }
    if stat.st_mode & 0o002 != 0 {
        return Err(NucleusError::ConfigError(format!(
            "Caller-owned volume source {source:?} is world-writable"
        )));
    }
    Ok(CallerOwnedSource {
        dev: stat.st_dev,
        ino: stat.st_ino,
    })
}

/// Pin a bind volume source under the policy its mount was declared with.
pub(crate) fn pin_bind_volume_source(
    source: &Path,
    caller_owned: Option<&CallerOwnedSource>,
) -> Result<OwnedFd> {
    let Some(verified) = caller_owned else {
        return pin_volume_source(source);
    };
    let (fd, stat) = pin_caller_owned_source(source)?;
    if (stat.st_dev, stat.st_ino) != (verified.dev, verified.ino) {
        return Err(NucleusError::ConfigError(format!(
            "Caller-owned volume source {source:?} changed after it was verified"
        )));
    }
    Ok(fd)
}

/// Where the broker socket appears inside the container.
pub const BROKER_SOCKET_CONTAINER_PATH: &str = "/run/nucleus/broker.sock";

/// A host unix socket handed to the workload as its only way out.
///
/// In broker-socket mode the container keeps a private, interface-less
/// network namespace. The workload reaches the outside world solely by
/// connecting to this one socket, behind which a host-side broker applies
/// its own policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokerSocket {
    host_path: PathBuf,
    dev: u64,
    ino: u64,
}

impl BrokerSocket {
    /// Verify that `host_path` is a unix socket owned by the calling user.
    ///
    /// The inode is recorded so that later launch stages, which run inside a
    /// user namespace, mount exactly the socket verified here.
    pub fn verify(host_path: &Path) -> Result<Self> {
        let (_fd, stat) = Self::open(host_path)?;
        let caller = nix::unistd::Uid::current();
        if stat.st_uid != caller.as_raw() {
            return Err(NucleusError::ConfigError(format!(
                "Broker socket {host_path:?} is owned by uid {}, not the calling uid {caller}",
                stat.st_uid
            )));
        }
        Ok(Self {
            host_path: host_path.to_path_buf(),
            dev: stat.st_dev,
            ino: stat.st_ino,
        })
    }

    pub fn host_path(&self) -> &Path {
        &self.host_path
    }

    fn open(host_path: &Path) -> Result<(OwnedFd, libc::stat)> {
        let denied = |path: &Path| {
            DENIED_CALLER_OWNED_SOURCE_PREFIXES
                .iter()
                .find(|denied| path.starts_with(denied))
                .map_or(Ok(()), |denied| {
                    Err(NucleusError::ConfigError(format!(
                        "Broker socket '{}' is under sensitive host path '{}'",
                        path.display(),
                        denied
                    )))
                })
        };
        denied(&normalize_bind_mount_source_for_policy(host_path)?)?;
        let fd = open(host_path, OFlag::O_PATH | OFlag::O_CLOEXEC, Mode::empty()).map_err(|e| {
            NucleusError::ConfigError(format!("Cannot open broker socket {host_path:?}: {e}"))
        })?;
        denied(&std::fs::read_link(fd_path(&fd))?)?;
        let stat = fstat(&fd)?;
        if SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT != SFlag::S_IFSOCK {
            return Err(NucleusError::ConfigError(format!(
                "Broker socket {host_path:?} is not a unix socket"
            )));
        }
        Ok((fd, stat))
    }

    /// Pin the socket verified at launch.
    pub(crate) fn pin(&self) -> Result<OwnedFd> {
        let (fd, stat) = Self::open(&self.host_path)?;
        if (stat.st_dev, stat.st_ino) != (self.dev, self.ino) {
            return Err(NucleusError::ConfigError(format!(
                "Broker socket {:?} changed after it was verified",
                self.host_path
            )));
        }
        Ok(fd)
    }

    /// Bind the socket into the container root.
    ///
    /// The mount is read-only: connecting needs write permission on the
    /// socket inode, not a writable mount, and nothing else belongs here.
    pub fn mount(&self, root: &Path) -> Result<()> {
        let pinned = self.pin()?;
        let relative = Path::new(BROKER_SOCKET_CONTAINER_PATH)
            .strip_prefix("/")
            .expect("broker socket path is absolute");
        let target = mount_target(root, relative, false)?;
        bind_tree(
            &fd_path(&pinned),
            &target,
            false,
            libc::MOUNT_ATTR_RDONLY
                | libc::MOUNT_ATTR_NODEV
                | libc::MOUNT_ATTR_NOSUID
                | libc::MOUNT_ATTR_NOEXEC,
        )?;
        info!(
            "Mounted broker socket {:?} -> {}",
            self.host_path, BROKER_SOCKET_CONTAINER_PATH
        );
        Ok(())
    }
}

fn pin_checked_source(source: &Path, check: fn(&Path) -> Result<()>) -> Result<OwnedFd> {
    let fd = open(source, OFlag::O_PATH | OFlag::O_CLOEXEC, Mode::empty())?;
    let resolved = std::fs::read_link(fd_path(&fd))?;
    let kind = SFlag::from_bits_truncate(fstat(&fd)?.st_mode);
    if !resolved.is_absolute() || !matches!(kind, SFlag::S_IFREG | SFlag::S_IFDIR) {
        return Err(NucleusError::ConfigError(format!(
            "Expected a regular file or directory at {source:?}"
        )));
    }
    check(&resolved)?;
    Ok(fd)
}

/// Validate that an explicit provider config mount source exists and is narrow.
pub fn validate_provider_config_source(source: &Path) -> Result<()> {
    pin_provider_source(source).map(drop)
}

fn reject_reserved_volume_destination(dest: &Path) -> Result<()> {
    for reserved in RESERVED_VOLUME_DESTINATION_PREFIXES {
        let reserved_path = Path::new(reserved);
        if reserved_path.starts_with(dest) || dest.starts_with(reserved_path) {
            return Err(NucleusError::ConfigError(format!(
                "Volume destination '{}' is reserved for trusted container/runtime paths and cannot be overlaid",
                dest.display()
            )));
        }
    }

    Ok(())
}

/// Normalize and validate a user-supplied volume destination inside the container.
pub fn normalize_volume_destination(dest: &Path) -> Result<PathBuf> {
    let normalized = normalize_container_destination(dest)?;
    reject_reserved_volume_destination(&normalized)?;
    Ok(normalized)
}

/// Secrets may occupy a file below the dedicated secrets mount.
pub fn normalize_secret_destination(dest: &Path) -> Result<PathBuf> {
    let dest = normalize_container_destination(dest)?;
    let secrets = Path::new("/run/secrets");
    if dest == secrets || !dest.starts_with(secrets) {
        reject_reserved_volume_destination(&dest)?;
    }
    Ok(dest)
}

/// Normalize a provider config destination under the configured container home.
///
/// Absolute destinations must already be under `home`. Relative destinations
/// are resolved against `home`. The selected destination may not be the home
/// root itself; provider config mounts must target a file or subdirectory.
pub fn normalize_provider_config_destination(home: &Path, dest: &Path) -> Result<PathBuf> {
    let home = normalize_container_destination(home)?;
    let candidate = if dest.is_absolute() {
        normalize_container_destination(dest)?
    } else {
        let mut relative = PathBuf::new();
        for component in dest.components() {
            match component {
                Component::CurDir => {}
                Component::Normal(part) => relative.push(part),
                Component::ParentDir => {
                    return Err(NucleusError::ConfigError(format!(
                        "Provider config destination must not contain parent traversal: {:?}",
                        dest
                    )));
                }
                Component::RootDir | Component::Prefix(_) => {
                    return Err(NucleusError::ConfigError(format!(
                        "Unsupported provider config destination: {:?}",
                        dest
                    )));
                }
            }
        }
        if relative.as_os_str().is_empty() {
            return Err(NucleusError::ConfigError(format!(
                "Provider config destination must not be empty: {:?}",
                dest
            )));
        }
        normalize_container_destination(&home.join(relative))?
    };

    if candidate == home || !candidate.starts_with(&home) {
        return Err(NucleusError::ConfigError(format!(
            "Provider config destination '{}' must be under configured home '{}'",
            candidate.display(),
            home.display()
        )));
    }

    Ok(candidate)
}

/// Resolve a validated user-supplied volume destination under a host-side root directory.
pub fn resolve_volume_destination(root: &Path, dest: &Path) -> Result<PathBuf> {
    let normalized = normalize_volume_destination(dest)?;
    let relative = normalized.strip_prefix("/").map_err(|_| {
        NucleusError::ConfigError(format!(
            "Volume destination is not absolute after normalization: {:?}",
            normalized
        ))
    })?;
    Ok(root.join(relative))
}

/// Mount persistent bind volumes and ephemeral tmpfs volumes into the container root.
pub fn mount_volumes(root: &Path, volumes: &[crate::container::VolumeMount]) -> Result<()> {
    use crate::container::VolumeSource;

    if volumes.is_empty() {
        return Ok(());
    }

    info!("Mounting {} volume(s) into container", volumes.len());

    for volume in volumes {
        let dest = resolve_volume_destination(root, &volume.dest)?;

        match &volume.source {
            VolumeSource::Bind {
                source,
                caller_owned,
            } => {
                let pinned = pin_bind_volume_source(source, caller_owned.as_ref())?;
                let recursive = fd_path(&pinned).is_dir();
                let target = mount_target(
                    root,
                    dest.strip_prefix(root)
                        .expect("destination resolved under root"),
                    recursive,
                )?;
                let attrs = libc::MOUNT_ATTR_NODEV
                    | libc::MOUNT_ATTR_NOSUID
                    | if volume.read_only {
                        libc::MOUNT_ATTR_RDONLY
                    } else {
                        0
                    };
                bind_tree(&fd_path(&pinned), &target, recursive, attrs)?;

                info!(
                    "Mounted bind volume {:?} -> {:?} ({})",
                    source,
                    volume.dest,
                    if volume.read_only { "ro" } else { "rw" }
                );
            }
            VolumeSource::Tmpfs { size } => {
                let target = mount_target(
                    root,
                    dest.strip_prefix(root)
                        .expect("destination resolved under root"),
                    true,
                )?;
                let dest = fd_path(&target);

                // M8: Validate size parameter to prevent option injection.
                // Only allow digits, optionally followed by K/M/G suffix.
                if let Some(value) = size.as_ref() {
                    let valid = value
                        .chars()
                        .all(|c| c.is_ascii_digit() || "kKmMgG".contains(c));
                    if !valid || value.is_empty() {
                        return Err(NucleusError::FilesystemError(format!(
                            "Invalid tmpfs size value '{}': only digits with optional K/M/G suffix allowed",
                            value
                        )));
                    }
                }

                // M7: Default to 64MB instead of half of physical RAM to
                // prevent memory DoS from unbounded tmpfs volumes.
                let mount_data = size
                    .as_ref()
                    .map(|value| format!("size={},mode=0700", value))
                    .unwrap_or_else(|| "size=64M,mode=0700".to_string());

                let mut flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV;
                if volume.read_only {
                    flags |= MsFlags::MS_RDONLY;
                }
                mount(
                    Some("tmpfs"),
                    &dest,
                    Some("tmpfs"),
                    flags,
                    Some(mount_data.as_str()),
                )
                .map_err(|e| {
                    NucleusError::FilesystemError(format!(
                        "Failed to mount tmpfs volume at {:?}: {}",
                        dest, e
                    ))
                })?;

                info!(
                    "Mounted tmpfs volume at {:?}{}{}",
                    volume.dest,
                    size.as_ref()
                        .map(|value| format!(" (size={})", value))
                        .unwrap_or_default(),
                    if volume.read_only { " (ro)" } else { "" }
                );
            }
        }
    }

    Ok(())
}

/// Mount the private sandbox home tmpfs.
pub fn mount_home_tmpfs(
    root: &Path,
    home: &Path,
    identity: &crate::container::ProcessIdentity,
) -> Result<()> {
    let dest = resolve_container_destination(root, home)?;
    let target = mount_target(
        root,
        dest.strip_prefix(root)
            .expect("destination resolved under root"),
        true,
    )?;
    let dest = fd_path(&target);
    let mount_data = format!(
        "size=256M,mode=0700,uid={},gid={}",
        identity.uid, identity.gid
    );
    mount(
        Some("tmpfs"),
        &dest,
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        Some(mount_data.as_str()),
    )
    .map_err(|e| {
        NucleusError::FilesystemError(format!(
            "Failed to mount sandbox home tmpfs at {:?}: {}",
            dest, e
        ))
    })?;

    info!("Mounted sandbox home tmpfs at {:?}", home);
    Ok(())
}

/// Mount explicit provider CLI config paths under the sandbox home.
pub fn mount_provider_configs(
    root: &Path,
    home: &Path,
    provider_configs: &[crate::container::ProviderConfigMount],
) -> Result<()> {
    if provider_configs.is_empty() {
        return Ok(());
    }

    info!(
        "Mounting {} provider config path(s) into sandbox home",
        provider_configs.len()
    );

    for provider_config in provider_configs {
        let pinned = pin_provider_source(&provider_config.source)?;
        let canonical_source = fd_path(&pinned);
        let metadata = std::fs::metadata(&canonical_source)?;
        let container_dest = normalize_provider_config_destination(home, &provider_config.dest)?;
        let dest = resolve_container_destination(root, &container_dest)?;

        let target = mount_target(
            root,
            dest.strip_prefix(root)
                .expect("destination resolved under root"),
            metadata.is_dir(),
        )?;
        let attrs = libc::MOUNT_ATTR_NODEV
            | libc::MOUNT_ATTR_NOSUID
            | libc::MOUNT_ATTR_NOEXEC
            | if provider_config.read_only {
                libc::MOUNT_ATTR_RDONLY
            } else {
                0
            };
        bind_tree(&canonical_source, &target, metadata.is_dir(), attrs)?;
        info!(
            "Mounted provider config {:?} -> {:?} ({})",
            canonical_source,
            container_dest,
            if provider_config.read_only {
                "ro"
            } else {
                "rw"
            }
        );
    }

    Ok(())
}

/// Mount the first-class workspace into the container root.
pub fn mount_workspace(root: &Path, workspace: &crate::container::WorkspaceConfig) -> Result<()> {
    let Some(source) = workspace.effective_host_path() else {
        return Ok(());
    };

    let pinned = if workspace.mode == crate::container::WorkspaceMode::CopyInOut {
        open(
            source,
            OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )?
    } else {
        super::pin_workspace_source(source)?
    };
    let dest = resolve_container_destination(root, &workspace.container_path)?;
    let target = mount_target(
        root,
        dest.strip_prefix(root)
            .expect("destination resolved under root"),
        true,
    )?;
    let attrs = libc::MOUNT_ATTR_NODEV
        | libc::MOUNT_ATTR_NOSUID
        | if workspace.is_read_only() {
            libc::MOUNT_ATTR_RDONLY
        } else {
            0
        }
        | if workspace.allow_execute {
            0
        } else {
            libc::MOUNT_ATTR_NOEXEC
        };
    bind_tree(&fd_path(&pinned), &target, true, attrs)?;

    info!(
        "Mounted workspace {:?} -> {:?} (mode={:?}, exec={})",
        source, workspace.container_path, workspace.mode, workspace.allow_execute
    );

    Ok(())
}

/// Mount a fresh PID-only procfs and verify the effective view before pivot.
pub fn mount_procfs(proc_path: &Path, read_only: bool) -> Result<()> {
    let mut flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
    if read_only {
        flags |= MsFlags::MS_RDONLY;
    }
    mount(
        Some("proc"),
        proc_path,
        Some("proc"),
        flags,
        Some("hidepid=2,subset=pid"),
    )
    .map_err(|e| {
        NucleusError::FilesystemError(format!(
            "Cannot mount PID-only procfs at {proc_path:?}: {e}"
        ))
    })?;

    let info = std::fs::read_to_string("/proc/self/mountinfo")?;
    let verified = info.lines().any(|line| {
        let Some((left, right)) = line.split_once(" - ") else {
            return false;
        };
        let mut fields = right.split_ascii_whitespace();
        let Some(point) = left.split_ascii_whitespace().nth(4) else {
            return false;
        };
        if Path::new(&decode_mountinfo_field(point)) != proc_path || fields.next() != Some("proc") {
            return false;
        }
        fields.nth(1).is_some_and(|opts| {
            opts.split(',')
                .any(|v| matches!(v, "hidepid=2" | "hidepid=invisible"))
                && opts.split(',').any(|v| v == "subset=pid")
        })
    });
    if !verified {
        return Err(NucleusError::FilesystemError(format!(
            "Missing required procfs mount options at {proc_path:?}"
        )));
    }
    verify_proc_masks(proc_path)
}

/// Paths to mask with /dev/null (files) – matches OCI runtime spec masked paths.
/// Exposed for testing; the canonical list of sensitive /proc entries that must
/// be hidden from container processes.
pub const PROC_NULL_MASKED: &[&str] = &[
    "interrupts",
    "kmsg",
    "kallsyms",
    "kcore",
    "sched_debug",
    "timer_list",
    "timer_stats",
    "keys",
    "latency_stats",
    "config.gz",
    "sysrq-trigger",
    "kpagecount",
    "kpageflags",
    "kpagecgroup",
];

/// Paths to remount read-only – matches OCI runtime spec readonlyPaths.
pub const PROC_READONLY_PATHS: &[&str] = &["bus", "fs", "irq", "sys"];

/// Paths to mask with empty tmpfs (directories).
pub const PROC_TMPFS_MASKED: &[&str] = &["acpi", "scsi", "asound", "sysvipc"];

/// A PID-only procfs omits global kernel files entirely. Check the effective
/// view after mounting, including entries that previously required overmounts.
fn verify_proc_masks(proc_path: &Path) -> Result<()> {
    for name in PROC_NULL_MASKED
        .iter()
        .chain(PROC_TMPFS_MASKED)
        .chain(PROC_READONLY_PATHS)
    {
        let path = proc_path.join(name);
        match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
            Ok(_) => {
                return Err(NucleusError::FilesystemError(format!(
                    "Global procfs entry visible at {path:?}"
                )))
            }
        }
    }
    Ok(())
}

/// Switch to new root filesystem using pivot_root or chroot
///
/// This implements the transition: populated -> pivoted
/// Fails closed if root switching cannot be established.
pub fn switch_root(new_root: &Path, allow_chroot_fallback: bool) -> Result<()> {
    info!("Switching root to {:?}", new_root);

    match pivot_root_impl(new_root) {
        Ok(()) => {
            info!("Successfully switched root using pivot_root");
            Ok(())
        }
        Err(e) => {
            if allow_chroot_fallback {
                warn!(
                    "pivot_root failed ({}), falling back to chroot due to explicit \
                     configuration",
                    e
                );
                chroot_impl(new_root)
            } else {
                Err(NucleusError::PivotRootError(format!(
                    "pivot_root failed: {}. chroot fallback is disabled by default; use \
                     --allow-chroot-fallback to allow weaker isolation",
                    e
                )))
            }
        }
    }
}

/// Implement root switch using pivot_root(2)
///
/// pivot_root is preferred over chroot because:
/// - More secure (old root can be unmounted)
/// - Works better with mount namespaces
fn pivot_root_impl(new_root: &Path) -> Result<()> {
    use nix::unistd::pivot_root;

    // pivot_root requires new_root to be a mount point
    // and old_root to be under new_root

    // Stack the old root on the new one, avoiding an image-controlled put_old path.
    nix::unistd::chdir(new_root)?;
    pivot_root(".", ".")
        .map_err(|e| NucleusError::PivotRootError(format!("pivot_root syscall failed: {e}")))?;
    nix::mount::umount2(".", nix::mount::MntFlags::MNT_DETACH)?;
    nix::unistd::chdir("/")?;
    Ok(())
}

/// Implement root switch using chroot(2)
///
/// chroot is less secure than pivot_root but works in more situations
fn chroot_impl(new_root: &Path) -> Result<()> {
    fn close_non_stdio_fds_after_chroot() -> Result<()> {
        // Any pre-chroot fd can still reach outside the jail, so close every
        // non-stdio descriptor before continuing setup inside the fallback root.
        let ret = unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) };
        if ret == 0 {
            return Ok(());
        }

        let max_fd = match unsafe { libc::sysconf(libc::_SC_OPEN_MAX) } {
            n if n > 3 && n <= i32::MAX as libc::c_long => n as i32,
            _ => 1024,
        };

        for fd in 3..max_fd {
            if unsafe { libc::close(fd) } != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() != Some(libc::EBADF) {
                    return Err(NucleusError::PivotRootError(format!(
                        "Failed to close inherited fd {} after chroot: {}",
                        fd, err
                    )));
                }
            }
        }

        Ok(())
    }

    chroot(new_root)
        .map_err(|e| NucleusError::PivotRootError(format!("chroot syscall failed: {}", e)))?;

    // Change to new root
    std::env::set_current_dir("/")
        .map_err(|e| NucleusError::PivotRootError(format!("Failed to chdir to /: {}", e)))?;

    close_non_stdio_fds_after_chroot()?;

    // L3: Drop CAP_SYS_CHROOT after chroot to prevent escape via nested chroot.
    if let Err(e) = caps::drop(
        None,
        caps::CapSet::Bounding,
        caps::Capability::CAP_SYS_CHROOT,
    ) {
        debug!(
            "Could not drop CAP_SYS_CHROOT after chroot: {} (may not be present)",
            e
        );
    }
    if let Err(e) = caps::drop(
        None,
        caps::CapSet::Effective,
        caps::Capability::CAP_SYS_CHROOT,
    ) {
        debug!(
            "Could not drop effective CAP_SYS_CHROOT: {} (may not be present)",
            e
        );
    }
    if let Err(e) = caps::drop(
        None,
        caps::CapSet::Permitted,
        caps::Capability::CAP_SYS_CHROOT,
    ) {
        debug!(
            "Could not drop permitted CAP_SYS_CHROOT: {} (may not be present)",
            e
        );
    }

    info!("Successfully switched root using chroot (CAP_SYS_CHROOT dropped)");

    Ok(())
}

/// Mount secret files into the container root.
///
/// Each secret is bind-mounted read-only from its source to the destination
/// path inside the container. Intermediate directories are created as needed.
pub fn mount_secrets(root: &Path, secrets: &[crate::container::SecretMount]) -> Result<()> {
    if secrets.is_empty() {
        return Ok(());
    }

    info!("Mounting {} secret(s) into container", secrets.len());

    for secret in secrets {
        let source_fd = open(
            &secret.source,
            OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| {
            NucleusError::FilesystemError(format!(
                "Failed to open secret source {:?} with O_NOFOLLOW: {}",
                secret.source, e
            ))
        })?;
        let source_stat = fstat(&source_fd).map_err(|e| {
            NucleusError::FilesystemError(format!(
                "Failed to stat secret source {:?}: {}",
                secret.source, e
            ))
        })?;
        let source_kind = SFlag::from_bits_truncate(source_stat.st_mode);
        let source_is_file = source_kind == SFlag::S_IFREG;
        let source_is_dir = source_kind == SFlag::S_IFDIR;
        if !source_is_file && !source_is_dir {
            return Err(NucleusError::FilesystemError(format!(
                "Secret source {:?} must be a regular file or directory",
                secret.source
            )));
        }
        let source_fd_path = PathBuf::from(format!("/proc/self/fd/{}", source_fd.as_raw_fd()));

        // Destination inside container root
        let dest =
            resolve_container_destination(root, &normalize_secret_destination(&secret.dest)?)?;

        let target = mount_target(
            root,
            dest.strip_prefix(root)
                .expect("destination resolved under root"),
            source_is_dir,
        )?;
        bind_tree(
            &source_fd_path,
            &target,
            source_is_dir,
            READ_ONLY | libc::MOUNT_ATTR_NOEXEC,
        )?;
        debug!(
            "Mounted secret {:?} -> {:?} (mode {:04o})",
            secret.source, secret.dest, secret.mode
        );
    }

    Ok(())
}

/// Mount secrets onto a dedicated in-memory tmpfs instead of bind-mounting host paths.
///
/// Creates a per-container tmpfs at `<root>/run/secrets` with MS_NOEXEC | MS_NOSUID | MS_NODEV,
/// copies secret contents into it, then zeros the read buffer. This ensures secrets
/// never reference host-side files after setup and are never persisted to disk.
pub fn mount_secrets_inmemory(
    root: &Path,
    secrets: &[crate::container::SecretMount],
    identity: &crate::container::ProcessIdentity,
) -> Result<()> {
    if secrets.is_empty() {
        return Ok(());
    }

    info!("Mounting {} secret(s) on in-memory tmpfs", secrets.len());

    let target = mount_target(root, Path::new("run/secrets"), true)?;
    // Open the new tmpfs itself before moving it onto the pinned image target.
    // The setup writer never reopens a pathname through a writable host bind.
    use std::os::unix::fs::PermissionsExt;
    let stage = tempfile::Builder::new()
        .prefix("nucleus-secrets-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(
            root.parent()
                .ok_or_else(|| NucleusError::FilesystemError("Missing runtime parent".into()))?,
        )?;
    mount(
        Some("tmpfs"),
        stage.path(),
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        Some("size=16m,mode=0700"),
    )?;
    let secrets_fd = mount_target(stage.path(), Path::new(""), true)?;
    if let Err(e) = mount(
        Some(stage.path()),
        &fd_path(&target),
        None::<&str>,
        MsFlags::MS_MOVE,
        None::<&str>,
    ) {
        let _ = nix::mount::umount2(stage.path(), nix::mount::MntFlags::MNT_DETACH);
        return Err(e.into());
    }
    let secrets_dir = fd_path(&secrets_fd);
    if !identity.is_root() {
        nix::unistd::chown(
            &secrets_dir,
            Some(nix::unistd::Uid::from_raw(identity.uid)),
            Some(nix::unistd::Gid::from_raw(identity.gid)),
        )
        .map_err(|e| {
            let _ = nix::mount::umount2(&secrets_dir, nix::mount::MntFlags::MNT_DETACH);

            NucleusError::FilesystemError(format!(
                "Failed to set /run/secrets owner to {}:{}: {}",
                identity.uid, identity.gid, e
            ))
        })?;
    }

    // Detach the private tmpfs if any secret fails.
    let result = mount_secrets_inmemory_inner(&secrets_dir, root, secrets, identity);
    if let Err(ref e) = result {
        let _ = nix::mount::umount2(&secrets_dir, nix::mount::MntFlags::MNT_DETACH);

        return Err(NucleusError::FilesystemError(format!(
            "Secret mount failed (rolled back): {}",
            e
        )));
    }

    info!("All secrets mounted on in-memory tmpfs");
    Ok(())
}

fn mount_secrets_inmemory_inner(
    secrets_dir: &Path,
    root: &Path,
    secrets: &[crate::container::SecretMount],
    identity: &crate::container::ProcessIdentity,
) -> Result<()> {
    for secret in secrets {
        let mut content = read_regular_file_nofollow(&secret.source)?;

        // Determine destination path inside the secrets tmpfs
        let dest = resolve_container_destination(
            secrets_dir,
            &normalize_secret_destination(&secret.dest)?,
        )?;

        // Create parent directories within the tmpfs
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                NucleusError::FilesystemError(format!(
                    "Failed to create secret parent dir {:?}: {}",
                    parent, e
                ))
            })?;
        }

        // Write secret content to tmpfs
        std::fs::write(&dest, &content).map_err(|e| {
            NucleusError::FilesystemError(format!("Failed to write secret to {:?}: {}", dest, e))
        })?;

        // Set permissions
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(secret.mode);
            std::fs::set_permissions(&dest, perms).map_err(|e| {
                NucleusError::FilesystemError(format!(
                    "Failed to set permissions on secret {:?}: {}",
                    dest, e
                ))
            })?;
        }

        if !identity.is_root() {
            nix::unistd::chown(
                &dest,
                Some(nix::unistd::Uid::from_raw(identity.uid)),
                Some(nix::unistd::Gid::from_raw(identity.gid)),
            )
            .map_err(|e| {
                NucleusError::FilesystemError(format!(
                    "Failed to set permissions owner on secret {:?} to {}:{}: {}",
                    dest, identity.uid, identity.gid, e
                ))
            })?;
        }

        // Zero the in-memory buffer
        zeroize::Zeroize::zeroize(&mut content);
        drop(content);

        // Also bind-mount the secret to its expected container path for compatibility
        let container_dest =
            resolve_container_destination(root, &normalize_secret_destination(&secret.dest)?)?;
        if container_dest != dest {
            let target = mount_target(
                root,
                container_dest
                    .strip_prefix(root)
                    .expect("destination resolved under root"),
                false,
            )?;
            bind_tree(&dest, &target, false, READ_ONLY | libc::MOUNT_ATTR_NOEXEC)?;
        }

        debug!(
            "Secret {:?} -> {:?} (in-memory tmpfs, mode {:04o})",
            secret.source, secret.dest, secret.mode
        );
    }

    Ok(())
}

#[cfg(test)]
pub(crate) fn volume_test_dir() -> tempfile::TempDir {
    let candidates = [
        std::env::temp_dir(),
        std::env::current_dir().unwrap(),
        PathBuf::from("/var/tmp"),
    ];
    candidates
        .iter()
        .filter(|dir| validate_bind_mount_source_policy(dir).is_ok())
        .find_map(|dir| tempfile::tempdir_in(dir).ok())
        .expect("writable directory allowed as a volume source")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::filesystem::ROOTFS_STORE_PATHS_FILE;
    use std::os::unix::fs::symlink;

    #[test]
    fn agent_host_binds_only_the_store_under_nix() {
        assert!(AGENT_HOST_PATHS.contains(&"/nix/store"));
        for path in AGENT_HOST_PATHS {
            assert!(!Path::new("/nix/var").starts_with(path));
            if Path::new(path).starts_with("/nix") {
                assert_eq!(*path, "/nix/store");
            }
        }
    }

    /// A caller-owned scratch directory under a tree generic volumes refuse.
    fn caller_owned_scratch() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir();
        let dir = tempfile::Builder::new()
            .prefix("nucleus-owned-")
            .tempdir_in(&base)
            .unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[test]
    fn caller_owned_volume_admits_a_directory_the_caller_owns() {
        let dir = caller_owned_scratch();
        let source = dir.path().canonicalize().unwrap();
        let verified = verify_caller_owned_volume_source(&source).unwrap();
        pin_bind_volume_source(&source, Some(&verified)).unwrap();
        if source.starts_with("/tmp") {
            // The same directory stays refused without the explicit option.
            assert!(pin_bind_volume_source(&source, None).is_err());
        }
    }

    #[test]
    fn caller_owned_volume_still_refuses_shared_and_system_paths() {
        let uid = nix::unistd::Uid::current();
        let runtime_dir = format!("/run/user/{uid}");
        for path in [
            "/",
            "/home",
            "/home/alice",
            "/tmp",
            "/var",
            "/var/lib",
            "/run",
            "/run/user",
            runtime_dir.as_str(),
            "/etc/ssl",
            "/proc/self",
            "/root/work",
            "/var/lib/nucleus/containers",
            "/run/nucleus/x",
            "/var/log/app",
        ] {
            assert!(
                verify_caller_owned_volume_source(Path::new(path)).is_err(),
                "{path} must not be accepted as a caller-owned volume"
            );
        }
        if let Some(home) = dirs::home_dir() {
            assert!(verify_caller_owned_volume_source(&home).is_err());
        }
    }

    #[test]
    fn caller_owned_volume_refuses_rootless_nucleus_state() {
        // Rootless state lives in directories the caller owns, so only the
        // explicit exclusion keeps it out of a workload's reach.
        let private = nucleus_private_paths();
        let uid = nix::unistd::Uid::effective().as_raw();
        assert!(private.contains(&PathBuf::from(format!("/tmp/nucleus-{uid}"))));
        for dir in [dirs::runtime_dir(), dirs::data_local_dir()]
            .into_iter()
            .flatten()
        {
            assert!(private.contains(&dir.join("nucleus")), "{dir:?}");
        }
        if let Some(home) = dirs::home_dir() {
            assert!(private.contains(&home.join(".nucleus")));
        }

        let state = Path::new("/srv/agent/nucleus-state");
        for source in [
            "/srv/agent/nucleus-state",
            "/srv/agent/nucleus-state/containers",
            // An ancestor exposes the state just as well.
            "/srv/agent",
        ] {
            let err = reject_overlap_with_private_path(Path::new(source), state).unwrap_err();
            assert!(err.to_string().contains("Nucleus state"), "{err}");
        }
        reject_overlap_with_private_path(Path::new("/srv/agent/attempts/1"), state).unwrap();
        reject_overlap_with_private_path(Path::new("/srv/agent/nucleus-state-2"), state).unwrap();
    }

    #[test]
    fn caller_owned_volume_refuses_a_real_state_directory() {
        let dir = caller_owned_scratch();
        let state = dir.path().join("state");
        std::fs::create_dir(&state).unwrap();
        let attempt = dir.path().join("attempt");
        std::fs::create_dir(&attempt).unwrap();
        let state = state.canonicalize().unwrap();

        // Exercised through the same check the verifier runs for each
        // resolved private path.
        let records = state.join("records");
        std::fs::create_dir(&records).unwrap();
        assert!(reject_overlap_with_private_path(&records, &state).is_err());
        assert!(reject_overlap_with_private_path(&attempt.canonicalize().unwrap(), &state).is_ok());
    }

    #[test]
    fn caller_owned_volume_requires_a_private_directory_or_file() {
        let dir = caller_owned_scratch();
        let file = dir.path().join("file");
        std::fs::write(&file, b"x").unwrap();
        let verified = verify_caller_owned_volume_source(&file).unwrap();
        pin_bind_volume_source(&file, Some(&verified)).unwrap();
        std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o666))
            .unwrap();
        let err = verify_caller_owned_volume_source(&file).unwrap_err();
        assert!(err.to_string().contains("world-writable"), "{err}");

        let socket = dir.path().join("socket");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let missing = dir.path().join("missing");
        for path in [&socket, &missing] {
            let err = verify_caller_owned_volume_source(path).unwrap_err();
            assert!(
                err.to_string().contains("directory or regular file"),
                "{err}"
            );
        }

        let open = dir.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::os::unix::fs::PermissionsExt::from_mode(0o777))
            .unwrap();
        let err = verify_caller_owned_volume_source(&open).unwrap_err();
        assert!(err.to_string().contains("world-writable"), "{err}");

        if !nix::unistd::Uid::current().is_root() && Path::new("/var/empty").is_dir() {
            // Not ours: ownership is what the option vouches for.
            assert!(verify_caller_owned_volume_source(Path::new("/var/empty")).is_err());
        }
    }

    #[test]
    fn caller_owned_volume_is_pinned_to_the_verified_file() {
        let dir = caller_owned_scratch();
        let source = dir.path().join("tool");
        std::fs::write(&source, b"x").unwrap();
        let verified = verify_caller_owned_volume_source(&source).unwrap();

        std::fs::rename(&source, dir.path().join("moved")).unwrap();
        std::fs::write(&source, b"y").unwrap();
        let err = pin_bind_volume_source(&source, Some(&verified)).unwrap_err();
        assert!(err.to_string().contains("changed after"), "{err}");
    }

    #[test]
    fn caller_owned_volume_is_pinned_to_the_verified_directory() {
        let dir = caller_owned_scratch();
        let source = dir.path().join("attempt");
        std::fs::create_dir(&source).unwrap();
        let verified = verify_caller_owned_volume_source(&source).unwrap();

        std::fs::rename(&source, dir.path().join("moved")).unwrap();
        std::fs::create_dir(&source).unwrap();
        let err = pin_bind_volume_source(&source, Some(&verified)).unwrap_err();
        assert!(err.to_string().contains("changed after"), "{err}");
    }

    #[test]
    fn broker_socket_must_be_a_socket_and_stay_the_same_one() {
        let dir = caller_owned_scratch();
        let path = dir.path().join("relay.sock");
        let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let socket = BrokerSocket::verify(&path).unwrap();
        assert_eq!(socket.host_path(), path);
        socket.pin().unwrap();

        let file = dir.path().join("not-a-socket");
        std::fs::write(&file, b"x").unwrap();
        let err = BrokerSocket::verify(&file).unwrap_err();
        assert!(err.to_string().contains("not a unix socket"), "{err}");
        assert!(BrokerSocket::verify(&dir.path().join("missing")).is_err());
        assert!(BrokerSocket::verify(Path::new("/proc/self/exe")).is_err());

        std::fs::remove_file(&path).unwrap();
        let _replacement = std::os::unix::net::UnixListener::bind(&path).unwrap();
        // The listener above still holds the original inode, so the new
        // socket is guaranteed to be a different one.
        let err = socket.pin().unwrap_err();
        assert!(err.to_string().contains("changed after"), "{err}");
    }

    #[test]
    fn test_validate_bind_mount_source_rejects_sensitive_subtrees() {
        for path in [
            "/",
            "/boot",
            "/dev/kmsg",
            "/etc",
            "/etc/passwd",
            "/home/alice/.ssh",
            "/proc/sys",
            "/root/.ssh",
            "/run/secrets",
            "/sys/fs/cgroup",
            "/var/log",
            "/var",
            "/nix",
            "/nix/var",
            "/var/lib/docker",
            "/var/spool/cron",
            "/tmp/data",
        ] {
            let err = validate_bind_mount_source(Path::new(path)).unwrap_err();
            assert!(
                err.to_string().contains("sensitive host path"),
                "expected sensitive-path rejection for {path}, got: {err}"
            );
        }
    }

    #[test]
    fn test_validate_bind_mount_source_allows_regular_host_paths() {
        let temp = crate::filesystem::volume_test_dir();
        let safe_path = temp.path().join("data");
        std::fs::create_dir(&safe_path).unwrap();

        validate_bind_mount_source(&safe_path).unwrap();
    }

    #[test]
    fn test_validate_provider_config_source_allows_regular_paths() {
        let temp = crate::filesystem::volume_test_dir();
        let safe_path = temp.path().join("config.json");
        std::fs::write(&safe_path, "{}").unwrap();

        validate_provider_config_source(&safe_path).unwrap();
    }

    #[test]
    fn test_validate_provider_config_source_rejects_sensitive_paths() {
        let err = validate_provider_config_source(Path::new("/etc/passwd")).unwrap_err();
        assert!(
            err.to_string().contains("sensitive host path"),
            "expected sensitive-path rejection, got: {err}"
        );
    }

    #[test]
    fn test_validate_bind_mount_source_normalizes_parent_components_before_filtering() {
        let temp = crate::filesystem::volume_test_dir();
        let safe_path = temp.path().join("data");
        std::fs::create_dir(&safe_path).unwrap();

        validate_bind_mount_source(&safe_path.join("../data")).unwrap();
    }

    #[test]
    fn test_bind_mount_source_policy_rejects_sensitive_paths_before_creation() {
        let err = validate_bind_mount_source_policy(Path::new("/tmp/../../etc/nucleus-volume"))
            .unwrap_err();
        assert!(
            err.to_string().contains("sensitive host path"),
            "expected sensitive-path rejection before path creation, got: {err}"
        );
    }

    #[test]
    fn secrets_respect_runtime_mounts() {
        for path in [
            "/etc/passwd",
            "/bin/tool",
            "/nix/store/file",
            "/run",
            "/run/secrets",
            "/proc/self",
        ] {
            assert!(
                normalize_secret_destination(Path::new(path)).is_err(),
                "{path}"
            );
        }
        for path in ["/run/secrets/token", "/app/tls/key"] {
            assert_eq!(
                normalize_secret_destination(Path::new(path)).unwrap(),
                Path::new(path)
            );
        }
    }

    #[test]
    fn pinned_volume_keeps_the_checked_file() {
        let dir = volume_test_dir();
        let source = dir.path().join("source");
        std::fs::write(&source, b"first").unwrap();
        let fd = pin_volume_source(&source).unwrap();
        std::fs::rename(&source, dir.path().join("old")).unwrap();
        std::fs::write(source, b"second").unwrap();
        assert_eq!(std::fs::read(fd_path(&fd)).unwrap(), b"first");
    }

    #[test]
    fn test_volume_destinations_reject_reserved_container_paths() {
        for path in [
            "/bin/tool",
            "/dev/null",
            "/etc/app",
            "/lib64/ld-linux-x86-64.so.2",
            "/nix/store/data",
            "/proc/sys",
            "/run/secrets/token",
            "/usr/local/bin",
        ] {
            let err = normalize_volume_destination(Path::new(path)).unwrap_err();
            assert!(
                err.to_string().contains("reserved"),
                "expected reserved destination rejection for {path}, got: {err}"
            );
        }
    }

    #[test]
    fn test_volume_destinations_allow_data_paths() {
        assert_eq!(
            normalize_volume_destination(Path::new("/var/lib/app")).unwrap(),
            PathBuf::from("/var/lib/app")
        );
        assert_eq!(
            normalize_volume_destination(Path::new("/opt/app/data")).unwrap(),
            PathBuf::from("/opt/app/data")
        );
    }

    #[test]
    fn test_provider_config_destination_relative_to_home() {
        assert_eq!(
            normalize_provider_config_destination(
                Path::new("/home/agent"),
                Path::new(".config/provider")
            )
            .unwrap(),
            PathBuf::from("/home/agent/.config/provider")
        );
    }

    #[test]
    fn test_provider_config_destination_rejects_escape() {
        let err =
            normalize_provider_config_destination(Path::new("/home/agent"), Path::new("../.ssh"))
                .unwrap_err();
        assert!(
            err.to_string().contains("parent traversal"),
            "expected traversal rejection, got: {err}"
        );

        let err = normalize_provider_config_destination(
            Path::new("/home/agent"),
            Path::new("/workspace/.aws"),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("must be under configured home"),
            "expected home-boundary rejection, got: {err}"
        );
    }

    #[test]
    fn test_production_rootfs_path_rejects_parent_traversal() {
        let temp = tempfile::TempDir::new().unwrap();
        let store = temp.path().join("store");
        std::fs::create_dir(&store).unwrap();

        let err =
            validate_rootfs_path_under_store(&store.join("../outside-rootfs"), &store).unwrap_err();

        assert!(
            err.to_string().contains("parent traversal"),
            "expected parent traversal rejection, got: {err}"
        );
    }

    #[test]
    fn test_production_rootfs_path_rejects_symlink_escape() {
        let temp = tempfile::TempDir::new().unwrap();
        let store = temp.path().join("store");
        let outside = temp.path().join("outside-rootfs");
        std::fs::create_dir(&store).unwrap();
        std::fs::create_dir(&outside).unwrap();
        symlink(&outside, store.join("rootfs-link")).unwrap();

        let err = validate_rootfs_path_under_store(&store.join("rootfs-link"), &store).unwrap_err();

        assert!(
            err.to_string().contains("resolve under"),
            "expected symlink escape rejection, got: {err}"
        );
    }

    #[test]
    fn test_production_rootfs_path_returns_canonical_store_target() {
        let temp = tempfile::TempDir::new().unwrap();
        let store = temp.path().join("store");
        let rootfs = store.join("abcd-rootfs");
        std::fs::create_dir(&store).unwrap();
        std::fs::create_dir(&rootfs).unwrap();
        symlink(&rootfs, store.join("rootfs-link")).unwrap();

        let canonical =
            validate_rootfs_path_under_store(&store.join("rootfs-link"), &store).unwrap();

        assert_eq!(canonical, std::fs::canonicalize(rootfs).unwrap());
    }

    #[test]
    fn test_agent_toolchain_rootfs_path_allows_non_store_directory() {
        let temp = tempfile::TempDir::new().unwrap();
        let rootfs = temp.path().join("agent-rootfs");
        std::fs::create_dir(&rootfs).unwrap();

        let canonical = validate_agent_toolchain_rootfs_path(&rootfs).unwrap();

        assert_eq!(canonical, std::fs::canonicalize(rootfs).unwrap());
    }

    #[test]
    fn test_agent_toolchain_rootfs_path_rejects_relative_path() {
        let err = validate_agent_toolchain_rootfs_path(Path::new("agent-rootfs")).unwrap_err();

        assert!(
            err.to_string().contains("must be absolute"),
            "expected absolute path rejection, got: {err}"
        );
    }

    #[test]
    fn test_agent_toolchain_rootfs_path_rejects_parent_traversal() {
        let temp = tempfile::TempDir::new().unwrap();
        let err =
            validate_agent_toolchain_rootfs_path(&temp.path().join("../agent-rootfs")).unwrap_err();

        assert!(
            err.to_string().contains("parent traversal"),
            "expected parent traversal rejection, got: {err}"
        );
    }

    #[test]
    fn test_agent_toolchain_rootfs_path_rejects_file() {
        let temp = tempfile::TempDir::new().unwrap();
        let rootfs = temp.path().join("agent-rootfs");
        std::fs::write(&rootfs, "not a directory").unwrap();

        let err = validate_agent_toolchain_rootfs_path(&rootfs).unwrap_err();

        assert!(
            err.to_string().contains("must resolve to a directory"),
            "expected directory rejection, got: {err}"
        );
    }

    #[test]
    fn test_rootfs_store_path_binds_reject_store_root_before_mounting() {
        let temp = tempfile::TempDir::new().unwrap();
        let container_root = temp.path().join("container-root");
        let rootfs = temp.path().join("rootfs");
        std::fs::create_dir_all(&container_root).unwrap();
        std::fs::create_dir_all(&rootfs).unwrap();
        std::fs::write(rootfs.join(ROOTFS_STORE_PATHS_FILE), "/nix/store\n").unwrap();

        let err = bind_mount_rootfs_store_paths(&container_root, &rootfs).unwrap_err();

        assert!(
            err.to_string().contains("expected immediate"),
            "expected immediate-store-object rejection, got: {err}"
        );
    }

    #[test]
    fn test_rootfs_store_path_binds_reject_store_subpath_before_mounting() {
        let temp = tempfile::TempDir::new().unwrap();
        let container_root = temp.path().join("container-root");
        let rootfs = temp.path().join("rootfs");
        std::fs::create_dir_all(&container_root).unwrap();
        std::fs::create_dir_all(&rootfs).unwrap();
        std::fs::write(
            rootfs.join(ROOTFS_STORE_PATHS_FILE),
            "/nix/store/0123456789abcdfghijklmnpqrsvwxyz-hello/bin\n",
        )
        .unwrap();

        let err = bind_mount_rootfs_store_paths(&container_root, &rootfs).unwrap_err();

        assert!(
            err.to_string().contains("expected immediate"),
            "expected immediate-store-object rejection, got: {err}"
        );
    }

    #[test]
    fn test_proc_mask_includes_sysrq_trigger() {
        assert!(
            PROC_NULL_MASKED.contains(&"sysrq-trigger"),
            "/proc/sysrq-trigger must be masked to prevent host DoS"
        );
    }

    #[test]
    fn test_proc_mask_includes_timer_stats() {
        assert!(
            PROC_NULL_MASKED.contains(&"timer_stats"),
            "/proc/timer_stats must be masked to prevent kernel info leakage"
        );
    }

    #[test]
    fn test_proc_mask_includes_kpage_files() {
        for path in &["kpagecount", "kpageflags", "kpagecgroup"] {
            assert!(
                PROC_NULL_MASKED.contains(path),
                "/proc/{} must be masked to prevent host memory layout leakage",
                path
            );
        }
    }

    #[test]
    fn test_proc_mask_includes_oci_standard_paths() {
        // OCI runtime spec required masked paths
        for path in &["kallsyms", "kcore", "sched_debug", "keys", "config.gz"] {
            assert!(
                PROC_NULL_MASKED.contains(path),
                "/proc/{} must be in null-masked list (OCI spec)",
                path
            );
        }
        for path in &["acpi", "scsi"] {
            assert!(
                PROC_TMPFS_MASKED.contains(path),
                "/proc/{} must be in tmpfs-masked list (OCI spec)",
                path
            );
        }
        for path in &["bus", "fs", "irq", "sys"] {
            assert!(
                PROC_READONLY_PATHS.contains(path),
                "/proc/{} must be in read-only remount list (OCI spec)",
                path
            );
            assert!(
                !PROC_TMPFS_MASKED.contains(path),
                "/proc/{} must stay visible read-only, not hidden behind tmpfs",
                path
            );
        }
    }

    #[test]
    fn proc_masks_require_every_global_entry_to_be_absent() {
        let dir = tempfile::tempdir().unwrap();
        verify_proc_masks(dir.path()).unwrap();
        for name in PROC_NULL_MASKED
            .iter()
            .chain(PROC_TMPFS_MASKED)
            .chain(PROC_READONLY_PATHS)
        {
            let path = dir.path().join(name);
            std::fs::write(&path, []).unwrap();
            assert!(verify_proc_masks(dir.path()).is_err(), "{name}");
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn test_parse_mountinfo_line_uses_mountinfo_mount_point_and_flags() {
        let line =
            "36 25 0:32 / /run/secrets rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw,size=1024k";
        let (mount_point, flags) = parse_mountinfo_line(line).unwrap();

        assert_eq!(mount_point, "/run/secrets");
        assert!(flags.contains("nosuid"));
        assert!(flags.contains("nodev"));
        assert!(flags.contains("noexec"));
    }

    #[test]
    fn test_parse_mountinfo_line_decodes_escaped_mount_points() {
        let line = "41 25 0:40 / /path\\040with\\040spaces ro,nosuid,nodev - ext4 /dev/root ro";
        let (mount_point, flags) = parse_mountinfo_line(line).unwrap();

        assert_eq!(mount_point, "/path with spaces");
        assert!(flags.contains("ro"));
    }

    #[test]
    fn test_chroot_impl_closes_non_stdio_fds() {
        let source = include_str!("mount.rs");
        let fn_start = source.find("fn chroot_impl").unwrap();
        let after = &source[fn_start..];
        let open = after.find('{').unwrap();
        let mut depth = 0u32;
        let mut fn_end = open;
        for (i, ch) in after[open..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        fn_end = open + i + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        let body = &after[..fn_end];
        assert!(
            body.contains("close_non_stdio_fds_after_chroot()?"),
            "chroot fallback must close inherited non-stdio fds before continuing setup"
        );
    }

    #[test]
    fn test_read_regular_file_nofollow_reads_regular_file() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("secret.txt");
        std::fs::write(&path, "supersecret").unwrap();

        let content = read_regular_file_nofollow(&path).unwrap();
        assert_eq!(content, b"supersecret");
    }

    #[test]
    fn test_read_regular_file_nofollow_rejects_symlink() {
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("target.txt");
        let link = temp.path().join("secret-link");
        std::fs::write(&target, "supersecret").unwrap();
        symlink(&target, &link).unwrap();

        let err = read_regular_file_nofollow(&link).unwrap_err();
        assert!(
            err.to_string().contains("O_NOFOLLOW"),
            "symlink reads must fail via O_NOFOLLOW"
        );
    }
}
