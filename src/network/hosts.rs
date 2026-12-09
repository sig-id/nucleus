//! A container's own name resolution, where its launch names host entries: its
//! `/etc/hosts` holds `localhost` and those entries, and its `/etc/nsswitch.conf`
//! resolves host names from that file alone, so no other name resolves
//! (sig-id/nucleus#54).
use crate::error::{NucleusError, Result};
use crate::filesystem::{bind_tree, mount_target, READ_ONLY};
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

/// Name resolution that reads `/etc/hosts` and nothing else.
const NSSWITCH: &[u8] = b"hosts: files\n";

/// The files, by name under `/etc`, that make a container resolve its host
/// entries and no other name. None when the launch names no entry.
fn etc_files(config: &crate::container::ContainerConfig) -> Option<[(&'static str, Vec<u8>); 2]> {
    let hosts = config.hosts_file()?;
    Some([
        ("hosts", hosts.into_bytes()),
        ("nsswitch.conf", NSSWITCH.to_vec()),
    ])
}

/// Binds the container's `/etc/hosts` and `/etc/nsswitch.conf` when its launch
/// names host entries. Each is a staging file bound read-only over its place,
/// whether `/etc` is the container's own or a read-only root file system's.
pub(crate) fn place_host_entries(
    root: &Path,
    config: &crate::container::ContainerConfig,
) -> Result<()> {
    let Some(files) = etc_files(config) else {
        return Ok(());
    };
    for (name, content) in &files {
        bind_etc_file(root, name, content, config.rootfs_path.is_some())?;
    }
    tracing::info!(
        "Bound /etc/hosts with {} host entries",
        config.add_hosts.len()
    );
    Ok(())
}

/// Writes the same files under `dir` for a runtime that mounts by path (runsc
/// reads its OCI mount sources after exec), and returns each with its name
/// under `/etc`. `dir` is the launch's private artifact directory.
pub(crate) fn stage_host_entries(
    dir: &Path,
    config: &crate::container::ContainerConfig,
) -> Result<Vec<(&'static str, PathBuf)>> {
    let Some(files) = etc_files(config) else {
        return Ok(Vec::new());
    };
    let mut staged = Vec::with_capacity(files.len());
    for (name, content) in &files {
        let path = dir.join(format!("etc-{name}"));
        let failed = |what: &str, e: std::io::Error| {
            NucleusError::NetworkError(format!("Cannot {what} {path:?} for /etc/{name}: {e}"))
        };
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .mode(0o644)
            .open(&path)
            .map_err(|e| failed("stage", e))?;
        file.write_all(content).map_err(|e| failed("write", e))?;
        // Readable by the workload's uid, whatever the launcher's umask.
        file.set_permissions(std::fs::Permissions::from_mode(0o644))
            .map_err(|e| failed("set permissions of", e))?;
        staged.push((*name, path));
    }
    Ok(staged)
}

/// A root file system that is bound read-only holds each file's place itself:
/// nothing can make one there. Its `/etc` is `etc`. Checked before a runtime
/// that mounts by path is handed the binds, since runsc only reports that its
/// sandbox exited.
pub(crate) fn require_places(
    etc: &std::os::fd::OwnedFd,
    config: &crate::container::ContainerConfig,
) -> Result<()> {
    use nix::fcntl::{openat, OFlag};
    use nix::sys::stat::{fstat, Mode, SFlag};
    let Some(files) = etc_files(config) else {
        return Ok(());
    };
    for (name, _) in &files {
        let flags = OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        let place = openat(etc, *name, flags, Mode::empty())
            .map_err(|e| no_place(name, NucleusError::from(e)))?;
        if SFlag::from_bits_truncate(fstat(&place)?.st_mode) & SFlag::S_IFMT != SFlag::S_IFREG {
            return Err(no_place(
                name,
                NucleusError::FilesystemError("not a regular file".into()),
            ));
        }
    }
    Ok(())
}

/// Why a rootfs gives a bind over `/etc/<name>` no place, and what does.
fn no_place(name: &str, e: NucleusError) -> NucleusError {
    NucleusError::NetworkError(format!(
        "Cannot bind the container's /etc/{name}: {e}. A read-only rootfs must hold \
         /etc/hosts and /etc/nsswitch.conf as regular files for --add-host to bind over \
         (lib.mkRootfs provides both)"
    ))
}

fn bind_etc_file(root: &Path, name: &str, content: &[u8], rootfs: bool) -> Result<()> {
    let failed = |what: &str, e: std::io::Error| {
        NucleusError::NetworkError(format!("Cannot {what} the container's /etc/{name}: {e}"))
    };
    let staging_dir = root.parent().ok_or_else(|| {
        NucleusError::NetworkError(format!(
            "Container root {root:?} has no parent for /etc/{name}"
        ))
    })?;
    let mut staging = tempfile::Builder::new()
        .prefix(".nucleus-etc.")
        .tempfile_in(staging_dir)
        .map_err(|e| failed("stage", e))?;
    staging
        .as_file_mut()
        .write_all(content)
        .map_err(|e| failed("write", e))?;
    // Readable after the runtime drops to the workload's uid.
    staging
        .as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o644))
        .map_err(|e| failed("set permissions of", e))?;
    // Only a rootfs bound read-only can refuse the file a place.
    let target = mount_target(root, &Path::new("etc").join(name), false).map_err(|e| {
        if rootfs {
            no_place(name, e)
        } else {
            e
        }
    })?;
    bind_tree(
        staging.path(),
        &target,
        false,
        READ_ONLY | libc::MOUNT_ATTR_NOEXEC,
    )?;
    // The bind holds the inode; dropping the staging file unlinks its path.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::container::ContainerConfig;

    fn config(entries: &[(&str, &str)]) -> ContainerConfig {
        ContainerConfig::try_new(None, vec!["/bin/true".to_string()])
            .unwrap()
            .with_add_hosts(
                entries
                    .iter()
                    .map(|(n, ip)| ((*n).to_string(), ip.parse().unwrap()))
                    .collect(),
            )
    }

    #[test]
    fn staged_host_entries_are_the_hosts_file_and_files_only_resolution() {
        let dir = tempfile::tempdir().unwrap();
        assert!(stage_host_entries(dir.path(), &config(&[]))
            .unwrap()
            .is_empty());
        let staged =
            stage_host_entries(dir.path(), &config(&[("api.vendor.example", "127.0.0.1")]))
                .unwrap();
        let names: Vec<_> = staged.iter().map(|(name, _)| *name).collect();
        assert_eq!(names, ["hosts", "nsswitch.conf"]);
        assert_eq!(
            std::fs::read_to_string(&staged[0].1).unwrap(),
            "127.0.0.1\tlocalhost\n::1\tlocalhost\n127.0.0.1\tapi.vendor.example\n"
        );
        assert_eq!(std::fs::read(&staged[1].1).unwrap(), NSSWITCH);
        for (_, path) in &staged {
            assert!(path.starts_with(dir.path()));
            let mode = std::fs::metadata(path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o644);
        }
        // A staged path is never reused: a second launch in the same directory fails.
        assert!(
            stage_host_entries(dir.path(), &config(&[("api.vendor.example", "127.0.0.1")]))
                .is_err()
        );
    }

    #[test]
    fn a_read_only_rootfs_must_hold_both_places_as_regular_files() {
        let rootfs = tempfile::tempdir().unwrap();
        let etc = || {
            nix::fcntl::open(
                rootfs.path(),
                nix::fcntl::OFlag::O_PATH | nix::fcntl::OFlag::O_DIRECTORY,
                nix::sys::stat::Mode::empty(),
            )
            .unwrap()
        };
        let with = config(&[("api.vendor.example", "127.0.0.1")]);
        // No entries, nothing to bind: any rootfs will do.
        require_places(&etc(), &config(&[])).unwrap();
        let missing = require_places(&etc(), &with).unwrap_err().to_string();
        assert!(missing.contains("/etc/hosts"), "{missing}");
        assert!(missing.contains("lib.mkRootfs"), "{missing}");
        std::fs::write(rootfs.path().join("hosts"), "").unwrap();
        // A symlink is no place: the bind would land on what it names.
        std::os::unix::fs::symlink("hosts", rootfs.path().join("nsswitch.conf")).unwrap();
        let symlink = require_places(&etc(), &with).unwrap_err().to_string();
        assert!(symlink.contains("/etc/nsswitch.conf"), "{symlink}");
        std::fs::remove_file(rootfs.path().join("nsswitch.conf")).unwrap();
        std::fs::write(rootfs.path().join("nsswitch.conf"), "").unwrap();
        require_places(&etc(), &with).unwrap();
    }
}
