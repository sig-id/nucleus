//! A container's own name resolution, where its launch names host entries: its
//! `/etc/hosts` holds `localhost` and those entries, and its `/etc/nsswitch.conf`
//! resolves host names from that file alone, so no other name resolves
//! (sig-id/nucleus#54).
use crate::error::{NucleusError, Result};
use crate::filesystem::{bind_tree, mount_target, READ_ONLY};
use std::io::Write as _;
use std::path::Path;

/// Name resolution that reads `/etc/hosts` and nothing else.
const NSSWITCH: &[u8] = b"hosts: files\n";

/// Binds the container's `/etc/hosts` and `/etc/nsswitch.conf` when its launch
/// names host entries. Each is a staging file bound read-only over its place,
/// whether `/etc` is the container's own or a read-only root file system's.
pub(crate) fn place_host_entries(
    root: &Path,
    config: &crate::container::ContainerConfig,
) -> Result<()> {
    let Some(hosts) = config.hosts_file() else {
        return Ok(());
    };
    bind_etc_file(root, "hosts", hosts.as_bytes())?;
    bind_etc_file(root, "nsswitch.conf", NSSWITCH)?;
    tracing::info!(
        "Bound /etc/hosts with {} host entries",
        config.add_hosts.len()
    );
    Ok(())
}

fn bind_etc_file(root: &Path, name: &str, content: &[u8]) -> Result<()> {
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
    use std::os::unix::fs::PermissionsExt as _;
    staging
        .as_file()
        .set_permissions(std::fs::Permissions::from_mode(0o644))
        .map_err(|e| failed("set permissions of", e))?;
    let target = mount_target(root, &Path::new("etc").join(name), false)?;
    bind_tree(
        staging.path(),
        &target,
        false,
        READ_ONLY | libc::MOUNT_ATTR_NOEXEC,
    )?;
    // The bind holds the inode; dropping the staging file unlinks its path.
    Ok(())
}
