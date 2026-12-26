//! Inactive containers have no /proc/<pid>/root. Borrow an unattached
//! mount from their snapshot and let the kernel release it on last close.
use super::*;
use prost::Message;
use rustix::mount::*;
use std::{
    io::{Seek, Write},
    os::fd::AsRawFd,
    path::Component,
};
use tokio::io::AsyncSeekExt;

// Subsets of containerd.services.containers.v1.Containers/Get and
// containerd.services.snapshots.v1.Snapshots/Mounts.
#[derive(Message)]
struct Get {
    #[prost(string, tag = "1")]
    id: String,
}
#[derive(Message)]
struct Record {
    #[prost(message, optional, tag = "1")]
    container: Option<Container>,
}
#[derive(Message)]
struct Container {
    #[prost(message, optional, tag = "5")]
    spec: Option<Spec>,
    #[prost(string, tag = "6")]
    snapshotter: String,
    #[prost(string, tag = "7")]
    key: String,
}
#[derive(Message)]
struct Spec {
    #[prost(bytes = "vec", tag = "2")]
    value: Vec<u8>,
}
#[derive(Message)]
struct Mounts {
    #[prost(string, tag = "1")]
    snapshotter: String,
    #[prost(string, tag = "2")]
    key: String,
}
#[derive(Message)]
struct Layers {
    #[prost(message, repeated, tag = "1")]
    mounts: Vec<Layer>,
}
#[derive(Message)]
struct Layer {
    #[prost(string, tag = "1")]
    kind: String,
    #[prost(string, tag = "2")]
    source: String,
    #[prost(string, tag = "3")]
    target: String,
    #[prost(string, repeated, tag = "4")]
    options: Vec<String>,
}

fn directory_tree(src: &str) -> io::Result<fs::File> {
    let dir = rustix::fs::open(
        src,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
    )?;
    // Clone only the directory's own mount, never nested host mounts.
    Ok(open_tree(
        &dir,
        "",
        OpenTreeFlags::OPEN_TREE_CLONE
            | OpenTreeFlags::OPEN_TREE_CLOEXEC
            | OpenTreeFlags::AT_EMPTY_PATH,
    )?
    .into())
}

fn overlay(options: &[String], write: bool) -> io::Result<fs::File> {
    let context = fsopen("overlay", FsOpenFlags::FSOPEN_CLOEXEC)?;
    for option in options {
        match option.as_str() {
            "rw" | "ro" => (),
            _ => match option.split_once('=') {
                Some((key, val)) => fsconfig_set_string(&context, key, val)?,
                None => fsconfig_set_flag(&context, option)?,
            },
        }
    }
    fsconfig_create(&context)?;
    let mut attr = MountAttrFlags::MOUNT_ATTR_NODEV
        | MountAttrFlags::MOUNT_ATTR_NOSUID
        | MountAttrFlags::MOUNT_ATTR_NOEXEC;
    if !write {
        attr |= MountAttrFlags::MOUNT_ATTR_RDONLY;
    }
    Ok(fsmount(&context, FsMountFlags::FSMOUNT_CLOEXEC, attr)?.into())
}

async fn snapshot(e: &Engine, c: Container, write: bool) -> Result<fs::File> {
    if c.key.is_empty() || !matches!(c.snapshotter.as_str(), "overlayfs" | "native") {
        return Err(unsupported("unsupported snapshotter for archive"));
    }
    let layers: Layers = e
        .rpc(
            "snapshots.v1.Snapshots/Mounts",
            Mounts {
                snapshotter: c.snapshotter,
                key: c.key,
            },
        )
        .await?;
    let [layer] = layers.mounts.as_slice() else {
        return Err(unsupported("expected one root mount"));
    };
    if !matches!(layer.target.as_str(), "" | "/") {
        return Err(unsupported("unexpected snapshot mount target"));
    }
    if write && layer.options.iter().any(|s| s == "ro") {
        return Err(conflict("read-only snapshot"));
    }
    match layer.kind.as_str() {
        "overlay" => Ok(overlay(&layer.options, write)?),
        "bind" if layer.source.starts_with('/') => Ok(directory_tree(&layer.source)?),
        _ => Err(unsupported("unsupported snapshot mount")),
    }
}

// Resolve mount boundaries from the OCI spec, including after a daemon
// restart. Do not mistake a host-generated /etc file or tmpfs for a volume.
fn location<'a>(spec: &'a Value, path: &Path) -> Result<(Option<&'a Value>, Vec<PathBuf>)> {
    let mut selected = None;
    let mut nested = Vec::new();
    let mut depth = 0;
    for m in array(&spec["mounts"]) {
        let dst = Path::new(string(&m["destination"]));
        if !dst.is_absolute() || dst.components().any(|p| p == Component::ParentDir) {
            return Err(unsupported("invalid mount destination"));
        }
        if let Ok(relative) = dst.strip_prefix(path) {
            if !relative.as_os_str().is_empty() {
                nested.push(relative.to_owned());
            }
        }
        if path.starts_with(dst) && dst.components().count() >= depth {
            selected = Some(m);
            depth = dst.components().count();
        }
    }
    Ok((selected, nested))
}

async fn root(
    e: &Engine,
    c: &Value,
    path: &Path,
    write: bool,
) -> Result<(fs::File, PathBuf, Vec<PathBuf>)> {
    let record: Record = e
        .rpc(
            "containers.v1.Containers/Get",
            Get {
                id: string(&c["Id"]).into(),
            },
        )
        .await?;
    let mut container = record
        .container
        .ok_or_else(|| missing("no such container"))?;
    let spec = container
        .spec
        .take()
        .ok_or_else(|| internal("missing OCI spec"))?;
    let spec: Value = serde_json::from_slice(&spec.value).map_err(internal)?;
    let (mount, nested) = location(&spec, path)?;
    if let Some(m) = mount {
        let dst = Path::new(string(&m["destination"]));
        let src = string(&m["source"]);
        let declared = array(&c["Mounts"]).iter().find(|v| {
            matches!(string(&v["Type"]), "volume" | "bind")
                && Path::new(string(&v["Destination"])) == dst
                && v["Source"] == src
        });
        let Some(declared) = declared.filter(|_| src.starts_with('/')) else {
            return Err(unsupported("archive of a runtime-managed mount"));
        };
        if write
            && (declared["RW"] != true
                || array(&m["options"]).iter().any(|v| v == "ro" || v == "rro"))
        {
            return Err(conflict("read-only mount"));
        }
        let relative = Path::new("/").join(path.strip_prefix(dst).unwrap());
        return Ok((directory_tree(src)?, relative, nested));
    }
    if !spec["root"].is_object() {
        return Err(internal("missing OCI root"));
    }
    if write && (spec["root"]["readonly"] == true || c["HostConfig"]["ReadonlyRootfs"] == true) {
        return Err(conflict("read-only root filesystem"));
    }
    Ok((
        snapshot(e, container, write).await?,
        path.to_owned(),
        nested,
    ))
}

pub(super) async fn copy(e: Shared, req: Request, id: String, raw: &str) -> Result<Response> {
    let method = req.method().clone();
    let path: PathBuf = Path::new("/").join(raw).components().collect();
    let contents = raw.trim_end_matches('/').ends_with("/.") || path == Path::new("/");
    let require_directory = contents || raw.ends_with('/');
    // Never hold a lifecycle lock over client I/O. The unlinked spool
    // disappears on error, disconnect or process exit.
    let mut spool = tempfile::tempfile_in(&e.opt.data_root)?;
    if method == "PUT" {
        let mut file = tokio::fs::File::from_std(spool);
        let mut stream = req.into_body().into_data_stream();
        while let Some(chunk) = stream.next().await {
            file.write_all(&chunk.map_err(io::Error::other)?).await?;
        }
        file.flush().await?;
        file.rewind().await?;
        spool = file.into_std().await;
    }
    // This local operation must retain its guard until the child is reaped
    // even if the HTTP request is cancelled midway through extraction.
    tokio::spawn(async move {
        let _guard = e.mutations.lock().await;
        let c = e.inspect("container", &id).await?;
        if c["Id"] != id
            || !matches!(string(&c["State"]["Status"]), "created" | "exited")
            || c["State"]["Running"] != false
            || c["State"]["Restarting"] == true
        {
            return Err(conflict("container is no longer stopped"));
        }
        let put = method == "PUT";
        let (mount, relative, nested) = root(&e, &c, &path, put).await?;
        let relative = relative.to_str().ok_or_else(|| bad("invalid path"))?;
        let mut info = metadata(&mount, relative, ResolveFlags::NO_SYMLINKS)?;
        let is_dir = info["mode"].as_u64().unwrap_or_default() & (1 << 31) != 0;
        if require_directory && !is_dir {
            return Err(missing("container path is not a directory"));
        }
        let name = path
            .file_name()
            .unwrap_or_else(|| std::ffi::OsStr::new("/"));
        info["name"] = json!(name.to_string_lossy());
        if method == "HEAD" {
            return with_stat(StatusCode::OK.into_response(), &info);
        }
        if put && !is_dir {
            return Err(bad("archive destination must be a directory"));
        }
        let rel = Path::new(relative);
        let base = if is_dir {
            rel
        } else {
            rel.parent().ok_or_else(|| bad("invalid file path"))?
        };
        let dir = openat2(
            &mount,
            base,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::IN_ROOT | ResolveFlags::NO_SYMLINKS,
        )
        .map_err(internal)?;
        let mut cmd = Command::new("/proc/self/exe");
        cmd.env_clear()
            .current_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))
            .arg("__archive")
            .kill_on_drop(true);
        if put {
            cmd.arg("unpack")
                .stdin(spool.try_clone()?)
                .stdout(Stdio::null());
        } else {
            cmd.arg(if is_dir { "directory" } else { "file" })
                .arg(if contents {
                    std::ffi::OsStr::new(".")
                } else {
                    name
                })
                .stdin(Stdio::null())
                .stdout(spool.try_clone()?);
        }
        // Command::output would replace the archive file with a memory pipe.
        let result = cmd
            .args(nested)
            .stderr(Stdio::piped())
            .spawn()?
            .wait_with_output()
            .await?;
        if !result.status.success() {
            return Err(bad(format!(
                "archive operation failed: {}",
                String::from_utf8_lossy(&result.stderr).trim()
            )));
        }
        if put {
            return Ok(StatusCode::OK.into_response());
        }
        spool.rewind()?;
        let (tx, body) = stream::channel();
        tokio::spawn(async move {
            let mut file = tokio::fs::File::from_std(spool);
            let mut buf = vec![0; 64 * 1024];
            while !tx.is_closed() {
                match file.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if tx.send(Ok(buf[..n].to_vec())).await.is_err() {
                            break;
                        }
                    }
                    Err(err) => {
                        let _ = tx.send(Err(err)).await;
                        break;
                    }
                }
            }
        });
        with_stat(
            ([(header::CONTENT_TYPE, "application/x-tar")], body).into_response(),
            &info,
        )
    })
    .await
    .map_err(internal)?
}

fn allowed(path: &Path, nested: &[PathBuf]) -> bool {
    !path.as_os_str().is_empty()
        && !path.is_absolute()
        && !path.components().any(|c| c == Component::ParentDir)
        && !nested
            .iter()
            .any(|m| path.strip_prefix(".").unwrap_or(path).starts_with(m))
}

// Validate the entire input before changing an existing file. Extract only
// ordinary entries. Never use archive data as a path outside the child root.
fn validate(file: &mut fs::File, nested: &[PathBuf]) -> io::Result<()> {
    let len = file.metadata()?.len();
    if len < 512 || len % 512 != 0 {
        return Err(io::Error::other("incomplete tar archive"));
    }
    let mut archive = tar::Archive::new(file);
    for entry in archive.entries()? {
        let mut entry = entry?;
        let ty = entry.header().entry_type();
        if !allowed(&entry.path()?, nested)
            || !(ty.is_dir() || ty.is_file() || ty.is_symlink() || ty.is_hard_link())
            || (ty.is_hard_link() && !entry.link_name()?.is_some_and(|p| allowed(&p, nested)))
        {
            return Err(io::Error::other(
                "unsupported archive entry or mount boundary",
            ));
        }
        let size = entry.size();
        if io::copy(&mut entry, &mut io::sink())? != size {
            return Err(io::Error::other("truncated archive entry"));
        }
    }
    Ok(())
}

fn pack(out: impl Write, name: &Path, directory: bool, nested: &[PathBuf]) -> io::Result<()> {
    let mut tar = tar::Builder::new(out);
    tar.follow_symlinks(false);
    tar.sparse(false);
    let mut pending = vec![if directory {
        PathBuf::from(".")
    } else {
        name.to_owned()
    }];
    while let Some(src) = pending.pop() {
        if !allowed(&src, nested) {
            continue;
        }
        let dest = if directory {
            name.join(src.strip_prefix(".").unwrap())
        } else {
            name.to_owned()
        };
        let md = fs::symlink_metadata(&src)?;
        if md.is_dir() {
            if !directory {
                return Err(io::Error::other("file changed into a directory"));
            }
            for child in fs::read_dir(&src)? {
                pending.push(child?.path());
            }
        } else if !md.is_symlink() && !md.is_file() {
            return Err(io::Error::other("unsupported special file"));
        }
        tar.append_path_with_name(&src, dest)?;
    }
    tar.finish()
}

// Re-exec the already running engine binary, never a program from the
// snapshot. The parent pinned the directory as cwd before exec.
pub fn worker() -> io::Result<()> {
    rustix::process::chroot(".")?;
    std::env::set_current_dir("/")?;
    let mut args = std::env::args_os().skip(2);
    match args.next().as_deref().and_then(|s| s.to_str()) {
        Some("unpack") => {
            let mut file = fs::File::from(rustix::io::dup(io::stdin())?);
            validate(&mut file, &args.map(PathBuf::from).collect::<Vec<_>>())?;
            file.rewind()?;
            tar::Archive::new(file).unpack(".")
        }
        Some(op @ ("directory" | "file")) => {
            let name = args
                .next()
                .ok_or_else(|| io::Error::other("missing archive name"))?;
            pack(
                io::stdout().lock(),
                Path::new(&name),
                op == "directory",
                &args.map(PathBuf::from).collect::<Vec<_>>(),
            )
        }
        _ => Err(io::Error::other("unknown archive operation")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mount_selection_respects_components_and_depth() {
        let spec = json!({"mounts":[
            {"destination":"/data/cache"},
            {"destination":"/data"},
            {"destination":"/database"}
        ]});
        let (selected, nested) = location(&spec, Path::new("/data")).unwrap();
        assert_eq!(selected.unwrap()["destination"], "/data");
        assert_eq!(nested, [PathBuf::from("cache")]);
        assert!(!allowed(Path::new("./cache/file"), &nested));
        assert!(allowed(Path::new("cached/file"), &nested));
        assert!(!allowed(Path::new("../file"), &nested));
        assert!(!allowed(Path::new("/file"), &nested));
        let (selected, nested) = location(&spec, Path::new("/data/cache/file")).unwrap();
        assert_eq!(selected.unwrap()["destination"], "/data/cache");
        assert!(nested.is_empty());
        assert!(location(&spec, Path::new("/dat")).unwrap().0.is_none());
    }

    #[test]
    fn validate_checks_every_entry_and_its_payload() {
        let mut f = tempfile::tempfile().unwrap();
        assert!(validate(&mut f, &[]).is_err());
        let mut tar = tar::Builder::new(&mut f);
        for name in ["good", "mnt/item"] {
            let mut h = tar::Header::new_gnu();
            h.set_size(1024);
            h.set_mode(0o644);
            tar.append_data(&mut h, name, &[1u8; 1024][..]).unwrap();
        }
        tar.into_inner().unwrap();
        f.rewind().unwrap();
        validate(&mut f, &[]).unwrap();
        f.rewind().unwrap();
        assert!(validate(&mut f, &[PathBuf::from("mnt")]).is_err());
        f.set_len(2560).unwrap();
        f.rewind().unwrap();
        assert!(validate(&mut f, &[]).is_err());
    }
}
