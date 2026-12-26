//! Docker archive operations on live task roots and inactive snapshots.
mod snapshot;
use super::*;
use base64::prelude::{Engine as _, BASE64_STANDARD};
use rustix::fs::{openat2, readlinkat, Mode, OFlags, ResolveFlags};
pub use snapshot::worker;
use std::{os::unix::fs::MetadataExt, process::Stdio};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
};
use tokio_stream::StreamExt;

fn stat(root: &fs::File, path: &str) -> Result<Value> {
    metadata(root, path, ResolveFlags::empty())
}

fn metadata(root: &fs::File, path: &str, flags: ResolveFlags) -> Result<Value> {
    // Never join untrusted paths onto /proc/<pid>/root. In particular,
    // absolute symlink targets must restart from the container's root.
    let fd = openat2(
        root,
        path,
        OFlags::PATH | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS | flags,
    )
    .map_err(|err| match err {
        rustix::io::Errno::NOENT | rustix::io::Errno::NOTDIR => missing("no such container path"),
        _ => bad("invalid container path"),
    })?;
    let f = fs::File::from(fd);
    let md = f.metadata()?;
    // Docker transmits Go's os.FileMode, not the POSIX st_mode bit layout.
    let mut mode = md.mode() & 0o777;
    let mut target = String::new();
    if md.is_dir() {
        mode |= 1 << 31
    } else if md.is_symlink() {
        mode |= 1 << 27;
        target = readlinkat(&f, "", Vec::new())
            .map_err(internal)?
            .to_string_lossy()
            .into_owned();
    } else if !md.is_file() {
        return Err(unsupported("special file archive"));
    }
    for (bit, shift) in [(0o4000, 23), (0o2000, 22), (0o1000, 20)] {
        if md.mode() & bit != 0 {
            mode |= 1 << shift
        }
    }
    let mtime = time::OffsetDateTime::from_unix_timestamp(md.mtime())
        .map_err(internal)?
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(internal)?;
    let name = path
        .trim_end_matches('/')
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("/");
    Ok(json!({"name":name,"size":md.len(),"mode":mode,"mtime":mtime,"linkTarget":target}))
}

// A nonzero exit after headers must fail the HTTP body, not silently produce
// a truncated but apparently successful image. Drain stderr independently.
pub(super) async fn download(
    mut cmd: Command,
    workspace: Option<tempfile::TempDir>,
) -> Result<Response> {
    let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let mut out = child.stdout.take().unwrap();
    let mut err = child.stderr.take().unwrap();
    tokio::spawn(async move {
        let _ = tokio::io::copy(&mut err, &mut tokio::io::sink()).await;
    });
    let mut buf = vec![0; 64 * 1024];
    let first = out.read(&mut buf).await?;
    if first == 0 {
        child.wait().await?;
        return Err(internal("backend produced no archive"));
    }
    let (tx, body) = stream::channel();
    tokio::spawn(async move {
        let _workspace = workspace;
        let mut n = first;
        loop {
            if tx.send(Ok(buf[..n].to_vec())).await.is_err() {
                return;
            }
            match tokio::select! { _=tx.closed()=>return, n=out.read(&mut buf)=>n } {
                Ok(0) => break,
                Ok(size) => n = size,
                Err(err) => {
                    let _ = tx.send(Err(err)).await;
                    return;
                }
            }
        }
        if !matches!(child.wait().await,Ok(s) if s.success()) {
            let _ = tx
                .send(Err(io::Error::other("archive generation failed")))
                .await;
        }
    });
    Ok(([(header::CONTENT_TYPE, "application/x-tar")], body).into_response())
}

pub async fn save(e: &Engine, q: &Query) -> Result<Response> {
    let names: Vec<_> = q.all("names").collect();
    if names.is_empty() || names.iter().any(|s| s.is_empty()) {
        return Err(bad("expected image names"));
    }
    let mut cmd = e.command();
    cmd.arg("save");
    for platform in q.all("platform") {
        cmd.arg(format!("--platform={platform}"));
    }
    for name in &names {
        e.inspect("image", name).await?;
    }
    cmd.arg("--").args(names);
    download(cmd, None).await
}

pub async fn copy(e: Shared, req: Request, name: &str, q: &Query) -> Result<Response> {
    let path = q.get("path");
    if path.is_empty()
        || path.contains('\0')
        || path.split('/').any(|p| p == ".." || p.starts_with('-'))
    {
        return Err(bad("invalid archive path"));
    }
    let c = e.inspect("container", name).await?;
    let id = string(&c["Id"]);
    if c["State"]["Running"] != true {
        return snapshot::copy(e, req, id.to_owned(), path).await;
    }
    let pid = metrics::pid(&c)?;
    let root = fs::File::open(format!("/proc/{pid}/root"))?;
    let metadata = stat(&root, path)?;
    let source = format!("{id}:/{path}", path = path.trim_start_matches('/'));
    let mut cmd = e.command();
    cmd.args(["cp", "--"]);
    if req.method() == "PUT" {
        if metadata["mode"].as_u64().unwrap_or(0) & (1 << 31) == 0 {
            return Err(bad("archive destination must be a directory"));
        }
        let mut child = cmd
            .args(["-", &source])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()?;
        let mut input = child.stdin.take().unwrap();
        let mut stream = req.into_body().into_data_stream();
        let (result, write) = tokio::join!(child.wait_with_output(), async move {
            while let Some(chunk) = stream.next().await {
                input.write_all(&chunk.map_err(io::Error::other)?).await?;
            }
            input.shutdown().await
        });
        let result = result?;
        if !result.status.success() {
            return Err(adapter::backend_error(&result));
        }
        write?;
        return Ok(StatusCode::OK.into_response());
    }
    let res = if req.method() == "HEAD" {
        StatusCode::OK.into_response()
    } else {
        cmd.args([&source, "-"]);
        download(cmd, None).await?
    };
    with_stat(res, &metadata)
}

fn with_stat(mut res: Response, metadata: &Value) -> Result<Response> {
    res.headers_mut().insert(
        "x-docker-container-path-stat",
        BASE64_STANDARD
            .encode(metadata.to_string())
            .parse()
            .map_err(internal)?,
    );
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stat_is_rooted_and_uses_go_file_modes() {
        let tmp = tempfile::tempdir().unwrap();
        let root = fs::File::open(tmp.path()).unwrap();
        std::os::unix::fs::symlink("/", tmp.path().join("link")).unwrap();
        fs::write(tmp.path().join("inside"), b"test").unwrap();
        assert_eq!(stat(&root, "/link/inside").unwrap()["size"], 4);
        assert_eq!(stat(&root, "/link").unwrap()["linkTarget"], "/");
        assert_eq!(
            stat(&root, "/link").unwrap()["mode"].as_u64().unwrap() >> 27,
            1
        );
        assert_eq!(stat(&root, "/").unwrap()["mode"].as_u64().unwrap() >> 31, 1);
        assert!(stat(&root, "/link/etc/passwd").is_err());
        assert!(stat(&root, "../../etc/passwd").is_err());
    }
}
