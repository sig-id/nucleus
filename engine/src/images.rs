//! Snapshot changes, rootfs export/import and tagged image commits.
use super::*;
use std::{io::Write, os::fd::AsRawFd, process::Stdio};
use tokio::process::Command;

// The backend temporarily mounts snapshots. If a download is interrupted,
// the kernel tears down those mounts with the worker's mount namespace.
fn snapshot_command(e: &Engine) -> Command {
    let backend = e.command();
    let mut cmd = Command::new("unshare");
    cmd.args(["--mount", "--propagation", "private", "--"])
        .arg(backend.as_std().get_program())
        .args(backend.as_std().get_args())
        .stdin(Stdio::null())
        .kill_on_drop(true);
    cmd
}

pub async fn snapshot(e: &Engine, name: &str, action: &str) -> Result<Response> {
    let _lock = e.mutations.lock().await;
    let c = e.inspect("container", name).await?;
    let id = string(&c["Id"]);
    let mut cmd = snapshot_command(e);
    if action == "export" {
        // Cover the backend's temporary mount points even on cancellation.
        let workspace = tempfile::tempdir_in(&e.opt.data_root)?;
        cmd.env("TMPDIR", workspace.path())
            .args(["export", "--", id]);
        return archive::download(cmd, Some(workspace)).await;
    }
    let out = cmd
        .args(["diff", "--nucleus-json", "--", id])
        .output()
        .await?;
    if !out.status.success() {
        return Err(adapter::backend_error(&out));
    }
    let mut records: Vec<Value> = serde_json::from_slice(&out.stdout).map_err(internal)?;
    // The backend also emits synthetic modifications for parent paths,
    // including repeated "/" entries on transitions between directories.
    let mut seen = std::collections::HashSet::new();
    records.retain(|record| {
        let path = string(&record["Path"]);
        path != "/" && seen.insert(path.to_owned())
    });
    Ok(ok(Value::Array(records)))
}

fn reference(q: &Query) -> Result<String> {
    let repo = q.get("repo");
    let tag = q.get("tag");
    if repo.is_empty() {
        return Err(unsupported("a destination repository is required"));
    }
    if repo.starts_with('-')
        || repo.contains('@')
        || tag.contains(':')
        || [repo, tag].iter().any(|s| s.contains(['\0', '\n', ' ']))
    {
        return Err(bad("invalid image reference"));
    }
    Ok(if tag.is_empty() {
        repo.to_owned()
    } else {
        format!("{repo}:{tag}")
    })
}

fn directive(config: &mut Value, change: &str) -> Result<()> {
    let (key, value) = change
        .trim()
        .split_once(char::is_whitespace)
        .ok_or_else(|| bad("expected image instruction and value"))?;
    let value = value.trim();
    if value.is_empty() || value.contains('\0') {
        return Err(bad("empty or invalid image instruction"));
    }
    match key.to_ascii_uppercase().as_str() {
        "CMD" | "ENTRYPOINT" => {
            let argv = if value.starts_with('[') {
                let args: Vec<String> =
                    serde_json::from_str(value).map_err(|_| bad("expected a JSON string array"))?;
                if args.iter().any(|s| s.contains('\0')) {
                    return Err(bad("invalid argument"));
                }
                json!(args)
            } else {
                json!(["/bin/sh", "-c", value])
            };
            config[if key.eq_ignore_ascii_case("CMD") {
                "Cmd"
            } else {
                "Entrypoint"
            }] = argv;
        }
        "USER" => config["User"] = json!(value),
        "WORKDIR" if value.starts_with('/') => config["WorkingDir"] = json!(value),
        "ENV" | "LABEL" => {
            let (name, val) = value
                .split_once('=')
                .ok_or_else(|| bad("expected NAME=value"))?;
            if name.is_empty()
                || name.contains(char::is_whitespace)
                || val.contains(char::is_whitespace)
                || val.contains(['"', '\'', '\\'])
            {
                return Err(unsupported("expected one unquoted NAME=value per change"));
            }
            if key.eq_ignore_ascii_case("ENV") {
                let mut env = create::strings(&config["Env"])?;
                env.retain(|s| s.split_once('=').is_none_or(|(k, _)| k != name));
                env.push(value.to_owned());
                config["Env"] = json!(env);
            } else {
                create::labels(&mut vec![], &json!({(name):val}))?;
                config["Labels"][name] = json!(val);
            }
        }
        _ => return Err(unsupported(format!("unsupported image instruction {key}"))),
    }
    Ok(())
}

// Keep image env values out of process arguments and the process environment.
// Only the selected OCI image fields cross the boundary, never HostConfig.
fn configure(cmd: &mut Command, e: &Engine, q: &Query, source: &Value) -> Result<fs::File> {
    let mut config = json!({});
    for key in [
        "Env",
        "Entrypoint",
        "Cmd",
        "WorkingDir",
        "User",
        "Labels",
        "ExposedPorts",
        "Volumes",
        "StopSignal",
    ] {
        if !source[key].is_null() {
            config[key] = source[key].clone();
        }
    }
    for change in q.all("changes") {
        directive(&mut config, change)?;
    }
    let mut file = tempfile::tempfile_in(&e.opt.data_root)?;
    file.write_all(&serde_json::to_vec(&config).map_err(internal)?)?;
    cmd.env(
        "NUCLEUS_IMAGE_CONFIG",
        format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd()),
    );
    Ok(file)
}

async fn published(e: &Engine, name: &str, action: &str) -> Result<String> {
    let image = e.inspect("image", name).await?;
    let id = string(&image["Id"]);
    if id.is_empty() {
        return Err(internal("missing image ID"));
    }
    e.event("image", action, id, &json!({"name":name}));
    Ok(id.to_owned())
}

pub async fn import(e: &Engine, req: Request, q: &Query) -> Result<Response> {
    if q.get("fromSrc") != "-" {
        return Err(unsupported("import accepts a rootfs archive on stdin only"));
    }
    let name = reference(q)?;
    let mut cmd = e.command();
    let _config = configure(&mut cmd, e, q, &Value::Null)?;
    cmd.arg("import")
        .arg(format!("--message={}", q.get("message")));
    if !q.get("platform").is_empty() {
        cmd.arg(format!("--platform={}", q.get("platform")));
    }
    cmd.args(["--", "-", &name]);
    resources::upload(cmd, req).await?;
    let id = published(e, &name, "import").await?;
    Ok(ok(json!({"status":id})))
}

pub async fn commit(e: Shared, req: Request, q: Query) -> Result<Response> {
    let id = q.get("container");
    if id.is_empty() {
        return Err(bad("container required"));
    }
    let name = reference(&q)?;
    let pause = match q.get("pause") {
        "" | "true" | "1" => true,
        "false" | "0" => false,
        _ => return Err(bad("invalid pause flag")),
    };
    let b = to_bytes(req.into_body(), 4 * 1024 * 1024)
        .await
        .map_err(|_| bad("invalid commit body"))?;
    if !b.is_empty() {
        let v: Value = serde_json::from_slice(&b).map_err(|_| bad("invalid commit JSON"))?;
        if !v.is_null() && !v.as_object().is_some_and(|o| o.is_empty()) {
            return Err(unsupported("use changes to configure the image"));
        }
    }
    // A cancelled HTTP request must not strand a task paused by commit.
    tokio::spawn(async move {
        let _lock = e.mutations.lock().await;
        let c = e.inspect("container", q.get("container")).await?;
        let mut cmd = snapshot_command(&e);
        let _config = configure(&mut cmd, &e, &q, &c["Config"])?;
        let out = cmd
            .arg("commit")
            .arg(format!(
                "--pause={}",
                pause && c["State"]["Running"] == true
            ))
            .arg(format!("--author={}", q.get("author")))
            .arg(format!("--message={}", q.get("comment")))
            .args(["--", string(&c["Id"]), &name])
            .output()
            .await?;
        if !out.status.success() {
            return Err(adapter::backend_error(&out));
        }
        let image = published(&e, &name, "commit").await?;
        e.container_event(
            string(&c["Id"]),
            "commit",
            &c["Config"]["Labels"],
            string(&c["Name"]),
        );
        Ok(created(json!({"Id":image})))
    })
    .await
    .map_err(internal)?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn change_order_and_argv() {
        let mut cfg = json!({"Env":["OLD=1","KEEP=y"]});
        for s in [
            "ENV OLD=2",
            "LABEL app=test",
            "cmd [\"echo\",\"hello world\"]",
            "WORKDIR /work",
        ] {
            directive(&mut cfg, s).unwrap();
        }
        assert_eq!(
            cfg,
            json!({"Env":["KEEP=y","OLD=2"],"Labels":{"app":"test"},"Cmd":["echo","hello world"],"WorkingDir":"/work"})
        );
        for s in [
            "CMD [1]",
            "RUN touch /file",
            "LABEL dev.nucleus.created=0",
            "ENV A=1 B=2",
            "WORKDIR relative",
        ] {
            assert!(directive(&mut cfg, s).is_err());
        }
    }
}
