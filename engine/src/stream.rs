//! Docker's hijacked connections carry raw TTY bytes or framed stdout/stderr.
use super::*;
use hyper_util::rt::TokioIo;
use std::process::Stdio;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
    sync::mpsc,
};
use tokio_stream::wrappers::ReceiverStream;

type Sender = mpsc::Sender<io::Result<Vec<u8>>>;
pub fn channel() -> (Sender, Body) {
    let (tx, rx) = mpsc::channel(32);
    (tx, Body::from_stream(ReceiverStream::new(rx)))
}
pub(super) fn frame(stream: u8, bytes: &[u8], tty: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len() + 8);
    if !tty {
        out.extend([stream, 0, 0, 0]);
        out.extend((bytes.len() as u32).to_be_bytes());
    }
    out.extend(bytes);
    out
}
pub fn upgrade(protocol: &str) -> Response {
    (
        StatusCode::SWITCHING_PROTOCOLS,
        [
            (header::CONNECTION, "Upgrade"),
            (header::UPGRADE, protocol),
            (header::CONTENT_TYPE, "application/vnd.docker.raw-stream"),
        ],
    )
        .into_response()
}
#[derive(Clone, Copy)]
pub(super) struct Streams {
    pub stdin: bool,
    stdout: bool,
    stderr: bool,
    tty: bool,
}

impl Streams {
    fn query(q: &Query, c: &Value) -> Self {
        Self {
            stdin: q.flag("stdin") && c["Config"]["OpenStdin"] == true,
            stdout: q.flag("stdout"),
            stderr: q.flag("stderr"),
            tty: c["Config"]["Tty"] == true,
        }
    }

    // A PTY merges both outputs before we can read them. Every non-TTY
    // producer sends one complete frame per queue item.
    pub fn selected(self, stream: u8) -> bool {
        if self.tty {
            self.stdout || self.stderr
        } else {
            match stream {
                1 => self.stdout,
                2 => self.stderr,
                _ => false,
            }
        }
    }
}

pub struct Exec {
    container: String,
    options: Vec<String>,
    cmd: Vec<String>,
    user: String,
    privileged: bool,
    streams: Streams,
    started: bool,
    pub(super) code: Option<i32>,
}
pub async fn exec_create(e: Shared, name: &str, v: Value) -> Result<Response> {
    let c = e.inspect("container", name).await?;
    if c["State"]["Running"] != true
        || c["State"]["Paused"] == true
        || c["State"]["Restarting"] == true
    {
        return Err(conflict("container is not running or is paused"));
    }
    if !v["Privileged"].is_null() && !v["Privileged"].is_boolean() {
        return Err(bad("expected a boolean for Privileged"));
    }
    let privileged = v["Privileged"] == true;
    // An interrupted create can leave a backend task without a saved
    // launch policy. Require the ordinary runtime to be known explicitly.
    if privileged && (e.opt.hardened || c["HostConfig"]["Runtime"] != "nucleus") {
        return Err(unsupported(
            "privileged exec requires the ordinary Nucleus runtime",
        ));
    }
    let id = random_id()?;
    let streams = Streams {
        stdin: v["AttachStdin"] == true,
        stdout: v["AttachStdout"] == true,
        stderr: v["AttachStderr"] == true,
        tty: v["Tty"] == true,
    };
    let mut options = vec![];
    if privileged {
        options.push("--privileged".into())
    }
    if streams.stdin {
        options.push("-i".into())
    }
    if streams.tty {
        options.push("-t".into())
    }
    create::environment(&mut options, &v["Env"])?;
    let user = string(&v["User"]).to_owned();
    if !user.is_empty() {
        options.push(format!("--user={user}"));
    }
    let cwd = string(&v["WorkingDir"]);
    if !cwd.is_empty() {
        if !cwd.starts_with('/') {
            return Err(bad("exec working directory must be absolute"));
        }
        options.push(format!("--workdir={cwd}"));
    }
    let container = string(&c["Id"]).to_owned();
    let cmd = create::strings(&v["Cmd"])?;
    if cmd.first().is_none_or(String::is_empty) || cmd.iter().any(|arg| arg.contains('\0')) {
        return Err(bad("invalid exec command"));
    }
    let mut execs = e.execs.lock().unwrap();
    if execs.len() >= 4096 {
        execs.retain(|_, v| v.code.is_none());
        if execs.len() >= 4096 {
            return Err(conflict("too many pending execs"));
        }
    }
    execs.insert(
        id.clone(),
        Exec {
            container,
            user,
            privileged,
            options,
            cmd,
            streams,
            started: false,
            code: None,
        },
    );
    Ok(created(json!({"Id":id})))
}
pub fn exec_inspect(e: Shared, id: &str) -> Result<Response> {
    let execs = e.execs.lock().unwrap();
    let x = execs.get(id).ok_or_else(|| missing("unknown exec"))?;
    Ok(ok(json!({
        "ID":id,"ContainerID":x.container,"Running":x.started&&x.code.is_none(),"ExitCode":x.code,
        "OpenStdin":x.streams.stdin,"OpenStdout":x.streams.stdout,"OpenStderr":x.streams.stderr,
        "ProcessConfig":{"entrypoint":x.cmd[0],"arguments":x.cmd[1..],"user":x.user,"tty":x.streams.tty,"privileged":x.privileged}
    })))
}

async fn pump(
    mut cmd: Command,
    tx: Sender,
    streams: Streams,
    stdin: Option<tokio::io::ReadHalf<TokioIo<hyper::upgrade::Upgraded>>>,
) -> io::Result<i32> {
    if stdin.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let input = stdin.map(|mut stream| {
        let mut pipe = child.stdin.take().unwrap();
        tokio::spawn(async move {
            let _ = tokio::io::copy(&mut stream, &mut pipe).await;
        })
    });
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let (mut a, mut b) = ([0u8; 8192], [0u8; 8192]);
    let (mut out, mut err) = (true, true);
    while out || err {
        let (stream, data) = tokio::select! {
            _ = tx.closed() => break,
            n = stdout.read(&mut a), if out => {
                let n = n?;
                if n == 0 { out = false; continue }
                (1, &a[..n])
            }
            n = stderr.read(&mut b), if err => {
                let n = n?;
                if n == 0 { err = false; continue }
                (2, &b[..n])
            }
        };
        if !streams.selected(stream) {
            continue;
        }
        let data = frame(stream, data, streams.tty);
        if tx.send(Ok(data)).await.is_err() {
            break;
        }
    }
    if let Some(input) = input {
        input.abort()
    }
    if tx.is_closed() {
        let _ = child.start_kill();
    }
    Ok(child.wait().await?.code().unwrap_or(1))
}
pub async fn exec_start(e: Shared, id: &str, mut req: Request) -> Result<Response> {
    let upgraded = hyper::upgrade::on(&mut req);
    let opts = body(req).await?;
    let detach = opts["Detach"] == true;
    let (mut cmd, streams) = {
        let mut execs = e.execs.lock().unwrap();
        let x = execs.get_mut(id).ok_or_else(|| missing("unknown exec"))?;
        if x.started {
            return Err(conflict("exec already started"));
        }
        if detach && x.streams.tty {
            return Err(unsupported("detached terminal exec"));
        }
        x.started = true;
        let mut cmd = e.command();
        cmd.arg("exec")
            .args(std::mem::take(&mut x.options))
            .arg("--")
            .arg(&x.container)
            .args(&x.cmd);
        (cmd, x.streams)
    };
    let id = id.to_owned();
    if streams.tty {
        return terminal::exec(e, id, cmd, &opts, streams, upgraded);
    }
    tokio::spawn(async move {
        let code = if detach {
            cmd.stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .await
                .ok()
                .and_then(|s| s.code())
                .unwrap_or(1)
        } else if let Ok(io) = upgraded.await {
            let (r, mut w) = tokio::io::split(TokioIo::new(io));
            let (tx, mut rx) = mpsc::channel::<io::Result<Vec<u8>>>(32);
            let writer = async {
                while let Some(Ok(bytes)) = rx.recv().await {
                    if w.write_all(&bytes).await.is_err() {
                        rx.close();
                        break;
                    }
                }
            };
            let (result, ()) =
                tokio::join!(pump(cmd, tx, streams, streams.stdin.then_some(r)), writer);
            let code = result.unwrap_or(1);
            if let Some(x) = e.execs.lock().unwrap().get_mut(&id) {
                x.code = Some(code)
            }
            return;
        } else {
            1
        };
        if let Some(x) = e.execs.lock().unwrap().get_mut(&id) {
            x.code = Some(code)
        }
    });
    Ok(if detach {
        StatusCode::OK.into_response()
    } else {
        upgrade("tcp")
    })
}

pub async fn logs(e: Shared, name: &str, q: Query) -> Result<Response> {
    let c = e.inspect("container", name).await?;
    let mut cmd = e.command();
    cmd.arg("logs");
    if q.flag("follow") {
        cmd.arg("--follow");
    }
    if q.flag("timestamps") {
        cmd.arg("--timestamps");
    }
    for k in ["tail", "since", "until"] {
        if !q.get(k).is_empty() {
            cmd.arg(format!("--{k}={}", q.get(k)));
        }
    }
    cmd.args(["--", string(&c["Id"])]);
    let streams = Streams::query(&q, &c);
    if !streams.stdout && !streams.stderr {
        return Err(bad("select stdout or stderr for logs"));
    }
    let (tx, b) = channel();
    tokio::spawn(pump(cmd, tx, streams, None));
    Ok((
        [(
            header::CONTENT_TYPE,
            if streams.tty {
                "application/vnd.docker.raw-stream"
            } else {
                "application/vnd.docker.multiplexed-stream"
            },
        )],
        b,
    )
        .into_response())
}
pub async fn attach(e: Shared, name: &str, mut req: Request, q: &Query) -> Result<Response> {
    let mut events = e.events.subscribe();
    let c = e.inspect("container", name).await?;
    let upgraded = hyper::upgrade::on(&mut req);
    let streams = Streams::query(q, &c);
    let reader = if c["HostConfig"]["AutoRemove"] == true {
        Some(
            e.attachments
                .lock()
                .unwrap()
                .entry(string(&c["Id"]).to_owned())
                .or_insert_with(|| tokio::sync::watch::channel(()).0)
                .subscribe(),
        )
    } else {
        None
    };
    if c["Config"]["OpenStdin"] == true || c["Config"]["Tty"] == true {
        return terminal::attach(&e, &c, upgraded, streams, reader);
    }
    tokio::spawn(async move {
        let _reader = reader;
        let Ok(io) = upgraded.await else { return };
        let mut w = TokioIo::new(io);
        let id = string(&c["Id"]);
        if c["State"]["Running"] != true {
            loop {
                let Ok(evt) = events.recv().await else { return };
                if evt["Actor"]["ID"] != id {
                    continue;
                }
                match string(&evt["Action"]) {
                    "start" => break,
                    "destroy" | "start-failed" => return,
                    _ => (),
                }
            }
        }
        // nerdctl logs --follow waits for the logger to flush even when
        // the process has already exited before it attaches.
        let mut cmd = e.command();
        cmd.args(["logs", "-f", "--", id]);
        let (tx, mut rx) = mpsc::channel::<io::Result<Vec<u8>>>(32);
        let task = tokio::spawn(pump(cmd, tx, streams, None));
        while let Some(Ok(bytes)) = rx.recv().await {
            if w.write_all(&bytes).await.is_err() {
                task.abort();
                break;
            }
        }
    });
    Ok(upgrade("tcp"))
}

#[test]
fn docker_stream_frames() {
    assert_eq!(frame(2, b"err", false), b"\x02\0\0\0\0\0\0\x03err");
    assert_eq!(frame(1, b"tty", true), b"tty");
}

#[test]
fn stream_selection_respects_each_subscriber() {
    for stdout in [false, true] {
        for stderr in [false, true] {
            let mut streams = Streams {
                stdin: false,
                stdout,
                stderr,
                tty: false,
            };
            assert_eq!(streams.selected(1), stdout);
            assert_eq!(streams.selected(2), stderr);
            streams.tty = true;
            for byte in [0, 1, 2, 255] {
                assert_eq!(streams.selected(byte), stdout || stderr);
            }
        }
    }
}
