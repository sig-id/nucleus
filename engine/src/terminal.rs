//! Bounded I/O for interactive starts and terminal execs. Each task owns
//! the backend process. Detaching a client does not kill the workload.
use super::*;
use hyper_util::rt::TokioIo;
use prost::Message;
use rustix::{pty, termios};
use std::{
    io::{Read, Write},
    os::fd::AsRawFd,
    process::Stdio,
    time::Duration,
};
use tokio::time::{sleep, timeout};
use tokio::{
    io::{unix::AsyncFd, AsyncReadExt, AsyncWriteExt},
    process::Command,
    sync::{mpsc, watch},
};

type Output = Arc<Vec<u8>>;

// Interactive output is lossless for an attached reader. Give each reader
// a bounded queue so fast producers cannot silently overrun the subscriber.
#[derive(Clone, Default)]
struct Readers(Arc<Mutex<Vec<mpsc::Sender<Output>>>>);
impl Readers {
    fn subscribe(&self) -> mpsc::Receiver<Output> {
        let (tx, rx) = mpsc::channel(32);
        let mut clients = self.0.lock().unwrap();
        clients.retain(|c| !c.is_closed());
        clients.push(tx);
        rx
    }
    async fn send(&self, chunk: Output) {
        let clients = self.0.lock().unwrap().clone();
        for client in clients {
            if !matches!(
                timeout(Duration::from_secs(30), client.send(chunk.clone())).await,
                Ok(Ok(()))
            ) {
                self.0.lock().unwrap().retain(|c| !c.same_channel(&client));
            }
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq)]
struct Size(u16, u16);

impl Size {
    fn parse(h: u64, w: u64) -> Result<Self> {
        if h == 0 || w == 0 || h > 65535 || w > 65535 {
            return Err(bad("expected terminal dimensions in 1..65535"));
        }
        Ok(Self(h as u16, w as u16))
    }
    fn apply(self, fd: &fs::File) -> io::Result<()> {
        termios::tcsetwinsize(
            fd,
            termios::Winsize {
                ws_row: self.0,
                ws_col: self.1,
                ws_xpixel: 0,
                ws_ypixel: 0,
            },
        )?;
        Ok(())
    }
}

pub struct Console {
    input: mpsc::Sender<Vec<u8>>,
    out: Readers,
    size: watch::Sender<Size>,
    pending: Option<mpsc::Receiver<Vec<u8>>>,
}
impl Console {
    fn new(opts: &Value) -> Self {
        let size = &opts["ConsoleSize"];
        let size = Size::parse(size[0].as_u64().unwrap_or(0), size[1].as_u64().unwrap_or(0))
            .unwrap_or(Size(24, 80));
        let (input, rx) = mpsc::channel(32);
        Self {
            input,
            out: Readers::default(),
            size: watch::channel(size).0,
            pending: Some(rx),
        }
    }
    fn driver(&mut self) -> Result<Driver> {
        Ok(Driver {
            input: self
                .pending
                .take()
                .ok_or_else(|| conflict("console already running"))?,
            out: self.out.clone(),
            size: self.size.subscribe(),
        })
    }
    fn connect(
        &self,
        upgraded: hyper::upgrade::OnUpgrade,
        streams: stream::Streams,
        close: bool,
        reader: Option<watch::Receiver<()>>,
    ) {
        let input = self.input.clone();
        let mut output = self.out.subscribe();
        tokio::spawn(async move {
            let _reader = reader;
            let Ok(io) = upgraded.await else { return };
            let (mut r, mut w) = tokio::io::split(TokioIo::new(io));
            let receive = async move {
                if !streams.stdin {
                    return;
                }
                let mut buf = [0; 8192];
                while let Ok(n) = r.read(&mut buf).await {
                    if n == 0 {
                        if close {
                            let _ = input.send(vec![]).await;
                        }
                        return;
                    }
                    if input.send(buf[..n].to_vec()).await.is_err() {
                        return;
                    }
                }
            };
            let send = async move {
                while let Some(chunk) = output.recv().await {
                    if streams.selected(chunk[0]) && w.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
            };
            // A half-close ends input only. Never hold output open waiting
            // for a terminal user to close stdin after the program exited.
            tokio::pin!(send);
            tokio::select! {_=receive=>send.await, _=&mut send=>()}
        });
    }
}

struct Driver {
    input: mpsc::Receiver<Vec<u8>>,
    out: Readers,
    size: watch::Receiver<Size>,
}
fn finish(e: &Engine, id: &str, out: &Readers) {
    let mut map = e.consoles.lock().unwrap();
    if map.get(id).is_some_and(|s| Arc::ptr_eq(&s.out.0, &out.0)) {
        map.remove(id);
    }
}

pub fn attach(
    e: &Engine,
    c: &Value,
    upgrade: hyper::upgrade::OnUpgrade,
    streams: stream::Streams,
    reader: Option<watch::Receiver<()>>,
) -> Result<Response> {
    let id = string(&c["Id"]);
    let mut map = e.consoles.lock().unwrap();
    if c["State"]["Running"] == true && !map.contains_key(id) {
        return Err(conflict("no live console for this process"));
    }
    let console = map
        .entry(id.into())
        .or_insert_with(|| Console::new(&c["HostConfig"]));
    console.connect(
        upgrade,
        streams,
        c["Config"]["StdinOnce"] == true && c["Config"]["Tty"] != true,
        reader,
    );
    Ok(stream::upgrade("tcp"))
}
pub fn resize(e: &Engine, id: &str, q: &Query) -> Result<Response> {
    let size = Size::parse(
        q.get("h").parse().unwrap_or_default(),
        q.get("w").parse().unwrap_or_default(),
    )?;
    let map = e.consoles.lock().unwrap();
    let session = map.get(id).ok_or_else(|| conflict("no live terminal"))?;
    session.size.send_replace(size);
    Ok(StatusCode::OK.into_response())
}

pub fn exec(
    e: Shared,
    id: String,
    cmd: Command,
    opts: &Value,
    streams: stream::Streams,
    upgrade: hyper::upgrade::OnUpgrade,
) -> Result<Response> {
    let mut session = Console::new(opts);
    let driver = session.driver()?;
    session.connect(upgrade, streams, false, None);
    e.consoles.lock().unwrap().insert(id.clone(), session);
    tokio::spawn(async move {
        let out = driver.out.clone();
        let result = driver.pty(cmd).await;
        let code = match result {
            Ok(code) => code,
            Err(err) => {
                out.send(Arc::new(format!("{err}\r\n").into_bytes())).await;
                1
            }
        };
        if let Some(exec) = e.execs.lock().unwrap().get_mut(&id) {
            exec.code = Some(code)
        }
        finish(&e, &id, &out);
    });
    Ok(stream::upgrade("tcp"))
}

impl Driver {
    async fn pty(mut self, mut cmd: Command) -> io::Result<i32> {
        let flags = pty::OpenptFlags::RDWR | pty::OpenptFlags::CLOEXEC | pty::OpenptFlags::NOCTTY;
        let master = pty::openpt(flags)?;
        pty::grantpt(&master)?;
        pty::unlockpt(&master)?;
        let slave = fs::File::from(pty::ioctl_tiocgptpeer(&master, flags)?);
        let mut attr = termios::tcgetattr(&slave)?;
        attr.make_raw();
        termios::tcsetattr(&slave, termios::OptionalActions::Now, &attr)?;
        self.size.borrow_and_update().apply(&slave)?;
        let master = fs::File::from(master);
        rustix::fs::fcntl_setfl(&master, rustix::fs::OFlags::NONBLOCK)?;
        // SAFETY: File exclusively owns the descriptor and stays inside
        // AsyncFd until deregistration. No code replaces or closes its fd.
        let master = unsafe { AsyncFd::register(master)? };
        cmd.stdin(slave.try_clone()?)
            .stdout(slave)
            // A terminal already combines both workload streams. The CLI's
            // own diagnostics belong in the service journal.
            .stderr(Stdio::inherit());
        // SAFETY: only async-signal-safe system calls between fork and exec.
        // A controlling terminal delivers SIGWINCH to the backend process.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn()?;
        drop(cmd);
        let relay = async {
            let mut buf = [0; 8192];
            loop {
                let n = match master
                    .async_io(tokio::io::Interest::READABLE, |mut f| f.read(&mut buf))
                    .await
                {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(err) if err.raw_os_error() == Some(libc::EIO) => break,
                    Err(err) => return Err(err),
                };
                self.out.send(Arc::new(buf[..n].to_vec())).await;
            }
            Ok::<_, io::Error>(())
        };
        let input = async {
            while let Some(data) = self.input.recv().await {
                let mut chunk = &data[..];
                while !chunk.is_empty() {
                    let n = master
                        .async_io(tokio::io::Interest::WRITABLE, |mut f| f.write(chunk))
                        .await?;
                    if n == 0 {
                        return Err(io::Error::from(io::ErrorKind::WriteZero));
                    }
                    chunk = &chunk[n..];
                }
            }
            Ok::<_, io::Error>(())
        };
        let resize = async {
            while self.size.changed().await.is_ok() {
                self.size.borrow_and_update().apply(master.get_ref())?;
            }
            Ok::<_, io::Error>(())
        };
        tokio::select! {
            result=relay=>result?,
            result=input=>result?,
            result=resize=>result?,
        }
        Ok(child.wait().await?.code().unwrap_or(1))
    }
}

// Wire fields from containerd.services.tasks.v1.Tasks and containerd.v1.types.Process.
#[derive(Message, PartialEq)]
struct TaskRequest {
    #[prost(string, tag = "1")]
    container_id: String,
    #[prost(bool, tag = "3")]
    stdin: bool,
}
#[derive(Message, PartialEq)]
struct TaskResponse {
    #[prost(message, optional, tag = "1")]
    process: Option<Process>,
}
#[derive(Message, PartialEq)]
struct Process {
    #[prost(uint32, tag = "3")]
    pid: u32,
    #[prost(int32, tag = "4")]
    status: i32,
    #[prost(string, tag = "5")]
    stdin: String,
    #[prost(bytes = "vec", tag = "10")]
    exited_at: Vec<u8>,
}

async fn task_rpc(e: &Engine, id: &str, close: bool) -> Result<Option<Process>> {
    let op = if close { "CloseIO" } else { "Get" };
    let req = TaskRequest {
        container_id: id.into(),
        stdin: close,
    };
    match e
        .rpc::<TaskResponse>(&format!("tasks.v1.Tasks/{op}"), req)
        .await
    {
        Ok(res) => Ok(res.process),
        Err(Error(StatusCode::NOT_FOUND, _)) if !close => Ok(None),
        Err(err) => Err(err),
    }
}

// The packaged backend preserves the workload exit code without printing
// a diagnostic, so even stderr that looks like a backend error is opaque.
async fn copy_pipe(
    mut pipe: impl tokio::io::AsyncRead + Unpin,
    out: &Readers,
    stream: u8,
) -> io::Result<()> {
    let mut buf = [0; 8192];
    loop {
        let n = pipe.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        out.send(Arc::new(stream::frame(stream, &buf[..n], false)))
            .await;
    }
}

impl Driver {
    async fn pipes(mut self, mut cmd: Command, e: Shared, id: String) -> io::Result<i32> {
        // The backend can log warnings while either stream is active.
        // Leave fd 2 in the service journal and pass a separate pipe for
        // the workload's stderr. No parsing or rewriting of binary data.
        let (read, write) = io::pipe()?;
        let stderr = tokio::net::unix::pipe::Receiver::from_owned_fd(read.into())?;
        let fd = write.as_raw_fd();
        cmd.env("NUCLEUS_STDERR_FD", fd.to_string());
        // SAFETY: write is owned until spawn returns. Only the forked
        // child clears CLOEXEC via the async-signal-safe fcntl syscall.
        unsafe {
            cmd.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = cmd
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;
        drop(write);
        let stdout = child.stdout.take().unwrap();
        let drain = async {
            tokio::try_join!(
                copy_pipe(stdout, &self.out, 1),
                copy_pipe(stderr, &self.out, 2)
            )
        };
        let input = async {
            // nerdctl start --attach wires output to the logger. Its stdin
            // reader is /dev/null. The shim holds this FIFO open until CloseIO.
            let mut data = self.input.recv().await;
            let (mut pipe, fifo) = loop {
                if !e
                    .consoles
                    .lock()
                    .unwrap()
                    .get(&id)
                    .is_some_and(|c| Arc::ptr_eq(&c.out.0, &self.out.0))
                {
                    return;
                }
                if let Ok(Some(p)) = task_rpc(&e, &id, false).await {
                    if p.status == 2 && !p.stdin.is_empty() {
                        if let Ok(pipe) =
                            tokio::net::unix::pipe::OpenOptions::new().open_sender(&p.stdin)
                        {
                            break (pipe, p.stdin);
                        }
                    }
                }
                sleep(Duration::from_millis(20)).await;
            };
            while let Some(bytes) = data {
                if bytes.is_empty() {
                    drop(pipe);
                    // CloseIO addresses the container ID, which can be
                    // reused across restarts. Protect the generation check
                    // and close with the lifecycle writer lock.
                    let _guard = e.mutations.lock().await;
                    if !matches!(task_rpc(&e,&id,false).await,Ok(Some(p)) if p.stdin==fifo) {
                        break;
                    }
                    if let Err(err) = task_rpc(&e, &id, true).await {
                        eprintln!("closing input for {id}: {}", err.1)
                    }
                    break;
                }
                if pipe.write_all(&bytes).await.is_err() {
                    break;
                }
                data = self.input.recv().await;
            }
        };
        tokio::pin!(drain);
        tokio::select! {_=input=>drain.await,r=&mut drain=>r}?;
        Ok(child.wait().await?.code().unwrap_or(1))
    }
}

// Start is acknowledged once containerd has observed this generation. The
// child must continue pumping after the HTTP mutation lock is released.
pub async fn start(e: Shared, c: &Value) -> Result<()> {
    let id = string(&c["Id"]).to_owned();
    let tty = c["Config"]["Tty"] == true;
    let old = task_rpc(&e, &id, false).await?;
    let driver = {
        let mut map = e.consoles.lock().unwrap();
        let console = map
            .entry(id.clone())
            .or_insert_with(|| Console::new(&c["HostConfig"]));
        if console.pending.is_none() {
            *console = Console::new(&c["HostConfig"])
        }
        console.driver()?
    };
    let mut cmd = e.command();
    cmd.args(["start", "-a"]);
    if tty {
        cmd.arg("-i");
    }
    cmd.args(["--", &id]);
    let engine = e.clone();
    let key = id.clone();
    let mut runner = tokio::spawn(async move {
        let out = driver.out.clone();
        let result = if tty {
            driver.pty(cmd).await
        } else {
            driver.pipes(cmd, engine.clone(), key.clone()).await
        };
        finish(&engine, &key, &out);
        result
    });
    let started = timeout(Duration::from_secs(30), async {
        loop {
            let done = runner.is_finished();
            if let Some(p) = task_rpc(&e, &id, false).await? {
                if p.status == 2 || p.status == 3 && old.as_ref() != Some(&p) {
                    return Ok(());
                }
            }
            if done {
                return Err(internal("interactive task failed to start"));
            }
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| Err(internal("interactive start timed out")));
    if started.is_err() {
        runner.abort();
        let _ = (&mut runner).await;
        e.consoles.lock().unwrap().remove(&id);
    }
    started
}

#[test]
fn size_bounds() {
    assert!(Size::parse(0, 80).is_err());
    assert!(Size::parse(24, 65536).is_err());
    assert_eq!(Size::parse(32, 100).unwrap(), Size(32, 100));
}

#[tokio::test]
async fn readers_are_independent_and_share_order() {
    let out = Readers::default();
    let mut first = out.subscribe();
    let mut second = out.subscribe();
    out.send(Arc::new(vec![1])).await;
    assert_eq!(first.recv().await.unwrap().as_slice(), [1]);
    drop(first);
    out.send(Arc::new(vec![2])).await;
    drop(out);
    assert_eq!(second.recv().await.unwrap().as_slice(), [1]);
    assert_eq!(second.recv().await.unwrap().as_slice(), [2]);
    assert!(second.recv().await.is_none());
}

#[tokio::test]
async fn closing_the_driver_drains_last_frames() {
    let (mut src, pipe) = tokio::io::duplex(8);
    let out = Readers::default();
    let mut reader = out.subscribe();
    let data = b"hello\ntime=\"2026-01-01T00:00:00Z\" level=fatal msg=\"1 errors:\\n\"\n";
    let send = async move { src.write_all(data).await.unwrap() };
    let ((), drained) = tokio::join!(send, copy_pipe(pipe, &out, 2));
    drained.unwrap();
    drop(out);
    let mut received = Vec::new();
    while let Some(frame) = reader.recv().await {
        assert_eq!(frame[0], 2);
        received.extend_from_slice(&frame[8..]);
    }
    assert_eq!(&received, data);
}
