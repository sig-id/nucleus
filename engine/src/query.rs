//! Separate private pipes for live reads and serialized lifecycle writes.
use super::*;
use std::{process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::{ChildStdin, ChildStdout, Command},
    sync::oneshot,
    time::timeout,
};

pub struct Worker {
    lifetime: oneshot::Sender<()>,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Reply {
    output: String,
    error: String,
}

impl Worker {
    fn start(mut command: Command, mode: &str) -> io::Result<Self> {
        let mut child = command
            .args(["container", mode])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let (lifetime, dropped) = oneshot::channel();
        let worker = Self {
            input: child.stdin.take().unwrap(),
            output: BufReader::new(child.stdout.take().unwrap()),
            lifetime,
        };
        // Reap even when the client disconnects mid-read and the daemon
        // stays idle. kill_on_drop alone can defer reaping until another spawn.
        tokio::spawn(async move {
            tokio::select! {
                _ = child.wait() => (),
                _ = dropped => {
                    let _ = child.start_kill();
                    let _ = child.wait().await;
                }
            }
        });
        Ok(worker)
    }

    async fn exchange(&mut self, message: &Value) -> io::Result<Reply> {
        let mut request = serde_json::to_vec(message)?;
        request.push(b'\n');
        self.input.write_all(&request).await?;
        let mut buf = Vec::new();
        (&mut self.output)
            .take(32 * 1024 * 1024)
            .read_until(b'\n', &mut buf)
            .await?;
        if buf.last() != Some(&b'\n') {
            return Err(io::Error::other("missing or oversized helper reply"));
        }
        Ok(serde_json::from_slice(&buf)?)
    }
}

impl Engine {
    fn packaged_backend(&self) -> Option<PathBuf> {
        if self.opt.nerdctl != Path::new("nerdctl") {
            return None;
        }
        std::env::var_os("NUCLEUS_QUERY_NERDCTL").map(PathBuf::from)
    }

    // Only the exact argv forms emitted by the lifecycle code qualify.
    // Once submitted, a mutation is never retried, even on a broken pipe.
    pub(super) async fn lifecycle(&self, args: &[&str]) -> Result<String> {
        let Some(program) = self.packaged_backend() else {
            return self.run(args).await;
        };
        let (request, expected) = match args {
            ["create", flags @ ..] => (json!({"Action":"create","Args":flags}), None),
            ["start", "--", id] => (json!({"Action":"start","ID":id}), Some(*id)),
            ["stop", "--time", seconds, "--", id] => {
                // Leave ample time for network cleanup before the helper
                // deadline. Implicit and longer grace periods stay on the CLI.
                let Ok(seconds @ 0..=60) = seconds.parse::<u64>() else {
                    return self.run(args).await;
                };
                (
                    json!({"Action":"stop","ID":id,"Seconds":seconds}),
                    Some(*id),
                )
            }
            ["rm", flags @ .., "--", id] if flags.iter().all(|f| matches!(*f, "-f" | "-v")) => (
                json!({"Action":"remove","ID":id,"Force":flags.contains(&"-f"),"Volumes":flags.contains(&"-v")}),
                Some(*id),
            ),
            ["network", "nucleus-release", "--", id] => {
                (json!({"Action":"release","ID":id}), Some(*id))
            }
            _ => return self.run(args).await,
        };
        let mut slot = self.lifecycle.lock().await;
        let mut worker = match slot.take() {
            Some(worker) if !worker.lifetime.is_closed() => worker,
            _ => Worker::start(self.backend(&program), "nucleus-lifecycle")?,
        };
        let response = timeout(Duration::from_secs(120), worker.exchange(&request)).await;
        let Ok(Ok(reply)) = response else {
            return Err(internal("lifecycle acknowledgement lost, outcome unknown"));
        };
        if reply.error.is_empty()
            && (reply.output.len() != 64
                || !reply.output.bytes().all(|b| b.is_ascii_hexdigit())
                || expected.is_some_and(|id| id != reply.output))
        {
            return Err(internal("wrong container in lifecycle acknowledgement"));
        }
        *slot = Some(worker);
        if reply.error.is_empty() {
            Ok(reply.output)
        } else {
            Err(adapter::backend_message(reply.error))
        }
    }

    // None means use the regular CLI. A slow query shouldn't hold up
    // unrelated clients or the lifecycle writer indefinitely.
    pub(super) async fn query(&self, kind: &str, id: Option<&str>) -> Option<Result<String>> {
        let program = self.packaged_backend()?;
        let mut slot = timeout(Duration::from_millis(50), self.queries.lock())
            .await
            .ok()?;
        // Take ownership across await. On cancellation the pipe is discarded,
        // so a late reply cannot be misattributed to another request.
        let mut worker = match slot.take() {
            Some(worker) => worker,
            None => Worker::start(self.backend(&program), "nucleus-query").ok()?,
        };
        let request = json!({"Kind":kind,"ID":id});
        let result = timeout(Duration::from_secs(12), worker.exchange(&request)).await;
        let Ok(Ok(reply)) = result else {
            eprintln!("query helper unavailable, retrying read via CLI");
            return None;
        };
        *slot = Some(worker);
        if reply.error.is_empty() {
            Some(Ok(reply.output))
        } else if matches!(kind, "volume" | "network") {
            // The CLI includes individual lookup failures from logrus in
            // stderr. These libraries only return an aggregate error.
            None
        } else {
            Some(Err(adapter::backend_message(reply.error)))
        }
    }
}
