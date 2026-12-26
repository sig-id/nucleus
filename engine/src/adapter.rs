//! All containerd interaction goes through one fixed namespace. CLI
//! arguments and the read-only query protocol keep data separate from flags.
use super::*;
use std::process::Stdio;
use tokio::process::Command;

pub fn backend_error(output: &std::process::Output) -> Error {
    let text = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    backend_message(if text.is_empty() {
        format!("backend exited with {}", output.status)
    } else {
        text
    })
}

pub(super) fn backend_message(text: String) -> Error {
    let lower = text.to_ascii_lowercase();
    let code = if lower.contains("unsupported endpoint:") {
        StatusCode::NOT_IMPLEMENTED
    } else if lower.contains("endpoint conflict:")
        || (lower.contains("requested ip address") && lower.contains("is not available"))
    {
        StatusCode::CONFLICT
    } else if lower.contains("dial unix")
        || lower.contains("connect to containerd")
        || lower.contains("connection refused")
    {
        StatusCode::SERVICE_UNAVAILABLE
    } else if lower.contains("not found")
        || lower.contains("no network found matching")
        || lower.contains("no such")
        || lower.contains("does not exist")
        || lower.contains("no image")
    {
        StatusCode::NOT_FOUND
    } else if lower.contains("in use")
        || lower.contains("already exists")
        || lower.contains("already used")
        || lower.contains("is running")
    {
        StatusCode::CONFLICT
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    Error(code, text)
}

impl Engine {
    pub fn command(&self) -> Command {
        self.backend(&self.opt.nerdctl)
    }
    pub(super) fn backend(&self, program: &Path) -> Command {
        let mut c = Command::new(program);
        c.args(["--namespace", "nucleus", "--address"])
            .arg(&self.opt.containerd)
            .arg("--data-root")
            .arg(self.opt.data_root.join("nerdctl"))
            .arg("--cni-netconfpath")
            .arg(self.opt.data_root.join("net.d"))
            .env(
                "BUILDKIT_HOST",
                format!("unix://{}", self.opt.buildkit.display()),
            )
            .stdin(Stdio::null())
            .kill_on_drop(true);
        c
    }
    pub async fn run(&self, args: &[&str]) -> Result<String> {
        let out = self.command().args(args).output().await?;
        if !out.status.success() {
            return Err(backend_error(&out));
        }
        String::from_utf8(out.stdout).map_err(internal)
    }
    pub async fn inspect(&self, kind: &str, id: &str) -> Result<Value> {
        self.inspect_size(kind, id, false).await
    }
    pub async fn inspect_size(&self, kind: &str, id: &str, size: bool) -> Result<Value> {
        let s = if size {
            self.run(&[kind, "inspect", "--size", "--", id]).await?
        } else if let Some(result) = self.query(kind, Some(id)).await {
            result?
        } else {
            self.run(&[kind, "inspect", "--", id]).await?
        };
        let mut v: Vec<Value> = serde_json::from_str(&s).map_err(internal)?;
        let mut obj = v
            .pop()
            .ok_or_else(|| missing(format!("no such {kind}: {id}")))?;
        if let Some(id) = obj.get("ID").cloned() {
            obj["Id"] = id;
        }
        if kind == "volume" {
            obj["Driver"] = json!("local");
            obj["Scope"] = json!("local");
        }
        if kind == "network" {
            if let Some(created) = obj["Labels"]
                .as_object_mut()
                .and_then(|m| m.remove("dev.nucleus.created"))
            {
                obj["Created"] = created;
            }
            obj["Driver"] = json!(match string(&obj["Name"]) {
                "host" => "host",
                "none" => "null",
                _ => "bridge",
            });
            obj["Scope"] = json!("local");
        }
        if kind == "container" {
            self.normalize(&mut obj)?
        }
        Ok(obj)
    }
    pub async fn list(&self, kind: &str) -> Result<Vec<Value>> {
        let args: &[&str] = match kind {
            "container" => &["ps", "-aq", "--no-trunc"],
            "network" => &["network", "ls", "--format", "{{.Name}}"],
            "volume" => &["volume", "ls", "-q"],
            "image" => &["images", "--names", "--format", "{{.Name}}"],
            _ => unreachable!(),
        };
        let mut objects = Vec::new();
        let ids = match self.query(kind, None).await {
            Some(result) => result?,
            None => self.run(args).await?,
        };
        for id in ids.lines().filter(|s| !s.is_empty()) {
            match self.inspect(kind, id).await {
                Ok(obj) => objects.push(obj),
                Err(Error(StatusCode::NOT_FOUND, _)) => continue,
                Err(err) => return Err(err),
            }
        }
        Ok(objects)
    }
    pub async fn info(&self) -> Result<Response> {
        let containers = self.list("container").await?;
        let count = |state: &str| {
            containers
                .iter()
                .filter(|c| c["State"]["Status"] == state)
                .count()
        };
        Ok(ok(
            json!({"ID":"nucleus","Name":"nucleus","SystemTime":system_time()?,"ServerVersion":env!("CARGO_PKG_VERSION"),
            "Containers":containers.len(),"ContainersRunning":count("running"),
            "ContainersStopped":count("exited")+count("created"),"ContainersPaused":count("paused"),
            "Images":self.list("image").await?.len(),"DockerRootDir":self.opt.data_root,"OSType":"linux",
            "Architecture":std::env::consts::ARCH,"OperatingSystem":"Linux","CgroupVersion":"2",
            "Driver":"overlayfs","LoggingDriver":"json-file","CgroupDriver":"systemd","Swarm":{"LocalNodeState":"inactive"},
            "DefaultRuntime":"nucleus","Runtimes":{"nucleus":{"path":self.opt.runtime}},"SecurityOptions": if self.opt.rootless { vec!["name=rootless"] } else { vec![] },
            "Plugins":{"Volume":["local"],"Network":["bridge","host","null"],"Log":["json-file"]}}),
        ))
    }
}

pub fn matches_filters(f: &Value, obj: &Value) -> bool {
    entries(f).all(|(key, values)| {
        let vals = entries(values)
            .map(|(k, _)| k.as_str())
            .chain(array(values).iter().map(string));
        let mut vals = vals.peekable();
        if vals.peek().is_none() {
            return false;
        }
        if key == "label" {
            return vals.all(|s| match s.split_once('=') {
                Some((k, v)) => obj["Labels"][k] == v,
                None => obj["Labels"].get(s).is_some(),
            });
        }
        vals.any(|s| match key.as_str() {
            "id" => string(&obj["Id"]).starts_with(s),
            "name" => {
                string(&obj["Name"]).contains(s.trim_matches(['^', '$']).trim_start_matches('/'))
            }
            "status" => obj["State"] == s,
            "driver" => obj["Driver"] == s,
            "type" => obj["Type"] == s,
            "container" => string(&obj["Id"]).starts_with(s) || obj["Name"] == s,
            "event" => obj["Action"] == s,
            "scope" => obj["Scope"] == s,
            "reference" => array(&obj["RepoTags"]).iter().any(|v| v == s),
            _ => false,
        })
    })
}

// Unary calls on the private containerd socket. A valid protobuf payload
// alone does not acknowledge a mutation. Require the final gRPC status.
impl Engine {
    pub async fn rpc<T: prost::Message + Default>(
        &self,
        method: &str,
        request: impl prost::Message,
    ) -> Result<T> {
        use hyper::body::Body as _;
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use std::{future::poll_fn, pin::Pin};

        let socket = tokio::net::UnixStream::connect(&self.opt.containerd).await?;
        let (mut client, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(socket))
                .await
                .map_err(internal)?;
        tokio::spawn(connection);
        let mut data = vec![0];
        data.extend((request.encoded_len() as u32).to_be_bytes());
        request.encode(&mut data).map_err(internal)?;
        let req =
            axum::http::Request::post(format!("http://localhost/containerd.services.{method}"))
                .header("content-type", "application/grpc")
                .header("te", "trailers")
                .header("containerd-namespace", "nucleus")
                .body(Body::from(data))
                .map_err(internal)?;
        let (parts, mut body) = client
            .send_request(req)
            .await
            .map_err(internal)?
            .into_parts();
        if parts.status != StatusCode::OK {
            return Err(internal(format!(
                "containerd {method} returned {}",
                parts.status
            )));
        }
        let mut status = parts.headers.get("grpc-status").cloned();
        let mut data = Vec::new();
        while let Some(frame) = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
            let frame = frame.map_err(internal)?;
            if let Some(bytes) = frame.data_ref() {
                if data.len() + bytes.len() > 32 * 1024 * 1024 {
                    return Err(internal("oversized containerd response"));
                }
                data.extend_from_slice(bytes);
            }
            if let Some(headers) = frame.trailers_ref() {
                status = headers.get("grpc-status").cloned();
            }
        }
        match status.as_ref().map(|s| s.as_bytes()) {
            Some(b"0") => (),
            Some(b"5") => return Err(missing(format!("containerd {method}: not found"))),
            _ => return Err(internal(format!("containerd {method} status {status:?}"))),
        }
        if data.len() < 5
            || data[0] != 0
            || u32::from_be_bytes(data[1..5].try_into().unwrap()) as usize != data.len() - 5
        {
            return Err(internal("invalid containerd response"));
        }
        T::decode(&data[5..]).map_err(internal)
    }
}
