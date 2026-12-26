//! Optional Docker Engine endpoint. The runtime has no dependency on this crate.
mod adapter;
mod archive;
mod buildkit;
mod containers;
mod create;
mod devices;
mod events;
mod images;
mod metrics;
mod prune;
mod query;
mod registry;
mod resources;
mod stream;
mod terminal;
mod usage;

use axum::{
    body::{to_bytes, Body},
    extract::{Request, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Json, Router,
};
use clap::Parser;
use rusqlite::Connection;
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    fs, io,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use tokio::{
    net::UnixListener,
    sync::{broadcast, Mutex as AsyncMutex},
};

#[derive(Parser)]
#[command(version, about = "Docker Engine endpoint for Nucleus and containerd")]
struct Options {
    #[arg(long, default_value = "/run/nucleus/docker.sock")]
    socket: PathBuf,
    #[arg(long, default_value = "/var/lib/nucleusd")]
    data_root: PathBuf,
    #[arg(long, default_value = "/run/containerd/containerd.sock")]
    containerd: PathBuf,
    #[arg(long, default_value = "nucleus")]
    runtime: PathBuf,
    #[arg(long, default_value = "nerdctl")]
    nerdctl: PathBuf,
    #[arg(long, default_value = "/run/nucleus/buildkit.sock")]
    buildkit: PathBuf,
    /// Require the hardened OCI profile for every workload.
    #[arg(long)]
    hardened: bool,
    /// Require a user namespace mapping root to an unprivileged account.
    #[arg(long)]
    rootless: bool,
}

struct Engine {
    opt: Options,
    db: Mutex<Connection>,
    mutations: AsyncMutex<()>,
    queries: AsyncMutex<Option<query::Worker>>,
    lifecycle: AsyncMutex<Option<query::Worker>>,
    events: events::Events,
    attachments: Mutex<HashMap<String, tokio::sync::watch::Sender<()>>>,
    execs: Mutex<HashMap<String, stream::Exec>>,
    consoles: Mutex<HashMap<String, terminal::Console>>,
}
type Shared = Arc<Engine>;
type Result<T> = std::result::Result<T, Error>;
#[derive(Debug)]
struct Error(StatusCode, String);
fn bad(msg: impl Into<String>) -> Error {
    Error(StatusCode::BAD_REQUEST, msg.into())
}
fn missing(msg: impl Into<String>) -> Error {
    Error(StatusCode::NOT_FOUND, msg.into())
}
fn conflict(msg: impl Into<String>) -> Error {
    Error(StatusCode::CONFLICT, msg.into())
}
fn unsupported(msg: impl Into<String>) -> Error {
    Error(StatusCode::NOT_IMPLEMENTED, msg.into())
}
fn internal(msg: impl ToString) -> Error {
    Error(StatusCode::INTERNAL_SERVER_ERROR, msg.to_string())
}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        internal(e)
    }
}
impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        internal(e)
    }
}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"message":self.1}))).into_response()
    }
}
fn ok(v: Value) -> Response {
    Json(v).into_response()
}
fn created(v: Value) -> Response {
    (StatusCode::CREATED, Json(v)).into_response()
}
fn empty() -> Response {
    StatusCode::NO_CONTENT.into_response()
}
fn string(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}
fn array(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}
fn entries(v: &Value) -> impl Iterator<Item = (&String, &Value)> {
    v.as_object().into_iter().flatten()
}
fn random_id() -> io::Result<String> {
    use io::Read;
    let mut id = [0; 32];
    fs::File::open("/dev/urandom")?.read_exact(&mut id)?;
    Ok(id.iter().map(|b| format!("{b:02x}")).collect())
}

struct Query(Vec<(String, String)>);
impl Query {
    fn get(&self, key: &str) -> &str {
        self.all(key).next().unwrap_or_default()
    }
    fn all<'a>(&'a self, key: &str) -> impl Iterator<Item = &'a str> {
        let key = key.to_owned();
        self.0
            .iter()
            .filter(move |(k, _)| *k == key)
            .map(|(_, v)| v.as_str())
    }
    fn flag(&self, key: &str) -> bool {
        matches!(self.get(key), "1" | "true" | "True")
    }
    fn filters(&self) -> Result<Value> {
        if self.get("filters").is_empty() {
            return Ok(json!({}));
        }
        let f: Value =
            serde_json::from_str(self.get("filters")).map_err(|_| bad("invalid filters"))?;
        if !f.is_object() {
            return Err(bad("filters must be an object"));
        }
        Ok(f)
    }
}

async fn body(req: Request) -> Result<Value> {
    let b = to_bytes(req.into_body(), 4 * 1024 * 1024)
        .await
        .map_err(|_| bad("body exceeds 4 MiB or is incomplete"))?;
    if b.is_empty() {
        return Ok(json!({}));
    }
    let v: Value = serde_json::from_slice(&b).map_err(|_| bad("invalid JSON"))?;
    if !v.is_object() {
        return Err(bad("expected JSON object"));
    }
    Ok(v)
}

const API: &str = "1.52";
const MIN: &str = "1.44";
fn unversioned(path: &str) -> Result<&str> {
    let path = path.trim_start_matches('/');
    if let Some((v, rest)) = path.split_once('/') {
        if let Some(version) = v.strip_prefix("v1.") {
            if !matches!(version.parse::<u16>(), Ok(44..=52)) {
                return Err(bad(format!("supported API versions {MIN} to {API}")));
            }
            return Ok(rest);
        }
    }
    Ok(path)
}
async fn handle(State(engine): State<Shared>, req: Request) -> Response {
    let mut res = route(engine, req)
        .await
        .unwrap_or_else(Error::into_response);
    let headers = res.headers_mut();
    headers.insert("api-version", API.parse().unwrap());
    headers.insert("ostype", "linux".parse().unwrap());
    headers.insert("builder-version", "2".parse().unwrap());
    res
}
async fn route(e: Shared, req: Request) -> Result<Response> {
    let q = Query(
        form_urlencoded::parse(req.uri().query().unwrap_or("").as_bytes())
            .into_owned()
            .collect(),
    );
    let path = percent_encoding::percent_decode_str(unversioned(req.uri().path())?)
        .decode_utf8()
        .map_err(|_| bad("invalid path"))?
        .into_owned();
    let parts: Vec<_> = path.split('/').collect();
    let method = req.method().to_string();
    if path.contains('\0') {
        return Err(bad("invalid path"));
    }
    eprintln!("{method} /{}", path.escape_debug());
    let arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "amd64"
    };
    match (method.as_str(), parts.as_slice()) {
        ("HEAD" | "GET", ["_ping"]) => Ok("OK".into_response()),
        ("GET", ["version"]) => Ok(ok(
            json!({"Version":env!("CARGO_PKG_VERSION"),"SystemTime":system_time()?,"ApiVersion":API,"MinAPIVersion":MIN,"Os":"linux","Arch":arch,"Platform":{"Name":"Nucleus Engine"},"Components":[{"Name":"Engine","Version":env!("CARGO_PKG_VERSION"),"Details":{"ApiVersion":API,"MinAPIVersion":MIN,"Os":"linux","Arch":arch}}]}),
        )),
        ("GET", ["info"]) => e.info().await,
        ("GET", ["system", "df"]) => usage::disk(&e, &q, req.uri().path()).await,
        ("POST", ["auth"]) => registry::login(&e, body(req).await?).await,
        ("GET", ["containers", id, action @ ("changes" | "export")]) => {
            images::snapshot(&e, id, action).await
        }
        ("POST", ["commit"]) => images::commit(e, req, q).await,
        ("GET", ["images", "get"]) => archive::save(&e, &q).await,
        ("HEAD" | "GET" | "PUT", ["containers", id, "archive"]) => {
            archive::copy(e, req, id, &q).await
        }
        ("GET", ["containers", id, "stats"]) => metrics::stats(e, id, &q).await,
        ("GET", ["containers", id, "top"]) => metrics::top(&e, id, &q).await,
        ("GET", ["events"]) => events::stream(e, &q),
        (
            "POST",
            [kind @ ("containers" | "networks" | "volumes" | "images" | "build"), "prune"],
        ) => prune::run(&e, kind, &q).await,
        ("POST", ["grpc"]) => buildkit::connect(e, req, false).await,
        ("POST", ["session"]) => buildkit::connect(e, req, true).await,
        (_, ["containers" | "exec", ..]) => containers::route(e, req, &method, &parts, q).await,
        (_, ["images" | "volumes" | "networks" | "build", ..]) => {
            resources::route(e, req, &method, &path, q).await
        }
        _ => Err(unsupported(format!(
            "unsupported endpoint {method} /{path}"
        ))),
    }
}

// Never replace a live listener, symlink or unrelated file. A lock also
// excludes simultaneous cold starts while the stale socket is reclaimed.
fn lock(path: &Path) -> io::Result<fs::File> {
    let f = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)?;
    f.try_lock()?;
    Ok(f)
}
fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    // The archive child has its own filesystem root and no Tokio threads.
    if std::env::args_os().nth(1).is_some_and(|s| s == "__archive") {
        return Ok(archive::worker()?);
    }
    serve()
}

#[tokio::main]
async fn serve() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let mut opt = Options::parse();
    let map = fs::read_to_string("/proc/self/uid_map")?;
    let owner = map.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        if fields.next()? != "0" {
            return None;
        }
        fields.next()?.parse::<u32>().ok()
    });
    if opt.rootless && !owner.is_some_and(|id| id > 0) {
        return Err(
            "--rootless requires a private user namespace with a nonzero host owner".into(),
        );
    }
    opt.rootless |= owner != Some(0) || rustix::process::geteuid().as_raw() != 0;
    // SAFETY: before creating any sockets or spawning child processes.
    unsafe {
        libc::umask(0o077);
    }
    fs::create_dir_all(&opt.data_root)?;
    fs::create_dir_all(opt.socket.parent().ok_or("invalid socket path")?)?;
    let _state = lock(&opt.data_root.join("engine.lock"))?;
    let _socket = lock(&opt.socket.with_added_extension("lock"))?;
    if let Ok(meta) = opt.socket.symlink_metadata() {
        if !meta.file_type().is_socket() {
            return Err("refusing to replace a non-socket".into());
        }
        match std::os::unix::net::UnixStream::connect(&opt.socket) {
            Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {
                fs::remove_file(&opt.socket)?
            }
            _ => return Err("socket already in use".into()),
        }
    }
    let db = Connection::open(opt.data_root.join("engine.db"))?;
    db.execute_batch(
        "PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS containers(id TEXT PRIMARY KEY, request TEXT NOT NULL);",
    )?;
    let listener = UnixListener::bind(&opt.socket)?;
    fs::set_permissions(&opt.socket, fs::Permissions::from_mode(0o600))?;
    let engine = Arc::new(Engine {
        opt,
        db: Mutex::new(db),
        mutations: AsyncMutex::new(()),
        queries: AsyncMutex::new(None),
        lifecycle: AsyncMutex::new(None),
        events: events::Events::default(),
        execs: Mutex::default(),
        consoles: Mutex::default(),
        attachments: Mutex::default(),
    });
    // Re-establish exit subscriptions after service restart.
    for c in engine
        .list("container")
        .await
        .map_err(|err| io::Error::other(err.1))?
    {
        if c["State"]["Running"] == true
            || (c["HostConfig"]["AutoRemove"] == true && c["State"]["Status"] == "exited")
        {
            tokio::spawn(containers::monitor(engine.clone(), c));
        } else if c["State"]["Status"] == "exited" {
            containers::release_networks(&engine, string(&c["Id"])).await;
        }
    }
    axum::serve(listener, Router::new().fallback(handle).with_state(engine)).await?;
    Ok(())
}

#[cfg(test)]
mod tests;

fn timestamp(v: &Value) -> i64 {
    time::OffsetDateTime::parse(string(v), &time::format_description::well_known::Rfc3339)
        .map_or(0, |t| t.unix_timestamp())
}

fn system_time() -> Result<String> {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .map_err(internal)
}
