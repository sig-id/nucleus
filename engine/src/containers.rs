use super::*;
use rusqlite::OptionalExtension;
use tokio::time::{timeout, Duration};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Absent,
    Created,
    Running,
    Exited,
    Removed,
}
impl Phase {
    pub fn step(self, action: &str) -> Option<Self> {
        use Phase::*;
        match (self, action) {
            (Absent, "create") => Some(Created),
            (Created | Exited, "start") => Some(Running),
            (Running, "exit") => Some(Exited),
            (Created | Exited, "remove") => Some(Removed),
            _ => None,
        }
    }
    fn observed(c: &Value) -> Result<Self> {
        match string(&c["State"]["Status"]) {
            "created" => Ok(Self::Created),
            "exited" => Ok(Self::Exited),
            "running" | "paused" => Ok(Self::Running),
            _ => Err(conflict("container is changing state")),
        }
    }
}
impl Engine {
    pub fn normalize(&self, c: &mut Value) -> Result<()> {
        let request: Option<String> = self
            .db
            .lock()
            .unwrap()
            .query_row(
                "SELECT request FROM containers WHERE id=?1",
                [string(&c["Id"])],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(request) = request {
            let v: Value = serde_json::from_str(&request).map_err(internal)?;
            for (k, val) in entries(&v) {
                if !matches!(k.as_str(), "HostConfig" | "NetworkingConfig")
                    && !val.is_null()
                    && (c["Config"][k].is_null()
                        || matches!(k.as_str(), "Image" | "Labels" | "Healthcheck"))
                {
                    c["Config"][k] = val.clone()
                }
            }
            for (k, val) in entries(&v["HostConfig"]) {
                if !val.is_null() {
                    c["HostConfig"][k] = val.clone()
                }
            }
            c["HostConfig"]["Runtime"] = json!(if self.opt.hardened
                || v["HostConfig"]["Runtime"] == "nucleus-hardened"
            {
                "nucleus-hardened"
            } else {
                "nucleus"
            });
            for (network, ep) in entries(&v["NetworkingConfig"]["EndpointsConfig"]) {
                let network = if network == "default"
                    && matches!(
                        string(&v["HostConfig"]["NetworkMode"]),
                        "" | "default" | "bridge"
                    ) {
                    "bridge"
                } else {
                    network
                };
                // A create request is not proof of continued membership.
                if let Some(ns) = c["NetworkSettings"]["Networks"].get_mut(network) {
                    if string(&ns["NetworkID"]).is_empty() {
                        ns["NetworkID"] = ep["NetworkID"].clone();
                    }
                }
            }
        }
        if c["State"]["Running"] == true
            && c["State"]["Health"].is_null()
            && matches!(
                string(&c["Config"]["Healthcheck"]["Test"][0]),
                "CMD" | "CMD-SHELL"
            )
        {
            c["State"]["Health"] = json!({"Status":"starting","FailingStreak":0,"Log":[]});
        }
        if string(&c["State"]["Status"]).is_empty() {
            c["State"]["Status"] = json!("created")
        }
        if !string(&c["Name"]).starts_with('/') {
            c["Name"] = json!(format!("/{}", string(&c["Name"])))
        }
        Ok(())
    }
    // nerdctl keys hosts metadata by the exact --network argument.
    // Resolve hexadecimal references under the same lock as create so
    // peers joining by ID and by name share one discovery domain. Network
    // inspect gives exact names precedence over matching ID prefixes.
    async fn canonical_networks(&self, v: &mut Value) -> Result<()> {
        let mode = string(&v["HostConfig"]["NetworkMode"]).to_owned();
        let refs: std::collections::BTreeSet<_> =
            entries(&v["NetworkingConfig"]["EndpointsConfig"])
                .map(|(key, _)| key.as_str())
                .chain([mode.as_str()])
                .filter(|key| {
                    !key.is_empty() && key.len() <= 64 && key.bytes().all(|b| b.is_ascii_hexdigit())
                })
                .map(str::to_owned)
                .collect();
        for key in refs {
            let network = self.inspect("network", &key).await?;
            let name = string(&network["Name"]);
            if name.is_empty() {
                return Err(internal("backend returned an unnamed network"));
            }
            if name == key {
                continue;
            }
            if key == mode {
                v["HostConfig"]["NetworkMode"] = json!(name);
            }
            if let Some(endpoints) = v
                .pointer_mut("/NetworkingConfig/EndpointsConfig")
                .and_then(Value::as_object_mut)
            {
                if let Some(ep) = endpoints.remove(&key) {
                    if endpoints.insert(name.to_owned(), ep).is_some() {
                        return Err(bad("multiple endpoints for one network"));
                    }
                }
            }
        }
        Ok(())
    }
    async fn create(&self, q: &Query, mut v: Value) -> Result<Response> {
        let _lock = self.mutations.lock().await;
        self.canonical_networks(&mut v).await?;
        let create::Plan { args, addresses } = create::plan(&self.opt, q.get("name"), &v)?;
        for (name, ip) in addresses {
            create::check_ipv4(&self.inspect("network", &name).await?, ip)?;
        }
        if !q.get("name").is_empty() {
            match self.inspect("container", q.get("name")).await {
                Ok(_) => return Err(conflict("container name already in use")),
                Err(Error(StatusCode::NOT_FOUND, _)) => (),
                Err(err) => return Err(err),
            }
        }
        let image = string(&v["Image"]);
        if !matches!(self.query("image-exists", Some(image)).await, Some(Ok(s)) if s == "present") {
            self.inspect("image", image).await?;
        }
        let out = self
            .lifecycle(&args.iter().map(String::as_str).collect::<Vec<_>>())
            .await?;
        let id = out.trim();
        if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(internal("invalid container ID from backend"));
        }
        // Persist service-enforced hardening even if the daemon default
        // changes between create and a later privileged exec request.
        if self.opt.hardened {
            v["HostConfig"]["Runtime"] = json!("nucleus-hardened");
        }
        let saved = self
            .db
            .lock()
            .unwrap()
            .execute("INSERT INTO containers VALUES(?1,?2)", [id, &v.to_string()]);
        if let Err(err) = saved {
            let _ = self.lifecycle(&["rm", "--", id]).await;
            return Err(err.into());
        }
        debug_assert_eq!(Phase::Absent.step("create"), Some(Phase::Created));
        self.container_event(id, "create", &v["Labels"], q.get("name"));
        Ok(created(json!({"Id":id,"Warnings":[]})))
    }
    pub(super) fn container_event(&self, id: &str, action: &str, labels: &Value, name: &str) {
        let mut attrs = labels.clone();
        attrs["name"] = json!(name.trim_start_matches('/'));
        self.event("container", action, id, &attrs)
    }
    pub(super) async fn remove(&self, id: &str, force: bool, volumes: bool) -> Result<()> {
        let mut args = vec!["rm"];
        if force {
            args.push("-f")
        }
        if volumes {
            args.push("-v")
        }
        args.extend(["--", id]);
        self.lifecycle(&args).await?;
        self.attachments.lock().unwrap().remove(id);
        self.consoles.lock().unwrap().remove(id);
        self.db
            .lock()
            .unwrap()
            .execute("DELETE FROM containers WHERE id=?1", [id])?;
        Ok(())
    }
}

pub(super) fn summary(v: Value) -> Value {
    let mut ports = vec![];
    for (key, hosts) in entries(&v["NetworkSettings"]["Ports"]) {
        let Some((port, proto)) = key.split_once('/') else {
            continue;
        };
        for host in array(hosts) {
            ports.push(json!({"PrivatePort":port.parse::<u16>().unwrap_or(0),"Type":proto,"IP":host["HostIp"],"PublicPort":string(&host["HostPort"]).parse::<u16>().unwrap_or(0)}))
        }
    }
    let command = std::iter::once(string(&v["Path"]))
        .chain(array(&v["Args"]).iter().map(string))
        .collect::<Vec<_>>()
        .join(" ");
    json!({"Id":v["Id"],"Name":v["Name"],"Names":[v["Name"]],"Image":v["Config"]["Image"],"ImageID":v["Image"],
        "Labels":v["Config"]["Labels"],"State":v["State"]["Status"],"Status":v["State"]["Status"],"Created":timestamp(&v["Created"]),
        "Command":command,"Ports":ports,"Mounts":v["Mounts"],"NetworkSettings":v["NetworkSettings"],"HostConfig":{"NetworkMode":v["HostConfig"]["NetworkMode"]}})
}

pub async fn route(
    e: Shared,
    req: Request,
    method: &str,
    parts: &[&str],
    q: Query,
) -> Result<Response> {
    match (method, parts) {
        ("GET", ["containers", "json"]) => {
            let f = q.filters()?;
            let mut items = vec![];
            for v in e.list("container").await? {
                if !q.flag("all") && v["State"]["Running"] != true && v["State"]["Paused"] != true {
                    continue;
                }
                let c = summary(v);
                if adapter::matches_filters(&f, &c) {
                    items.push(c)
                }
            }
            Ok(ok(Value::Array(items)))
        }
        ("POST", ["containers", "create"]) => {
            let request = body(req).await?;
            // Complete backend changes and metadata even if the HTTP peer leaves.
            tokio::spawn(async move { e.create(&q, request).await })
                .await
                .map_err(internal)?
        }
        ("GET", ["containers", id, "json"]) => {
            Ok(ok(e.inspect_size("container", id, q.flag("size")).await?))
        }
        ("POST", ["containers", id, "exec"]) => stream::exec_create(e, id, body(req).await?).await,
        ("POST", ["exec", id, "start"]) => stream::exec_start(e, id, req).await,
        ("GET", ["exec", id, "json"]) => stream::exec_inspect(e, id),
        ("GET", ["containers", id, "logs"]) => stream::logs(e, id, q).await,
        ("POST", ["containers", id, "attach"]) => stream::attach(e, id, req, &q).await,
        ("POST", ["exec", id, "resize"]) => terminal::resize(&e, id, &q),
        ("POST", ["containers", id, "resize"]) => {
            let c = e.inspect("container", id).await?;
            terminal::resize(&e, string(&c["Id"]), &q)
        }
        ("POST", ["containers", id, "wait"]) => wait(e, id, &q).await,
        ("POST", ["containers", id, "update"]) => update(e, id, body(req).await?).await,
        ("POST", ["containers", id, action]) => mutation(e, id, action, q).await,
        ("DELETE", ["containers", id]) => mutation(e, id, "remove", q).await,
        _ => Err(unsupported("unsupported container operation")),
    }
}

// The Docker client sends a complete Resources object, including zero values
// for controls it did not change. Never reset unrelated limits on update.
fn changes(v: &Value) -> Result<(Vec<String>, Value)> {
    let mut args = vec!["update".to_owned()];
    let mut patch = json!({});
    for (key, val) in entries(v) {
        if val.is_null()
            || val == 0
            || val == ""
            || val == false
            || val.as_array().is_some_and(Vec::is_empty)
            || val.as_object().is_some_and(serde_json::Map::is_empty)
            || (key == "RestartPolicy" && string(&val["Name"]).is_empty())
        {
            continue;
        }
        let flag = match key.as_str() {
            "Memory" => "memory",
            "MemorySwap" => "memory-swap",
            "MemoryReservation" => "memory-reservation",
            "PidsLimit" => "pids-limit",
            "CpuShares" => "cpu-shares",
            "CpuQuota" => "cpu-quota",
            "CpuPeriod" => "cpu-period",
            "NanoCpus" => "cpus",
            _ => return Err(unsupported(format!("unsupported update field {key}"))),
        };
        let n = val
            .as_i64()
            .ok_or_else(|| bad("expected integer resource limit"))?;
        if n < 0 && !(n == -1 && matches!(flag, "cpu-quota" | "memory-swap" | "pids-limit")) {
            return Err(bad("invalid resource limit"));
        }
        if flag == "cpus" {
            args.push(format!("--cpus={}", n as f64 / 1e9));
        } else {
            args.push(format!("--{flag}={n}"));
        }
        patch[key] = val.clone();
    }
    if args.len() == 1 {
        return Err(bad("no resource changes"));
    }
    if !patch["MemorySwap"].is_null() && patch["Memory"].is_null() {
        return Err(unsupported("memory-swap requires memory"));
    }
    if !patch["NanoCpus"].is_null()
        && (!patch["CpuPeriod"].is_null() || !patch["CpuQuota"].is_null())
    {
        return Err(bad("cpus conflicts with cpu-period and cpu-quota"));
    }
    Ok((args, patch))
}

async fn update(e: Shared, name: &str, v: Value) -> Result<Response> {
    let (mut args, patch) = changes(&v)?;
    let _lock = e.mutations.lock().await;
    let c = e.inspect("container", name).await?;
    let id = string(&c["Id"]);
    args.extend(["--".to_owned(), id.to_owned()]);
    e.run(&args.iter().map(String::as_str).collect::<Vec<_>>())
        .await?;
    e.db.lock().unwrap().execute(
        "UPDATE containers SET request=json_patch(request,?1) WHERE id=?2",
        [&json!({"HostConfig":patch}).to_string(), id],
    )?;
    e.container_event(id, "update", &c["Config"]["Labels"], string(&c["Name"]));
    Ok(ok(json!({"Warnings":[]})))
}

#[test]
fn update_is_partial_and_rejects_unsupported_changes() {
    let (args, patch) =
        changes(&json!({"Memory":0,"CpuPeriod":0,"PidsLimit":10,"RestartPolicy":{"Name":""}}))
            .unwrap();
    assert_eq!(args, ["update", "--pids-limit=10"]);
    assert_eq!(patch, json!({"PidsLimit":10}));
    assert!(changes(&json!({"MemorySwap":-1})).is_err());
    assert!(changes(&json!({"PidsLimit":10,"Devices":[{}]})).is_err());
}

async fn mutation(e: Shared, name: &str, action: &str, q: Query) -> Result<Response> {
    let (name, action) = (name.to_owned(), action.to_owned());
    tokio::spawn(async move { mutate(e, &name, &action, &q).await })
        .await
        .map_err(internal)?
}

async fn mutate(e: Shared, name: &str, action: &str, q: &Query) -> Result<Response> {
    let _lock = e.mutations.lock().await;
    let c = e.inspect("container", name).await?;
    let id = string(&c["Id"]);
    let phase = Phase::observed(&c)?;
    let mut args = vec![action];
    match action {
        "start" if phase.step("start").is_none() => {
            return Ok(StatusCode::NOT_MODIFIED.into_response())
        }
        "stop" if phase != Phase::Running => return Ok(StatusCode::NOT_MODIFIED.into_response()),
        "stop" | "restart" => {
            if !q.get("t").is_empty() {
                args.extend(["--time", q.get("t")])
            }
        }
        "kill" => {
            if !q.get("signal").is_empty() {
                args.extend(["--signal", q.get("signal")])
            }
        }
        "start" | "pause" | "unpause" => (),
        "remove" => {
            if phase.step("remove").is_none() && !q.flag("force") {
                return Err(conflict("container is running"));
            }
            e.remove(id, q.flag("force"), q.flag("v")).await?;
        }
        "rename" => (),
        _ => return Err(unsupported("unsupported container action")),
    }
    if action != "remove" {
        args.extend(["--", id]);
        if action == "rename" {
            args.push(q.get("name"))
        }
        let interactive = c["Config"]["OpenStdin"] == true || c["Config"]["Tty"] == true;
        let reset_health = matches!(action, "restart" | "start" | "unpause")
            && matches!(
                string(&c["Config"]["Healthcheck"]["Test"][0]),
                "CMD" | "CMD-SHELL"
            )
            && phase != Phase::Created
            && (action != "unpause" || c["State"]["Paused"] == true);
        if (interactive || reset_health) && action == "restart" {
            if phase == Phase::Running {
                args[0] = "stop";
                e.run(&args).await?;
            }
            args = vec!["start", "--", id];
        }
        if reset_health {
            // nerdctl cleans up the previous timer, but a probe running
            // during shutdown can still own its transient service name.
            // Drain both units before start recreates them. Missing units
            // are normal after the probe has already cleaned up.
            let mut systemctl = tokio::process::Command::new("systemctl");
            if e.opt.rootless {
                systemctl.arg("--user");
            }
            systemctl
                .args([
                    "stop",
                    "--",
                    &format!("{id}.timer"),
                    &format!("{id}.service"),
                ])
                .output()
                .await?;
        }
        let result = if interactive && matches!(action, "start" | "restart") {
            terminal::start(e.clone(), &c).await
        } else {
            e.lifecycle(&args).await.map(|_| ())
        };
        if let Err(error) = result {
            if interactive && matches!(action, "start" | "restart") {
                e.consoles.lock().unwrap().remove(id);
            }
            // docker run has already subscribed to attach and wait. Both
            // must terminate on an unsuccessful launch as well as on exit.
            if action == "start" {
                e.container_event(
                    id,
                    "start-failed",
                    &c["Config"]["Labels"],
                    string(&c["Name"]),
                );
                if c["HostConfig"]["AutoRemove"] == true && e.remove(id, false, true).await.is_ok()
                {
                    e.container_event(id, "destroy", &c["Config"]["Labels"], string(&c["Name"]));
                }
            }
            return Err(error);
        }
    }
    e.container_event(
        id,
        if action == "remove" {
            "destroy"
        } else {
            action
        },
        &c["Config"]["Labels"],
        string(&c["Name"]),
    );
    if matches!(action, "start" | "restart") {
        tokio::spawn(monitor(e.clone(), c));
    }
    Ok(empty())
}

// A wait subscription must return headers immediately. The Docker CLI
// subscribes *before* starting the process and waits for the headers first.
async fn wait(e: Shared, name: &str, q: &Query) -> Result<Response> {
    let mut events = e.events.subscribe();
    let c = e.inspect("container", name).await?;
    let condition = q.get("condition");
    let id = string(&c["Id"]).to_owned();
    let removed = condition == "removed";
    let next = condition == "next-exit";
    let (tx, body) = stream::channel();
    tokio::spawn(async move {
        let mut code = c["State"]["ExitCode"].as_i64().unwrap_or_default();
        if removed || next || c["State"]["Running"] == true {
            loop {
                tokio::select! {
                    _=tx.closed()=>return,
                    evt=events.recv()=>match evt{
                        Ok(v) if v["Actor"]["ID"]==id=>{
                            if v["Action"]=="start-failed"{code=125;break}
                            if v["Action"]=="die"{
                                code=string(&v["Actor"]["Attributes"]["exitCode"]).parse().unwrap_or(1);
                                if !removed{break}
                            }
                            if v["Action"]=="destroy"{break}
                        }
                        Err(_)=>return,
                        _=>()
                    }
                }
            }
        }
        let _ = tx
            .send(Ok(json!({"StatusCode":code}).to_string().into_bytes()))
            .await;
    });
    Ok(([(header::CONTENT_TYPE, "application/json")], body).into_response())
}

// containerd can keep a stopped task until the next start. Release
// leases and published peer records after exit even when postStop hasn't fired.
// The backend rechecks the current task under its hook lock.
pub async fn release_networks(e: &Engine, id: &str) {
    let _lock = e.mutations.lock().await;
    if let Err(err) = e.lifecycle(&["network", "nucleus-release", "--", id]).await {
        eprintln!("network cleanup for {id}: {}", err.1);
    }
}

// containerd.services.tasks.v1.Tasks/Wait. Omitting exec_id waits for
// the init process. The backend retains the exit status after a fast exit.
#[derive(prost::Message)]
struct WaitRequest {
    #[prost(string, tag = "1")]
    container_id: String,
}

#[derive(prost::Message)]
struct WaitResponse {
    #[prost(uint32, tag = "1")]
    exit_status: u32,
}

async fn exit_status(e: &Engine, id: &str) -> Option<i64> {
    let request = WaitRequest {
        container_id: id.to_owned(),
    };
    match e.rpc::<WaitResponse>("tasks.v1.Tasks/Wait", request).await {
        Ok(status) => Some(status.exit_status.into()),
        Err(_) => e.run(&["wait", "--", id]).await.ok()?.trim().parse().ok(),
    }
}

pub async fn monitor(e: Shared, c: Value) {
    let id = string(&c["Id"]);
    let Some(code) = exit_status(&e, id).await else {
        return;
    };
    let mut attrs = c["Config"]["Labels"].clone();
    attrs["exitCode"] = json!(code.to_string());
    e.container_event(id, "die", &attrs, string(&c["Name"]));
    if c["HostConfig"]["AutoRemove"] != true {
        release_networks(&e, id).await;
    }
    if c["HostConfig"]["AutoRemove"] == true {
        // Keep the log store alive until foreground readers drain both
        // streams. A stalled client cannot block automatic removal forever.
        let readers = e.attachments.lock().unwrap().remove(id);
        if let Some(readers) = readers {
            let _ = timeout(Duration::from_secs(30), readers.closed()).await;
        }
        let _lock = e.mutations.lock().await;
        if e.remove(id, false, true).await.is_ok() {
            e.container_event(id, "destroy", &attrs, string(&c["Name"]));
        }
    }
}
