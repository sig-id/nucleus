use super::*;
use std::net::Ipv4Addr;
use std::process::Stdio;
use tokio::io::AsyncWriteExt;

pub async fn route(
    e: Shared,
    req: Request,
    method: &str,
    path: &str,
    q: Query,
) -> Result<Response> {
    let (group, key) = path.split_once('/').unwrap_or((path, ""));
    let kind = match group {
        "images" => "image",
        "networks" => "network",
        "volumes" => "volume",
        _ => return Err(unsupported("use Buildx with BuildKit")),
    };
    if method == "GET" {
        if key.is_empty() || (kind == "image" && key == "json") {
            let filters = q.filters()?;
            let mut out = vec![];
            for mut obj in e.list(kind).await? {
                if kind == "image" {
                    obj["Created"] = json!(timestamp(&obj["Created"]));
                    obj["Labels"] = obj["Config"]["Labels"].clone();
                    obj["Containers"] = json!(-1);
                }
                if adapter::matches_filters(&filters, &obj) {
                    out.push(obj)
                }
            }
            return Ok(ok(if kind == "volume" {
                json!({"Volumes":out,"Warnings":[]})
            } else {
                Value::Array(out)
            }));
        }
        let id = if kind == "image" {
            if let Some(name) = key.strip_suffix("/history") {
                return usage::history(&e, name, &q).await;
            }
            key.strip_suffix("/json")
                .ok_or_else(|| unsupported("image action"))?
        } else {
            key
        };
        return Ok(ok(e.inspect(kind, id).await?));
    }
    if method == "POST" && kind == "network" {
        if let Some((id, action @ ("connect" | "disconnect"))) = key.split_once('/') {
            let request = body(req).await?;
            let (container, aliases, ip) = endpoint_request(id, action, &request)?;
            let container = container.to_owned();
            let (id, action) = (id.to_owned(), action.to_owned());
            // Complete or compensate the CNI operation even if the client leaves.
            return tokio::spawn(async move {
                let _lock = e.mutations.lock().await;
                endpoint(&e, &id, &action, &container, &aliases, ip).await
            })
            .await
            .map_err(internal)?;
        }
    }
    let _lock = e.mutations.lock().await;
    match (method, kind, key) {
        ("POST", "image", "load") => {
            let mut cmd = e.command();
            cmd.arg("load");
            let out = upload(cmd, req).await?;
            Ok(ok(json!({"stream":String::from_utf8_lossy(&out.stdout)})))
        }
        ("POST", "image", "create") => {
            let name = q.get("fromImage");
            if name.is_empty() {
                return images::import(&e, req, &q).await;
            }
            if !q.get("fromSrc").is_empty() {
                return Err(bad("choose either fromImage or fromSrc"));
            }
            let image = tagged(name, q.get("tag"));
            let mut args = vec!["pull"];
            if !q.get("platform").is_empty() {
                args.extend(["--platform", q.get("platform")])
            }
            args.extend(["--", &image]);
            registry::transfer(&e, req.headers(), name, &args).await?;
            e.event("image", "pull", &image, &json!({}));
            Ok(ok(json!({"status":format!("Downloaded {image}")})))
        }
        ("POST", "image", id) if id.ends_with("/tag") => {
            e.run(&[
                "tag",
                "--",
                id.trim_end_matches("/tag"),
                &tagged(q.get("repo"), q.get("tag")),
            ])
            .await?;
            Ok(StatusCode::CREATED.into_response())
        }
        ("POST", "image", id) if id.ends_with("/push") => {
            registry::transfer(
                &e,
                req.headers(),
                id.trim_end_matches("/push"),
                &[
                    "push",
                    "--",
                    &tagged(id.trim_end_matches("/push"), q.get("tag")),
                ],
            )
            .await?;
            Ok(ok(json!({"status":"Pushed"})))
        }
        ("DELETE", "image", id) => {
            e.run(&["rmi", "--", id]).await?;
            Ok(ok(json!([{"Untagged":id}])))
        }
        ("POST", "volume" | "network", "create") => {
            let v = body(req).await?;
            let mut name = string(&v["Name"]).to_owned();
            if (name.is_empty() && kind == "network") || name.contains('/') || name.starts_with('.')
            {
                return Err(bad("invalid resource name"));
            }
            let mut args = vec![kind.to_string(), "create".into()];
            create::labels(&mut args, &v["Labels"])?;
            let driver = string(&v["Driver"]);
            if kind == "network" {
                let now = time::OffsetDateTime::now_utc()
                    .format(&time::format_description::well_known::Rfc3339)
                    .map_err(internal)?;
                args.push(format!("--label=dev.nucleus.created={now}"));
                if !matches!(driver, "" | "bridge")
                    || v["EnableIPv4"] == false
                    || v["Ingress"] == true
                {
                    return Err(unsupported("only local IPv4 bridge networks are supported"));
                }
                if v["Internal"] == true {
                    args.push("--internal".into())
                }
                if v["EnableIPv6"] == true {
                    args.push("--ipv6".into())
                }
                for cfg in array(&v["IPAM"]["Config"]) {
                    for (k, f) in [
                        ("Subnet", "subnet"),
                        ("Gateway", "gateway"),
                        ("IPRange", "ip-range"),
                    ] {
                        if let Some(s) = cfg[k].as_str().filter(|s| !s.is_empty()) {
                            args.push(format!("--{f}={s}"))
                        }
                    }
                }
                for (k, v) in entries(&v["Options"]) {
                    args.push(format!("--opt={k}={}", string(v)))
                }
            } else if !matches!(driver, "" | "local") || entries(&v["DriverOpts"]).next().is_some()
            {
                return Err(unsupported(
                    "only local volumes without driver options are supported",
                ));
            }
            if !name.is_empty() {
                args.extend(["--".into(), name.clone()]);
            }
            let output = e
                .run(&args.iter().map(String::as_str).collect::<Vec<_>>())
                .await?;
            if name.is_empty() {
                name = output.trim().to_owned();
            }
            let obj = e.inspect(kind, &name).await?;
            e.event(kind, "create", &name, &obj["Labels"]);
            Ok(created(if kind == "network" {
                json!({"Id":obj["Id"],"Warning":""})
            } else {
                obj
            }))
        }
        ("DELETE", "network" | "volume", id) => {
            let obj = e.inspect(kind, id).await?;
            let name = string(&obj["Name"]);
            if kind == "network" && prune::network_used(e.as_ref(), &obj).await? {
                return Err(conflict("network is in use"));
            }
            e.run(&[kind, "rm", "--", name]).await?;
            e.event(kind, "destroy", id, &obj["Labels"]);
            Ok(empty())
        }
        _ => Err(unsupported("unsupported resource operation")),
    }
}
pub(super) async fn upload(
    mut cmd: tokio::process::Command,
    req: Request,
) -> Result<std::process::Output> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().unwrap();
    let mut stream = req.into_body().into_data_stream();
    use tokio_stream::StreamExt;
    let (out, ()) = tokio::try_join!(child.wait_with_output(), async move {
        while let Some(chunk) = stream.next().await {
            input.write_all(&chunk.map_err(io::Error::other)?).await?
        }
        input.shutdown().await
    })?;
    if !out.status.success() {
        return Err(adapter::backend_error(&out));
    }
    Ok(out)
}

fn tagged(name: &str, tag: &str) -> String {
    if tag.is_empty() {
        name.into()
    } else if tag.contains(':') {
        format!("{name}@{tag}")
    } else {
        format!("{name}:{tag}")
    }
}

// The stock client serializes zero values for unused endpoint options.
// Never acknowledge requested addresses or gateway priorities
// that the local bridge implementation cannot enforce.
fn endpoint_request<'a>(
    id: &str,
    action: &str,
    request: &'a Value,
) -> Result<(&'a str, Vec<String>, Option<Ipv4Addr>)> {
    let mut ip = None;
    let mut aliases = vec![];
    let container = string(&request["Container"]);
    if id.is_empty() || container.is_empty() || container.contains('\0') {
        return Err(bad("expected network and container identifiers"));
    }
    for (key, value) in entries(request) {
        match (action, key.as_str()) {
            (_, "Container") => (),
            ("disconnect", "Force") if value.is_boolean() => (),
            ("disconnect", "Force") => return Err(bad("Force must be a boolean")),
            ("connect", "EndpointConfig") if value.is_null() => (),
            ("connect", "EndpointConfig") if value.is_object() => {
                for (k, v) in entries(value) {
                    let empty = match k.as_str() {
                        "Aliases" => {
                            aliases = create::aliases(v)?;
                            true
                        }
                        "Links" | "DNSNames" => v.as_array().is_some_and(Vec::is_empty),
                        "IPAMConfig" => {
                            ip = create::requested_ipv4(v, false)?;
                            true
                        }
                        "DriverOpts" => v.as_object().is_some_and(|o| o.is_empty()),
                        "GwPriority" | "IPPrefixLen" | "GlobalIPv6PrefixLen" => v == 0,
                        "NetworkID" | "EndpointID" | "Gateway" | "IPAddress" | "IPv6Gateway"
                        | "GlobalIPv6Address" | "MacAddress" => v == "",
                        _ => false,
                    };
                    if !v.is_null() && !empty {
                        return Err(unsupported(format!("unsupported endpoint option {k}")));
                    }
                }
            }
            ("connect", "EndpointConfig") => return Err(bad("expected EndpointConfig object")),
            _ => return Err(unsupported(format!("unsupported network option {key}"))),
        }
    }
    Ok((container, aliases, ip))
}

async fn endpoint(
    e: &Engine,
    id: &str,
    action: &str,
    container: &str,
    aliases: &[String],
    ip: Option<Ipv4Addr>,
) -> Result<Response> {
    let network = e.inspect("network", id).await?;
    let name = string(&network["Name"]);
    if matches!(name, "" | "none" | "host") || network["Driver"] != "bridge" {
        return Err(unsupported("only bridge endpoints are supported"));
    }
    create::check_alias_network(name, aliases)?;
    if let Some(ip) = ip {
        create::check_ipv4(&network, ip)?;
    }
    let address = ip.map(|addr| addr.to_string()).unwrap_or_default();
    let c = e.inspect("container", container).await?;
    let status = string(&c["State"]["Status"]);
    if !matches!(status, "running" | "created" | "exited")
        || c["State"]["Restarting"] == true
        || c["State"]["Paused"] == true
    {
        return Err(conflict("container is changing state or paused"));
    }
    if entries(&c["HostConfig"]["PortBindings"]).next().is_some()
        || c["HostConfig"]["PublishAllPorts"] == true
    {
        return Err(unsupported("live network changes with published ports"));
    }
    let cid = string(&c["Id"]);
    if status == "exited" {
        // This edit may win the writer lock before the exit monitor. DEL
        // still needs the task's old network list to find all its leases.
        e.run(&["network", "nucleus-release", "--", cid]).await?;
    }
    let mut args = vec![
        "network",
        "nucleus-endpoint",
        "--",
        action,
        cid,
        name,
        status,
        &address,
    ];
    args.extend(aliases.iter().map(String::as_str));
    e.run(&args).await?;
    e.event(
        "network",
        action,
        string(&network["Id"]),
        &json!({"container":cid,"name":name,"type":"bridge"}),
    );
    Ok(StatusCode::OK.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn endpoint_options_are_checked_before_mutation() {
        let req = json!({"Container":"app","EndpointConfig":{"Aliases":null,"GwPriority":0,"IPAMConfig":{},"IPAddress":""}});
        assert_eq!(
            endpoint_request("lan", "connect", &req).unwrap(),
            ("app", vec![], None)
        );
        let valid =
            json!({"Container":"app","EndpointConfig":{"Aliases":["db","db","db.internal"]}});
        assert_eq!(
            endpoint_request("lan", "connect", &valid).unwrap().1,
            ["db", "db.internal"]
        );
        for config in [
            json!({"GwPriority":1}),
            json!({"IPAMConfig":{"IPv6Address":"2001:db8::4"}}),
            json!({"DriverOpts":{"opt":"value"}}),
        ] {
            assert_eq!(
                endpoint_request(
                    "lan",
                    "connect",
                    &json!({"Container":"app","EndpointConfig":config})
                )
                .unwrap_err()
                .0,
                StatusCode::NOT_IMPLEMENTED
            );
        }
        assert!(endpoint_request(
            "lan",
            "disconnect",
            &json!({"Container":"app","Force":true})
        )
        .is_ok());
        for req in [
            json!({}),
            json!({"Container":"app","Force":"true"}),
            json!({"Container":"app\0"}),
        ] {
            assert_eq!(
                endpoint_request("lan", "disconnect", &req).unwrap_err().0,
                StatusCode::BAD_REQUEST
            );
        }
    }
}
