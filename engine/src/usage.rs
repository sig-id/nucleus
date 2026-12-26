//! Engine history and storage accounting. Read exact bytes from the
//! snapshotter and content store before any CLI display formatting.
use super::*;

pub async fn history(e: &Engine, name: &str, q: &Query) -> Result<Response> {
    if name.is_empty() {
        return Err(bad("image required"));
    }
    if !q.get("platform").is_empty() {
        return Err(unsupported("only the local image platform is available"));
    }
    let _lock = e.mutations.lock().await;
    let image = e.inspect("image", name).await?;
    let output = e
        .run(&[
            "history",
            "--no-trunc",
            "--human=false",
            "--format={{json .}}",
            "--",
            name,
        ])
        .await?;
    let mut layers = Vec::new();
    for line in output.lines().filter(|s| !s.trim().is_empty()) {
        let row: Value = serde_json::from_str(line).map_err(internal)?;
        let size = string(&row["Size"]).parse::<u64>().map_err(internal)?;
        // A snapshot chain ID is not a historical image ID.
        let (id, tags) = if layers.is_empty() {
            (string(&image["Id"]), array(&image["RepoTags"]))
        } else {
            ("<missing>", &[][..])
        };
        layers.push(
            json!({"Id":id,"Tags":tags,"Created":timestamp(&row["CreatedAt"]),
            "CreatedBy":row["CreatedBy"],"Size":size,"Comment":row["Comment"]}),
        );
    }
    Ok(ok(Value::Array(layers)))
}

const CATEGORIES: [(&str, &str, &str); 4] = [
    ("image", "Images", "ImageUsage"),
    ("container", "Containers", "ContainerUsage"),
    ("volume", "Volumes", "VolumeUsage"),
    ("build-cache", "BuildCache", "BuildCacheUsage"),
];

fn selected(q: &Query, legacy: bool) -> Result<(bool, Vec<&'static str>)> {
    let mut kinds = vec![];
    for kind in q.all("type") {
        let (name, _, _) = CATEGORIES
            .iter()
            .find(|(k, _, _)| *k == kind)
            .ok_or_else(|| bad("invalid disk usage type"))?;
        if !kinds.contains(name) {
            kinds.push(*name);
        }
    }
    let verbose = match q.get("verbose") {
        "" | "false" | "0" => legacy,
        "true" | "1" => true,
        _ => return Err(bad("invalid verbose flag")),
    };
    Ok((verbose, kinds))
}

async fn details(e: &Engine, kind: &str, row: &Value) -> Result<Value> {
    match kind {
        "container" => {
            let c = e.inspect("container", string(&row["ID"])).await?;
            let mut obj = containers::summary(c);
            obj["SizeRw"] = row["SizeRw"].clone();
            obj["Status"] = row["Status"].clone();
            Ok(obj)
        }
        "image" => {
            let repo = string(&row["Repository"]);
            let tag = string(&row["Tag"]);
            let tags = if matches!(tag, "" | "<none>") {
                vec![]
            } else {
                vec![format!("{repo}:{tag}")]
            };
            Ok(
                json!({"Id":row["ID"], "RepoTags":tags,"Created":timestamp(&row["CreatedAt"]),
                "Size":row["Size"],"SharedSize":row["SharedSize"],"Containers":row["Containers"]}),
            )
        }
        "volume" => {
            let mut v = e.inspect("volume", string(&row["Name"])).await?;
            v["UsageData"] = json!({"RefCount":row["Links"],"Size":row["Size"]});
            Ok(v)
        }
        "build-cache" => {
            let mut obj = row.clone();
            obj["Type"] = obj
                .as_object_mut()
                .and_then(|v| v.remove("CacheType"))
                .unwrap_or(Value::Null);
            Ok(obj)
        }
        _ => unreachable!(),
    }
}

pub async fn disk(e: &Engine, q: &Query, path: &str) -> Result<Response> {
    let legacy = path
        .trim_start_matches('/')
        .strip_prefix("v1.")
        .and_then(|s| s.split_once('/'))
        .and_then(|(v, _)| v.parse::<u16>().ok())
        .is_some_and(|v| v < 52);
    let (verbose, kinds) = selected(q, legacy)?;
    let _lock = e.mutations.lock().await;
    let mut args = vec!["system", "df", "--format=nucleus-json"];
    if verbose {
        args.push("--verbose");
    }
    let raw: Value = serde_json::from_str(&e.run(&args).await?).map_err(internal)?;
    let mut result = json!({});
    for (kind, plural, group) in CATEGORIES {
        if !kinds.is_empty() && !kinds.contains(&kind) {
            continue;
        }
        let section = &raw[plural];
        if !section["TotalSize"].is_number() {
            return Err(internal("invalid disk usage report"));
        }
        let mut items = Vec::new();
        if verbose {
            for row in array(&section["Items"]) {
                items.push(details(e, kind, row).await?);
            }
        }
        if legacy {
            if kind == "image" {
                result["LayersSize"] = section["TotalSize"].clone();
            }
            result[plural] = Value::Array(items);
        } else {
            let mut stats = json!({"TotalCount":section["TotalCount"],"TotalSize":section["TotalSize"],
                "ActiveCount":section["ActiveCount"],"Reclaimable":section["Reclaimable"]});
            if verbose {
                stats["Items"] = Value::Array(items);
            }
            result[group] = stats;
        }
    }
    Ok(ok(result))
}

#[test]
fn disk_usage_selection() {
    let q = Query(vec![
        ("type".into(), "volume".into()),
        ("type".into(), "volume".into()),
        ("type".into(), "image".into()),
    ]);
    assert_eq!(
        selected(&q, false).unwrap(),
        (false, vec!["volume", "image"])
    );
    assert!(selected(&q, true).unwrap().0);
    assert!(selected(&Query(vec![("type".into(), "other".into())]), false).is_err());
    assert!(selected(&Query(vec![("verbose".into(), "maybe".into())]), true).is_err());
}
