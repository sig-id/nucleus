//! Select under the same writer lock as create, start, tag and remove.
//! Destructive requests must never silently ignore an unknown restriction.
use super::*;
use prost::Message;
use serde::Deserialize;
use std::collections::{BTreeMap, HashSet};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

#[derive(Default)]
struct Filters {
    positive: Vec<String>,
    negative: Vec<String>,
    until: Option<OffsetDateTime>,
    all: bool,
}

// A Value object silently overwrites duplicate keys. Deserialize the
// destructive query into a struct so a second label or cutoff is an error.
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Terms {
    label: Values,
    #[serde(rename = "label!")]
    without: Values,
    until: Values,
    all: Values,
    dangling: Values,
}

#[derive(Default, Deserialize)]
#[serde(untagged)]
enum Values {
    #[default]
    #[serde(skip)]
    Absent,
    List(Vec<String>),
    Set(BTreeMap<String, bool>),
}

fn boolean(s: &str) -> Result<bool> {
    match s {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(bad("expected a boolean prune option")),
    }
}

// Whole units can be composed, e.g. 1h30m. Reject overflow, negative
// durations and incomplete units instead of falling back to no cutoff.
fn cutoff(mut s: &str, now: OffsetDateTime) -> Result<OffsetDateTime> {
    let invalid = || bad("invalid prune cutoff");
    if let Ok(t) = OffsetDateTime::parse(s, &Rfc3339) {
        return Ok(t);
    }
    if s.len() == 10 && s.as_bytes()[4] == b'-' {
        return OffsetDateTime::parse(&format!("{s}T00:00:00Z"), &Rfc3339).map_err(|_| invalid());
    }
    if s.contains('T') {
        return OffsetDateTime::parse(&format!("{s}Z"), &Rfc3339).map_err(|_| invalid());
    }
    if let Ok(t) = s.parse::<i64>() {
        return OffsetDateTime::from_unix_timestamp(t).map_err(|_| invalid());
    }
    let mut ns = 0i64;
    if s.is_empty() {
        return Err(invalid());
    }
    while !s.is_empty() {
        let i = s.find(|c: char| !c.is_ascii_digit()).ok_or_else(invalid)?;
        let n = s[..i].parse::<i64>().map_err(|_| invalid())?;
        let (scale, rest) = [
            ("h", 3_600_000_000_000),
            ("m", 60_000_000_000),
            ("s", 1_000_000_000),
            ("ms", 1_000_000),
            ("us", 1_000),
            ("µs", 1_000),
            ("ns", 1),
        ]
        .into_iter()
        .rev()
        .find_map(|(unit, scale)| s[i..].strip_prefix(unit).map(|rest| (scale, rest)))
        .ok_or_else(invalid)?;
        ns = n
            .checked_mul(scale)
            .and_then(|v| v.checked_add(ns))
            .ok_or_else(invalid)?;
        s = rest;
    }
    now.checked_sub(time::Duration::nanoseconds(ns))
        .ok_or_else(invalid)
}

impl Filters {
    fn parse(kind: &str, q: &Query) -> Result<Self> {
        let mut f = Self::default();
        let mut seen = HashSet::new();
        for (k, v) in &q.0 {
            if !seen.insert(k) || v.is_empty() {
                return Err(bad("empty or repeated prune parameter"));
            }
            match k.as_str() {
                "filters" => (),
                "all" if kind == "build" => f.all = boolean(v)?,
                _ => return Err(bad(format!("unknown prune option {k}"))),
            }
        }
        let raw = q.get("filters");
        let terms: Terms = if raw.is_empty() {
            Terms::default()
        } else if raw.trim_start().starts_with('{') {
            serde_json::from_str(raw).map_err(|_| bad("invalid or repeated prune filters"))?
        } else {
            return Err(bad("expected prune filters object"));
        };
        for (k, raw) in [
            ("label", terms.label),
            ("label!", terms.without),
            ("until", terms.until),
            ("all", terms.all),
            ("dangling", terms.dangling),
        ] {
            let values = match raw {
                Values::Absent => continue,
                Values::List(v) => v,
                Values::Set(m) if m.values().all(|v| *v) => m.into_keys().collect(),
                _ => return Err(bad("invalid prune filter values")),
            };
            if values.is_empty() || values.iter().any(|s| s.is_empty() || s.contains('\0')) {
                return Err(bad("empty or invalid prune filter"));
            }
            match (k, values.as_slice()) {
                ("label" | "label!", _) if kind != "build" => {
                    if values.iter().any(|s| s.starts_with('=')) {
                        return Err(bad("empty label key"));
                    }
                    if k == "label" {
                        f.positive = values
                    } else {
                        f.negative = values
                    }
                }
                ("until", [s]) if kind != "volumes" => {
                    f.until = Some(cutoff(s, OffsetDateTime::now_utc())?)
                }
                ("all", [s]) if kind == "volumes" => f.all = boolean(s)?,
                ("dangling", [s]) if kind == "images" => f.all = !boolean(s)?,
                _ => {
                    return Err(bad(format!(
                        "unsupported or repeated {kind} prune filter: {k}"
                    )))
                }
            }
        }
        Ok(f)
    }
    fn matches(&self, obj: &Value, labels: &Value) -> bool {
        let test = |s: &String| match s.split_once('=') {
            Some((key, value)) => labels[key] == value,
            None => labels.get(s).is_some(),
        };
        self.positive.iter().all(test)
            && !self.negative.iter().any(test)
            && self.until.is_none_or(|limit| {
                OffsetDateTime::parse(string(&obj["Created"]), &Rfc3339)
                    .is_ok_and(|created| created < limit)
            })
    }
}

// The native containerd inventory retains all network assignments after
// exit, including secondary networks absent from Docker's live IP map.
#[derive(Message)]
struct Containers {
    #[prost(message, repeated, tag = "1")]
    entries: Vec<Container>,
}
#[derive(Message)]
struct Container {
    #[prost(string, tag = "1")]
    id: String,
    #[prost(map = "string, string", tag = "2")]
    labels: HashMap<String, String>,
    #[prost(string, tag = "3")]
    image: String,
}
impl Containers {
    async fn load(e: &Engine) -> Result<Self> {
        e.rpc("containers.v1.Containers/List", ()).await
    }
    fn networks(&self) -> Result<HashSet<String>> {
        let mut used = HashSet::new();
        for c in &self.entries {
            if let Some(value) = c.labels.get("nerdctl/networks") {
                used.extend(
                    serde_json::from_str::<Option<Vec<String>>>(value)
                        .map_err(internal)?
                        .unwrap_or_default(),
                );
            }
        }
        Ok(used)
    }
}

fn protected_network(used: &HashSet<String>, obj: &Value) -> bool {
    let name = string(&obj["Name"]);
    let id = string(&obj["Id"]);
    matches!(name, "" | "host" | "none" | "bridge")
        || id.is_empty()
        || used.iter().any(|n| name == n || id.starts_with(n))
}

pub async fn network_used(e: &Engine, obj: &Value) -> Result<bool> {
    Ok(protected_network(
        &Containers::load(e).await?.networks()?,
        obj,
    ))
}

async fn containers(e: &Engine, inventory: Containers, f: &Filters) -> Result<Value> {
    let mut deleted = vec![];
    let mut bytes = 0u64;
    for entry in inventory.entries {
        let c = e.inspect_size("container", &entry.id, true).await?;
        let labels = &c["Config"]["Labels"];
        if !matches!(string(&c["State"]["Status"]), "created" | "exited")
            || c["State"]["Running"] != false
            || c["State"]["Paused"] == true
            || c["State"]["Restarting"] == true
            || !f.matches(&c, labels)
        {
            continue;
        }
        e.remove(&entry.id, false, false).await?;
        bytes = bytes.saturating_add(c["SizeRw"].as_u64().unwrap_or(0));
        e.container_event(&entry.id, "destroy", labels, string(&c["Name"]));
        deleted.push(entry.id);
    }
    Ok(json!({"ContainersDeleted":deleted,"SpaceReclaimed":bytes}))
}

async fn resources(e: &Engine, inventory: Containers, f: &Filters, network: bool) -> Result<Value> {
    let kind = if network { "network" } else { "volume" };
    let used = if network {
        inventory.networks()?
    } else {
        let mut used = HashSet::new();
        for entry in inventory.entries {
            let c = e.inspect("container", &entry.id).await?;
            for m in array(&c["Mounts"]) {
                if m["Type"] == "volume" {
                    used.insert(string(&m["Name"]).to_owned());
                }
            }
        }
        used
    };
    let mut deleted = vec![];
    let mut bytes = 0u64;
    for obj in e.list(kind).await? {
        let name = string(&obj["Name"]);
        let labels = &obj["Labels"];
        if !f.matches(&obj, labels) {
            continue;
        }
        let size = if network {
            if protected_network(&used, &obj) {
                continue;
            }
            0
        } else {
            if used.contains(name) || (!f.all && labels["nerdctl/anonymous-volumes"] != "") {
                continue;
            }
            e.inspect_size(kind, name, true).await?["Size"]
                .as_u64()
                .unwrap_or(0)
        };
        // Backend removal also checks usage. Never force through a new reference.
        match e.run(&[kind, "rm", "--", name]).await {
            Ok(_) => (),
            Err(Error(StatusCode::CONFLICT | StatusCode::NOT_FOUND, _)) => continue,
            Err(err) => return Err(err),
        }
        bytes = bytes.saturating_add(size);
        e.event(
            kind,
            "destroy",
            if network { string(&obj["Id"]) } else { name },
            labels,
        );
        deleted.push(name.to_owned());
    }
    Ok(if network {
        json!({"NetworksDeleted":deleted})
    } else {
        json!({"VolumesDeleted":deleted,"SpaceReclaimed":bytes})
    })
}

// Image target digests identify content independently of a mutable tag.
// These field numbers are from containerd.services.images.v1.Images.
#[derive(Message)]
struct Images {
    #[prost(message, repeated, tag = "1")]
    entries: Vec<Image>,
}
#[derive(Message)]
struct Image {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(message, optional, tag = "3")]
    target: Option<Descriptor>,
}
#[derive(Message, Clone)]
struct Descriptor {
    #[prost(string, tag = "2")]
    digest: String,
}
#[derive(Message)]
struct Delete {
    #[prost(string, tag = "1")]
    name: String,
    #[prost(bool, tag = "2")]
    sync: bool,
    #[prost(message, optional, tag = "3")]
    target: Option<Descriptor>,
}

fn groups(
    images: Images,
    inventory: &Containers,
    all: bool,
) -> Result<BTreeMap<String, Vec<String>>> {
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for image in images.entries {
        let target = image
            .target
            .filter(|t| !t.digest.is_empty())
            .ok_or_else(|| internal("image without digest"))?;
        groups.entry(target.digest).or_default().push(image.name);
    }
    groups.retain(|digest, names| {
        let dangling = names.iter().all(|name| {
            name == digest
                || name == &format!(":{digest}")
                || name.split_once('@').is_some_and(|(_, d)| d == digest)
        });
        (all || dangling)
            && !inventory.entries.iter().any(|c| {
                names.contains(&c.image) || c.labels.get("nerdctl/image-digest") == Some(digest)
            })
    });
    Ok(groups)
}

async fn images(e: &Engine, inventory: Containers, f: &Filters) -> Result<Value> {
    let images: Images = e.rpc("images.v1.Images/List", ()).await?;
    let mut deleted = vec![];
    for (digest, names) in groups(images, &inventory, f.all)? {
        if f.until.is_some() || !f.positive.is_empty() || !f.negative.is_empty() {
            let obj = e.inspect("image", &names[0]).await?;
            if !array(&obj["RepoDigests"])
                .iter()
                .any(|v| string(v).rsplit_once('@').is_some_and(|(_, d)| d == digest))
                || !f.matches(&obj, &obj["Config"]["Labels"])
            {
                continue;
            }
        }
        for name in names {
            // An external BuildKit solve may reassign a tag during this
            // operation. containerd checks the digest atomically at delete.
            let req = Delete {
                name: name.clone(),
                sync: true,
                target: Some(Descriptor {
                    digest: digest.clone(),
                }),
            };
            match e.rpc::<()>("images.v1.Images/Delete", req).await {
                Ok(()) => {
                    e.event("image", "untag", &digest, &json!({"name":name}));
                    deleted.push(json!({"Untagged":name}));
                }
                Err(Error(StatusCode::NOT_FOUND, _)) => continue,
                Err(err) => return Err(err),
            }
        }
    }
    Ok(json!({"ImagesDeleted":deleted,"SpaceReclaimed":0}))
}

async fn build_cache(e: &Engine, f: &Filters) -> Result<Value> {
    let mut cmd = tokio::process::Command::new("buildctl");
    cmd.arg("--addr")
        .arg(format!("unix://{}", e.opt.buildkit.display()))
        .args(["prune", "--format", "{{.ID}} {{.Size}}"])
        .kill_on_drop(true);
    if f.all {
        cmd.arg("--all");
    }
    if let Some(limit) = f.until {
        let ns = (OffsetDateTime::now_utc() - limit)
            .whole_nanoseconds()
            .max(0);
        if ns > i128::from(i64::MAX) {
            return Err(bad("build cache cutoff out of range"));
        }
        cmd.arg(format!("--keep-duration={ns}ns"));
    }
    let out = cmd.output().await?;
    if !out.status.success() {
        return Err(adapter::backend_error(&out));
    }
    let output = String::from_utf8(out.stdout).map_err(internal)?;
    let mut deleted = vec![];
    let mut bytes = 0u64;
    for line in output.lines().filter(|s| !s.is_empty()) {
        let (id, size) = line
            .split_once(' ')
            .ok_or_else(|| internal("invalid build cache record"))?;
        bytes = bytes.saturating_add(size.parse::<u64>().map_err(internal)?);
        deleted.push(id);
    }
    Ok(json!({"CachesDeleted":deleted,"SpaceReclaimed":bytes}))
}

pub async fn run(e: &Engine, kind: &str, q: &Query) -> Result<Response> {
    let f = Filters::parse(kind, q)?;
    let _writer = e.mutations.lock().await;
    if kind == "build" {
        return Ok(ok(build_cache(e, &f).await?));
    }
    let inventory = Containers::load(e).await?;
    Ok(ok(match kind {
        "containers" => containers(e, inventory, &f).await?,
        "networks" | "volumes" => resources(e, inventory, &f, kind == "networks").await?,
        "images" => images(e, inventory, &f).await?,
        _ => return Err(bad("unknown prune resource")),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parse(kind: &str, filters: Value) -> Result<Filters> {
        Filters::parse(kind, &Query(vec![("filters".into(), filters.to_string())]))
    }
    #[test]
    fn restrictions_are_not_optional() {
        let duplicate = r#"{"label":["keep"],"label":["other"]}"#;
        assert!(Filters::parse(
            "containers",
            &Query(vec![("filters".into(), duplicate.into())])
        )
        .is_err());
        for filter in [
            json!({"bad":[]}),
            json!({"label":{"missing":false}}),
            json!({"label":[1]}),
            json!({"label!":[""]}),
            json!({"all":["no"]}),
            json!({"all":["true","false"]}),
            json!({"until":["30s"]}),
        ] {
            assert!(parse("volumes", filter).is_err());
        }
        assert!(parse("build", json!({"label":["keep"]})).is_err());
        assert!(
            parse("images", json!({"dangling":{"false":true}}))
                .unwrap()
                .all
        );
        assert!(!parse("volumes", json!({})).unwrap().all);
        let f = parse(
            "containers",
            json!({"label":["env=test","job"], "label!":{"keep":true}}),
        )
        .unwrap();
        assert!(f.matches(&Value::Null, &json!({"env":"test","job":""})));
        assert!(!f.matches(&Value::Null, &json!({"env":"test"})));
        assert!(!f.matches(&Value::Null, &json!({"env":"test","job":"1","keep":""})));
    }
    #[test]
    fn strict_creation_cutoff() {
        let now = OffsetDateTime::UNIX_EPOCH;
        assert_eq!(
            cutoff("1h30m10ms", now).unwrap(),
            now - time::Duration::milliseconds(5400010)
        );
        for bad in ["1x", "-1s", "30m1", "9999999999999999999h", ""] {
            assert!(cutoff(bad, now).is_err());
        }
        let f = parse("networks", json!({"until":["1970-01-01"]})).unwrap();
        for created in ["1970-01-01T00:00:00Z", "", "2025-01-01T00:00:00Z"] {
            assert!(!f.matches(&json!({"Created":created}), &Value::Null));
        }
        assert!(f.matches(&json!({"Created":"1969-12-31T23:59:59Z"}), &Value::Null));
    }
    #[test]
    fn preserve_image_aliases_and_reassigned_tags() {
        let inventory = Containers {
            entries: vec![Container {
                image: "old".into(),
                labels: HashMap::from([("nerdctl/image-digest".into(), "d1".into())]),
                ..Default::default()
            }],
        };
        let inventory_images = || Images {
            entries: [
                ("old", "d2"),
                ("alias", "d1"),
                ("other", "d3"),
                (":d3", "d3"),
                (":d4", "d4"),
            ]
            .map(|(n, d)| Image {
                name: n.into(),
                target: Some(Descriptor { digest: d.into() }),
            })
            .into(),
        };
        assert_eq!(
            groups(inventory_images(), &inventory, true)
                .unwrap()
                .into_keys()
                .collect::<Vec<_>>(),
            ["d3", "d4"]
        );
        assert_eq!(
            groups(inventory_images(), &inventory, false)
                .unwrap()
                .into_keys()
                .collect::<Vec<_>>(),
            ["d4"]
        );
    }
}
