//! Translate the supported Docker create options without invoking a shell.
use super::*;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;

pub fn labels(args: &mut Vec<String>, v: &Value) -> Result<()> {
    if !v.is_null() && !v.is_object() {
        return Err(bad("expected labels object"));
    }
    for (key, value) in entries(v) {
        if key.starts_with("nerdctl/")
            || key.starts_with("containerd.io/")
            || key.starts_with("dev.nucleus.")
            || key.contains('=')
            || !value.is_string()
        {
            return Err(bad(format!("invalid or reserved label {key}")));
        }
        args.push(format!("--label={key}={}", string(value)));
    }
    Ok(())
}
pub fn strings(v: &Value) -> Result<Vec<String>> {
    if v.is_null() {
        return Ok(vec![]);
    }
    v.as_array()
        .ok_or_else(|| bad("expected string array"))?
        .iter()
        .map(|s| {
            s.as_str()
                .map(str::to_owned)
                .ok_or_else(|| bad("expected string"))
        })
        .collect()
}
pub fn environment(args: &mut Vec<String>, v: &Value) -> Result<()> {
    for entry in strings(v)? {
        if entry.is_empty() || entry.starts_with('=') || entry.contains('\0') {
            return Err(bad("invalid environment entry"));
        }
        args.push(format!("--env={entry}"));
    }
    Ok(())
}

// These become individual /etc/hosts fields, never free-form text.
// Preserve client order and publish a repeated alias only once.
pub fn aliases(value: &Value) -> Result<Vec<String>> {
    let mut names = strings(value)?;
    let mut seen = std::collections::HashSet::new();
    for name in &names {
        if name.len() > 253
            || name.split('.').any(|label| {
                label.is_empty()
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            })
        {
            return Err(bad("invalid network alias"));
        }
    }
    names.retain(|name| seen.insert(name.clone()));
    Ok(names)
}

pub fn check_alias_network(network: &str, names: &[String]) -> Result<()> {
    if !names.is_empty()
        && (matches!(network, "" | "bridge" | "host" | "none") || network.contains(':'))
    {
        return Err(unsupported("network aliases require a user-defined bridge"));
    }
    Ok(())
}

pub fn requested_ipv4(ipam: &Value, allow_v6: bool) -> Result<Option<Ipv4Addr>> {
    if !ipam.is_null() && !ipam.is_object() {
        return Err(bad("expected IPAMConfig object"));
    }
    let mut address = None;
    for (key, value) in entries(ipam) {
        if value.is_null() {
            continue;
        }
        match key.as_str() {
            "IPv4Address" if value == "" => (),
            "IPv4Address" => {
                let ip: Ipv4Addr = string(value)
                    .parse()
                    .map_err(|_| bad("invalid IPv4 address"))?;
                if ip.is_unspecified()
                    || ip.is_multicast()
                    || ip.is_broadcast()
                    || ip.is_loopback()
                    || ip.is_link_local()
                {
                    return Err(bad("expected a unicast IPv4 address"));
                }
                address = Some(ip);
            }
            "IPv6Address" if value == "" => (),
            "IPv6Address" if allow_v6 => {
                string(value)
                    .parse::<std::net::Ipv6Addr>()
                    .map_err(|_| bad("invalid IPv6 address"))?;
            }
            "LinkLocalIPs" if value.as_array().is_some_and(Vec::is_empty) => (),
            _ => return Err(unsupported(format!("unsupported IPAM option {key}"))),
        }
    }
    Ok(address)
}

fn ipv4_bounds(cidr: &str) -> Option<(u32, u32)> {
    let (base, prefix) = cidr.split_once('/')?;
    let base = u32::from(base.parse::<Ipv4Addr>().ok()?);
    let prefix = prefix.parse::<u32>().ok()?;
    if prefix > 32 {
        return None;
    }
    let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
    Some((base & mask, base | !mask))
}

// Validate topology under the mutation lock. Only host-local can atomically
// claim the address when the task starts or joins a live network.
pub fn check_ipv4(network: &Value, ip: Ipv4Addr) -> Result<()> {
    if network["Driver"] != "bridge"
        || matches!(string(&network["Name"]), "" | "bridge" | "host" | "none")
    {
        return Err(unsupported("static IPv4 requires a user-defined bridge"));
    }
    let addr = u32::from(ip);
    for pool in array(&network["IPAM"]["Config"]) {
        let Some((base, end)) = ipv4_bounds(string(&pool["Subnet"])) else {
            continue;
        };
        if addr <= base || addr >= end {
            continue;
        }
        let gateway = match string(&pool["Gateway"]) {
            "" => Ipv4Addr::from(base + 1),
            gateway => gateway
                .parse()
                .map_err(|_| internal("invalid network gateway"))?,
        };
        if ip == gateway {
            return Err(bad("IPv4 address is the bridge gateway"));
        }
        let range = string(&pool["IPRange"]);
        if !range.is_empty()
            && !ipv4_bounds(range).is_some_and(|(lo, hi)| (lo..=hi).contains(&addr))
        {
            return Err(bad("IPv4 address outside the bridge allocation range"));
        }
        return Ok(());
    }
    Err(bad("IPv4 address outside usable bridge subnet"))
}

fn mount(v: &Value) -> Result<String> {
    let ty = string(&v["Type"]);
    let src = string(&v["Source"]);
    let dst = string(&v["Target"]);
    if !matches!(ty, "volume" | "bind" | "tmpfs")
        || !dst.starts_with('/')
        || dst.contains(',')
        || src.contains(',')
    {
        return Err(bad("invalid mount type or path"));
    }
    let mut arg = format!("--mount=type={ty},dst={dst}");
    if !src.is_empty() {
        arg.push_str(&format!(",src={src}"))
    }
    if v["ReadOnly"] == true {
        arg.push_str(",ro")
    }
    if v["VolumeOptions"]["NoCopy"] == true {
        arg.push_str(",volume-nocopy")
    }
    if !v["VolumeOptions"]["Subpath"].is_null()
        || v["BindOptions"]["NonRecursive"] == true
        || !v["TmpfsOptions"].is_null()
    {
        return Err(unsupported("unsupported mount options"));
    }
    Ok(arg)
}
fn health(args: &mut Vec<String>, h: &Value) -> Result<()> {
    let test = strings(&h["Test"])?;
    let cmd = match test.first().map(String::as_str) {
        Some("NONE") => {
            args.push("--no-healthcheck".into());
            return Ok(());
        }
        Some("CMD-SHELL") if test.len() == 2 => test[1].clone(),
        // nerdctl accepts a shell health command. Preserve each literal argument.
        Some("CMD") if test.len() > 1 => test[1..]
            .iter()
            .map(|v| format!("'{}'", v.replace('\'', "'\"'\"'")))
            .collect::<Vec<_>>()
            .join(" "),
        None => return Ok(()),
        _ => return Err(bad("invalid healthcheck test")),
    };
    args.push(format!("--health-cmd={cmd}"));
    for (key, flag) in [
        ("Interval", "interval"),
        ("Timeout", "timeout"),
        ("StartPeriod", "start-period"),
        ("StartInterval", "start-interval"),
        ("Retries", "retries"),
    ] {
        if let Some(n) = h[key].as_u64().filter(|n| *n > 0) {
            let unit = if key == "Retries" { "" } else { "ns" };
            args.push(format!("--health-{flag}={n}{unit}"))
        }
    }
    Ok(())
}
pub struct Plan {
    pub args: Vec<String>,
    pub addresses: BTreeMap<String, Ipv4Addr>,
}

pub fn plan(opt: &Options, name: &str, v: &Value) -> Result<Plan> {
    let h = &v["HostConfig"];
    for value in [
        h,
        &v["NetworkingConfig"],
        &v["NetworkingConfig"]["EndpointsConfig"],
        &v["Healthcheck"],
        &v["Volumes"],
    ] {
        if !value.is_null() && !value.is_object() {
            return Err(bad("invalid create options"));
        }
    }
    for key in [
        "Privileged",
        "ReadonlyRootfs",
        "AutoRemove",
        "Init",
        "OomKillDisable",
    ] {
        if !h[key].is_null() && !h[key].is_boolean() {
            return Err(bad(format!("expected boolean for {key}")));
        }
    }
    for key in [
        "Devices",
        "DeviceCgroupRules",
        "DeviceRequests",
        "SecurityOpt",
        "CapAdd",
        "CapDrop",
        "Binds",
        "Mounts",
        "MaskedPaths",
        "ReadonlyPaths",
        "Ulimits",
    ] {
        if !h[key].is_null() && !h[key].is_array() {
            return Err(bad(format!("expected array for {key}")));
        }
    }
    let image = string(&v["Image"]);
    if image.is_empty() || image.starts_with('-') || image.starts_with("ipfs:") {
        return Err(bad("invalid image"));
    }
    let runtime = string(&h["Runtime"]);
    if !(h["Runtime"].is_null() || h["Runtime"].is_string())
        || !matches!(runtime, "" | "nucleus" | "nucleus-hardened")
    {
        return Err(bad("only Nucleus runtimes are supported"));
    }
    let mut a = vec![
        "create".into(),
        "--pull=never".into(),
        format!("--runtime={}", opt.runtime.display()),
    ];
    if !name.is_empty() {
        a.push(format!("--name={name}"))
    }
    if opt.hardened || runtime == "nucleus-hardened" {
        a.push("--annotation=dev.nucleus.hardened=true".into())
    }
    devices::plan(
        &mut a,
        h,
        opt.hardened || runtime == "nucleus-hardened",
        opt.rootless,
    )?;
    if !array(&h["SecurityOpt"]).is_empty()
        || !array(&h["MaskedPaths"]).is_empty()
        || !array(&h["ReadonlyPaths"]).is_empty()
        || entries(&h["Annotations"]).next().is_some()
    {
        return Err(unsupported("unsupported security option"));
    }
    labels(&mut a, &v["Labels"])?;
    environment(&mut a, &v["Env"])?;
    for (obj, key, flag) in [
        (v, "Entrypoint", "entrypoint"),
        (h, "Binds", "volume"),
        (h, "CapAdd", "cap-add"),
        (h, "CapDrop", "cap-drop"),
        (h, "Dns", "dns"),
        (h, "DnsOptions", "dns-option"),
        (h, "DnsSearch", "dns-search"),
        (h, "ExtraHosts", "add-host"),
        (h, "GroupAdd", "group-add"),
        (h, "VolumesFrom", "volumes-from"),
    ] {
        for s in strings(&obj[key])? {
            a.push(format!("--{flag}={s}"))
        }
    }
    for (obj, key, flag) in [
        (v, "User", "user"),
        (v, "Domainname", "domainname"),
        (v, "WorkingDir", "workdir"),
        (v, "StopSignal", "stop-signal"),
        (h, "CpusetCpus", "cpuset-cpus"),
        (h, "CpusetMems", "cpuset-mems"),
        (h, "PidMode", "pid"),
        (h, "IpcMode", "ipc"),
        (h, "CgroupnsMode", "cgroupns"),
        (h, "UsernsMode", "userns"),
        (h, "UTSMode", "uts"),
    ] {
        if let Some(s) = obj[key].as_str().filter(|v| !v.is_empty()) {
            a.push(format!("--{flag}={s}"))
        }
    }
    for (obj, key, flag) in [
        (v, "Tty", "tty"),
        (h, "ReadonlyRootfs", "read-only"),
        (h, "Init", "init"),
        (h, "OomKillDisable", "oom-kill-disable"),
    ] {
        if obj[key] == true {
            a.push(format!("--{flag}"))
        }
    }
    for (key, flag) in [
        ("Memory", "memory"),
        ("MemorySwap", "memory-swap"),
        ("MemoryReservation", "memory-reservation"),
        ("PidsLimit", "pids-limit"),
        ("CpuShares", "cpu-shares"),
        ("CpuQuota", "cpu-quota"),
        ("CpuPeriod", "cpu-period"),
        ("ShmSize", "shm-size"),
        ("OomScoreAdj", "oom-score-adj"),
    ] {
        if let Some(n) = h[key].as_i64().filter(|n| *n != 0) {
            a.push(format!("--{flag}={n}"))
        }
    }
    if let Some(n) = h["NanoCpus"].as_u64().filter(|n| *n > 0) {
        a.push(format!("--cpus={}", n as f64 / 1e9))
    }
    if let Some(n) = v["StopTimeout"].as_u64() {
        a.push(format!("--stop-timeout={n}"))
    }
    for (k, v) in entries(&h["Tmpfs"]) {
        a.push(format!("--tmpfs={k}:{}", string(v)))
    }
    for (k, v) in entries(&h["Sysctls"]) {
        a.push(format!("--sysctl={k}={}", string(v)))
    }
    for m in array(&h["Mounts"]) {
        a.push(mount(m)?)
    }
    // The CLI sends -v /path in Config.Volumes, separate from named
    // binds and --mount. Never shadow an explicit destination.
    let binds = strings(&h["Binds"])?;
    for (dst, _) in entries(&v["Volumes"]) {
        if !dst.starts_with('/') || dst.contains([':', '\0']) {
            return Err(bad("invalid anonymous volume destination"));
        }
        if !binds.iter().any(|s| {
            let mut parts = s.split(':');
            let first = parts.next().unwrap();
            parts.next().unwrap_or(first) == dst
        }) && !array(&h["Mounts"]).iter().any(|m| m["Target"] == *dst)
            && h["Tmpfs"].get(dst).is_none()
        {
            a.push(format!("--volume={dst}"));
        }
    }
    for m in array(&h["Ulimits"]) {
        a.push(format!(
            "--ulimit={}={}:{}",
            string(&m["Name"]),
            m["Soft"],
            m["Hard"]
        ))
    }
    let restart = &h["RestartPolicy"];
    let policy = string(&restart["Name"]);
    if !matches!(policy, "" | "no") {
        let retries = restart["MaximumRetryCount"].as_u64().unwrap_or(0);
        let suffix = if retries > 0 {
            format!(":{retries}")
        } else {
            String::new()
        };
        a.push(format!("--restart={policy}{suffix}"))
    }
    if !matches!(string(&h["LogConfig"]["Type"]), "" | "json-file") {
        return Err(unsupported("only json-file logging is supported"));
    }
    let host = string(&v["Hostname"]);
    let service = string(&v["Labels"]["com.docker.compose.service"]);
    let host = if host.is_empty() { service } else { host };
    if !host.is_empty() {
        a.push(format!("--hostname={host}"))
    }
    let mut addresses = BTreeMap::new();
    let mode = string(&h["NetworkMode"]);
    let endpoints = &v["NetworkingConfig"]["EndpointsConfig"];
    if entries(endpoints).next().is_none() {
        if !matches!(mode, "" | "default") {
            a.push(format!("--network={mode}"))
        }
    } else {
        let mut by_network = serde_json::Map::new();
        let single = entries(endpoints).count() == 1;
        for (network, ep) in entries(endpoints) {
            // Docker encodes the implicit bridge as an endpoint named default.
            let network = if network == "default" && matches!(mode, "" | "default" | "bridge") {
                "bridge"
            } else {
                network
            };
            let names = aliases(&ep["Aliases"])?;
            check_alias_network(network, &names)?;
            if !names.is_empty() {
                by_network.insert(network.to_owned(), json!(names));
            }
            a.push(format!("--network={network}"));
            let ipam = &ep["IPAMConfig"];
            if let Some(ip) = requested_ipv4(ipam, single)? {
                if matches!(network, "" | "bridge" | "host" | "none") || network.contains(':') {
                    return Err(unsupported("static IPv4 requires a user-defined bridge"));
                }
                addresses.insert(network.to_owned(), ip);
            }
            if let Some(ip) = ipam["IPv6Address"].as_str().filter(|ip| !ip.is_empty()) {
                a.push(format!("--ip6={ip}"));
            }
        }
        if !addresses.is_empty() {
            let annotation = serde_json::to_string(&addresses).map_err(internal)?;
            if annotation.len() > 64 * 1024 {
                return Err(bad("network addresses too large"));
            }
            a.push(format!(
                "--annotation=dev.nucleus.network-ipv4={annotation}"
            ));
        }
        if !by_network.is_empty() {
            let annotation = Value::Object(by_network).to_string();
            // Leave room for the annotation key in a single Linux argv string.
            if annotation.len() > 64 * 1024 {
                return Err(bad("network aliases too large"));
            }
            a.push(format!(
                "--annotation=dev.nucleus.network-aliases={annotation}"
            ));
        }
    }
    for (port, bindings) in entries(&h["PortBindings"]) {
        for bind in array(bindings) {
            let ip = string(&bind["HostIp"]);
            let host = string(&bind["HostPort"]);
            let prefix = if ip.contains(':') {
                format!("[{ip}]:")
            } else if !ip.is_empty() {
                format!("{ip}:")
            } else {
                String::new()
            };
            a.push(format!("--publish={prefix}{host}:{port}"));
        }
    }
    health(&mut a, &v["Healthcheck"])?;
    a.extend(["--".into(), image.into()]);
    a.extend(strings(&v["Cmd"])?);
    Ok(Plan { args: a, addresses })
}

#[test]
fn environment_preserves_unset_empty_and_order() {
    let mut options = Vec::new();
    environment(&mut options, &json!(["X=a=b", "Y", "X=", "X=a=b"])).unwrap();
    assert_eq!(
        options,
        ["--env=X=a=b", "--env=Y", "--env=X=", "--env=X=a=b"]
    );
    for bad in [
        json!([""]),
        json!(["=empty"]),
        json!(["X=nul\0"]),
        json!([42]),
    ] {
        assert!(environment(&mut Vec::new(), &bad).is_err());
    }
}
