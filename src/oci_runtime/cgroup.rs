//! cgroup v2 management for engine-driven containers.
//!
//! The engine picks both the driver and the path. With `--systemd-cgroup` the
//! container runs in a transient scope systemd creates; otherwise the runtime
//! creates the directory itself. Limits are written to the cgroup in both
//! cases and mirrored to the scope, so a systemd reload does not reset them.

use super::spec::{unsupported, DeviceRule, Resources};
use crate::error::{NucleusError, Result};
use crate::resources::{
    attach_program, load_device_program, BpfInsn, BPF_DEVCG_DEV_BLOCK, BPF_DEVCG_DEV_CHAR,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::ErrorKind;
use std::os::fd::AsRawFd;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const ROOT: &str = "/sys/fs/cgroup";
/// Read by the BFQ scheduler; `io.weight` belongs to iocost. Whichever of the
/// two is in use, only BFQ's takes the engines' scale.
const BFQ_WEIGHT: &str = "io.bfq.weight";
const SYSTEMD_TIMEOUT: Duration = Duration::from_secs(30);
const EMPTY_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Cgroup {
    /// Absent when an unprivileged caller requested no limits and no cgroup
    /// could be created for it.
    pub path: Option<PathBuf>,
    pub unit: Option<String>,
}

fn err(message: impl Into<String>) -> NucleusError {
    NucleusError::CgroupError(message.into())
}

fn write(dir: &Path, file: &str, value: &str) -> Result<()> {
    fs::write(dir.join(file), value).map_err(|e| {
        err(format!(
            "cannot write {value:?} to {:?}: {e}",
            dir.join(file)
        ))
    })
}

/// The process's cgroup, as a path below the cgroup2 mount.
pub fn of_process(pid: i32) -> Result<PathBuf> {
    let membership = fs::read_to_string(format!("/proc/{pid}/cgroup"))?;
    let path = membership
        .lines()
        .find_map(|line| line.strip_prefix("0::/"))
        .ok_or_else(|| err("cgroup v2 is required"))?;
    Ok(Path::new(ROOT).join(path))
}

/// This process's own cgroup, or `None` when it will not get a namespace of
/// its own and so needs no path to bind.
pub fn of_process_self(namespaced: bool) -> Result<Option<PathBuf>> {
    namespaced
        .then(|| of_process(std::process::id() as i32))
        .transpose()
}

/// `slice:prefix:name` as passed with `--systemd-cgroup`.
fn parse_systemd_path(path: &str, id: &str) -> Result<(String, String)> {
    let default_slice = if user_manager() {
        "user.slice"
    } else {
        "system.slice"
    };
    if path.is_empty() {
        return Ok((default_slice.into(), format!("nucleus-{id}.scope")));
    }
    let parts: Vec<&str> = path.split(':').collect();
    let [slice, prefix, name] = parts[..] else {
        return Err(err(format!(
            "cgroupsPath {path:?} is not slice:prefix:name as --systemd-cgroup requires"
        )));
    };
    if name.is_empty() || path.contains('/') {
        return Err(err(format!("invalid systemd cgroupsPath {path:?}")));
    }
    let slice = if slice.is_empty() {
        default_slice
    } else {
        slice
    };
    let unit = if prefix.is_empty() {
        format!("{name}.scope")
    } else {
        format!("{prefix}-{name}.scope")
    };
    Ok((slice.into(), unit))
}

/// Rootless engines run in a user namespace as its root and use the systemd
/// instance of the user who owns it.
fn user_manager() -> bool {
    nix::unistd::geteuid().as_raw() != 0 || crate::isolation::in_nontrivial_userns()
}

fn busctl(args: &[String]) -> Result<()> {
    let mut command = Command::new("busctl");
    command
        .arg(if user_manager() { "--user" } else { "--system" })
        .args(["--quiet", "--expect-reply=yes", "call"])
        .args([
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
        ])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let output = command
        .output()
        .map_err(|e| err(format!("cannot run busctl to reach systemd: {e}")))?;
    if !output.status.success() {
        return Err(err(format!(
            "systemd refused {}: {}",
            args[0],
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

/// Limits as systemd unit properties in busctl's notation. Whatever systemd
/// would otherwise reset to its own default when it applies the scope again,
/// on a reload or the next update, has to be here.
fn unit_properties(resources: &Resources) -> Result<Vec<Vec<String>>> {
    let mut out: Vec<Vec<String>> = Vec::new();
    let mut add = |name: &str, value: u64| {
        // A later setting replaces an earlier one, as in the cgroup files.
        out.retain(|p| p[0] != name);
        out.push(vec![name.into(), "t".into(), value.to_string()]);
    };
    // OCI and systemd both spell "unlimited" as an all-ones value.
    let limit = |value: i64| u64::try_from(value).unwrap_or(u64::MAX);
    let mut sets = Vec::new();
    if let Some(memory) = &resources.memory {
        if let Some(value) = memory.limit.filter(|v| *v != 0) {
            add("MemoryMax", limit(value));
        }
        if let Some(value) = memory.reservation.filter(|v| *v != 0) {
            add("MemoryLow", limit(value));
        }
        if let Some(value) = swap_max(memory.limit, memory.swap)? {
            add("MemorySwapMax", value.unwrap_or(u64::MAX));
        }
    }
    let mut add_quota = |quota: Option<u64>, period: u64| {
        add("CPUQuotaPeriodUSec", period);
        let per_second = quota.map_or(u64::MAX, |quota| {
            // systemd works in steps of 1% of a CPU; never round below.
            (quota.saturating_mul(1_000_000) / period).div_ceil(10_000) * 10_000
        });
        add("CPUQuotaPerSecUSec", per_second);
    };
    if let Some(cpu) = &resources.cpu {
        let period = cpu.period.filter(|p| *p != 0);
        if cpu.quota.is_some_and(|q| q != 0) || period.is_some() {
            let quota = cpu.quota.and_then(|q| u64::try_from(q).ok());
            add_quota(quota.filter(|q| *q != 0), period.unwrap_or(100_000));
        }
        sets.push(("AllowedCPUs", cpu.cpus.as_str()));
        sets.push(("AllowedMemoryNodes", cpu.mems.as_str()));
    }
    let number = |value: &str| match value.trim() {
        "max" => Some(u64::MAX),
        value => value.parse().ok(),
    };
    if let Some(value) = resources.unified.get("cpu.max") {
        let mut words = value.split_whitespace();
        let quota = words.next().and_then(number);
        let period = words.next().and_then(number).filter(|p| *p != 0);
        add_quota(quota.filter(|q| *q != u64::MAX), period.unwrap_or(100_000));
    }
    if let Some(weight) = resources.unified.get("cpu.weight").and_then(|v| number(v)) {
        add("CPUWeight", weight);
    } else if let Some(shares) = resources.cpu.as_ref().and_then(|c| c.shares) {
        if shares != 0 {
            add("CPUWeight", cpu_weight(shares));
        }
    }
    if is_idle(resources) {
        // systemd's notation for cpu.idle, which excludes a weight.
        add("CPUWeight", 0);
    }
    if let Some(value) = pids_max(resources) {
        add("TasksMax", value.unwrap_or(u64::MAX));
    }
    let weight = resources.block_io.as_ref().and_then(|io| io.weight);
    if let Some(weight) = weight.filter(|w| *w != 0) {
        add("IOWeight", io_weight(weight));
    }
    for (file, name) in [
        ("memory.max", "MemoryMax"),
        ("memory.high", "MemoryHigh"),
        ("memory.low", "MemoryLow"),
        ("memory.min", "MemoryMin"),
        ("memory.swap.max", "MemorySwapMax"),
        ("memory.zswap.max", "MemoryZSwapMax"),
        ("pids.max", "TasksMax"),
    ] {
        if let Some(value) = resources.unified.get(file).and_then(|v| number(v)) {
            add(name, value);
        }
    }
    for (file, name) in [
        ("cpuset.cpus", "AllowedCPUs"),
        ("cpuset.mems", "AllowedMemoryNodes"),
    ] {
        if let Some(value) = resources.unified.get(file) {
            sets.retain(|(known, _)| *known != name);
            sets.push((name, value.trim()));
        }
    }
    for (name, list) in sets.into_iter().filter(|(_, list)| !list.is_empty()) {
        let mut mask = Vec::new();
        for index in super::placement::parse_list(list, 8192)? {
            if mask.len() <= index / 8 {
                mask.resize(index / 8 + 1, 0u8);
            }
            mask[index / 8] |= 1 << (index % 8);
        }
        let mut property = vec![name.into(), "ay".into(), mask.len().to_string()];
        property.extend(mask.iter().map(u8::to_string));
        out.push(property);
    }
    Ok(out)
}

fn is_idle(resources: &Resources) -> bool {
    let idle = resources.cpu.as_ref().and_then(|c| c.idle);
    let unified = resources.unified.get("cpu.idle").map(|v| v.trim());
    unified.map_or(idle == Some(1), |v| v == "1")
}

/// 10..=1000 to 1..=10000.
fn io_weight(weight: u16) -> u64 {
    1 + (u64::from(weight).clamp(10, 1000) - 10) * 9999 / 990
}

/// Complete an update that names only part of what the kernel, or a rule of the
/// spec, wants together with the values in force, which `current` reads.
fn complete_update(resources: &mut Resources, current: impl Fn(&str) -> String) {
    if let Some(memory) = &mut resources.memory {
        let limited = memory.limit.is_some_and(|l| l != 0);
        if !limited && memory.swap.is_some_and(|s| s > 0) {
            memory.limit = current("memory.max").trim().parse().ok();
        }
    }
    let Some(cpu) = &mut resources.cpu else {
        return;
    };
    let now = current("cpu.max");
    let mut words = now.split_whitespace();
    let quota = words.next().and_then(|v| v.parse().ok()).unwrap_or(-1);
    let period = words.next().and_then(|v| v.parse().ok());
    let wanted = (
        cpu.quota.filter(|q| *q != 0),
        cpu.period.filter(|p| *p != 0),
    );
    match wanted {
        (Some(_), None) => cpu.period = period,
        (None, Some(_)) => cpu.quota = Some(quota),
        _ => (),
    }
}

fn pids_max(resources: &Resources) -> Option<Option<u64>> {
    let limit = resources.pids.as_ref()?.limit?;
    // Zero and negative values both mean unlimited for engines.
    Some(u64::try_from(limit).ok().filter(|v| *v != 0))
}

/// Shares (2..=262144) to weight (1..=10000), as every OCI runtime converts.
fn cpu_weight(shares: u64) -> u64 {
    1 + (shares.clamp(2, 262_144) - 2) * 9999 / 262_142
}

/// OCI's swap limit covers memory plus swap; the kernel wants swap alone.
/// Outer `None`: leave unset. Inner `None`: unlimited.
fn swap_max(limit: Option<i64>, swap: Option<i64>) -> Result<Option<Option<u64>>> {
    let limit = limit.unwrap_or(0);
    match swap.unwrap_or(0) {
        0 => Ok(None),
        -1 => Ok(Some(None)),
        swap if limit > 0 && swap >= limit => Ok(Some(Some((swap - limit) as u64))),
        swap => Err(err(format!(
            "swap limit {swap} needs a memory limit no larger than it (got {limit})"
        ))),
    }
}

fn max_or(value: i64) -> String {
    u64::try_from(value).map_or_else(|_| "max".into(), |v| v.to_string())
}

/// `(file, value)` pairs implementing the requested limits.
fn limits(resources: &Resources) -> Result<Vec<(String, String)>> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut set = |file: &str, value: String| out.push((file.to_string(), value));
    if let Some(memory) = &resources.memory {
        if let Some(value) = swap_max(memory.limit, memory.swap)? {
            set(
                "memory.swap.max",
                value.map_or_else(|| "max".into(), |v| v.to_string()),
            );
        }
        if let Some(value) = memory.limit.filter(|v| *v != 0) {
            set("memory.max", max_or(value));
        }
        if let Some(value) = memory.reservation.filter(|v| *v != 0) {
            set("memory.low", max_or(value));
        }
    }
    if let Some(cpu) = &resources.cpu {
        if let Some(idle) = cpu.idle {
            set("cpu.idle", idle.to_string());
        }
        // The kernel refuses a weight for an idle cgroup.
        let shares = cpu.shares.filter(|v| *v != 0 && !is_idle(resources));
        if let Some(shares) = shares {
            set("cpu.weight", cpu_weight(shares).to_string());
        }
        let period = cpu.period.filter(|p| *p != 0);
        if cpu.quota.is_some_and(|q| q != 0) || period.is_some() {
            let quota = cpu.quota.filter(|q| *q > 0);
            set(
                "cpu.max",
                format!(
                    "{} {}",
                    quota.map_or_else(|| "max".into(), |q| q.to_string()),
                    period.unwrap_or(100_000)
                ),
            );
        }
        if let Some(burst) = cpu.burst {
            set("cpu.max.burst", burst.to_string());
        }
        if !cpu.cpus.is_empty() {
            set("cpuset.cpus", cpu.cpus.clone());
        }
        if !cpu.mems.is_empty() {
            set("cpuset.mems", cpu.mems.clone());
        }
    }
    if let Some(value) = pids_max(resources) {
        set(
            "pids.max",
            value.map_or_else(|| "max".into(), |v| v.to_string()),
        );
    }
    if let Some(io) = &resources.block_io {
        if !io.weight_device.is_empty() {
            return Err(unsupported("blockIO.weightDevice"));
        }
        if let Some(weight) = io.weight.filter(|w| *w != 0) {
            set(BFQ_WEIGHT, weight.to_string());
        }
        for (key, devices) in [
            ("rbps", &io.throttle_read_bps_device),
            ("wbps", &io.throttle_write_bps_device),
            ("riops", &io.throttle_read_iops_device),
            ("wiops", &io.throttle_write_iops_device),
        ] {
            for d in devices {
                let rate = if d.rate == 0 {
                    "max".into()
                } else {
                    d.rate.to_string()
                };
                set("io.max", format!("{}:{} {key}={rate}", d.major, d.minor));
            }
        }
    }
    for huge in &resources.hugepage_limits {
        // Page faults and reservations are accounted separately.
        for file in ["max", "rsvd.max"] {
            set(
                &format!("hugetlb.{}.{file}", huge.page_size),
                huge.limit.to_string(),
            );
        }
    }
    for (device, limit) in &resources.rdma {
        let part = |name: &str, value: Option<u32>| {
            value.map_or(String::new(), |value| format!(" {name}={value}"))
        };
        let handles = part("hca_handle", limit.hca_handles);
        let objects = part("hca_object", limit.hca_objects);
        set("rdma.max", format!("{device}{handles}{objects}"));
    }
    for (file, value) in &resources.unified {
        // The key names a file in this cgroup and must not reach any other.
        if file.contains('/') || !file.contains('.') || file.starts_with("cgroup.") {
            return Err(err(format!("invalid unified resource {file:?}")));
        }
        for line in value.lines() {
            set(file, line.to_string());
        }
    }
    Ok(out)
}

impl Cgroup {
    /// Create the cgroup, move `pid` into it and apply the limits.
    pub fn create(
        cgroups_path: &str,
        id: &str,
        systemd: bool,
        pid: i32,
        resources: &Resources,
    ) -> Result<Self> {
        let limits = limits(resources)?;
        let cgroup = if systemd {
            Self::create_scope(cgroups_path, id, pid, resources)?
        } else {
            match Self::create_dir(cgroups_path, id, pid) {
                Ok(cgroup) => cgroup,
                // Rootless engines without delegation ask for no limits.
                Err(NucleusError::IoError(e))
                    if user_manager()
                        && limits.is_empty()
                        && matches!(
                            e.kind(),
                            ErrorKind::PermissionDenied | ErrorKind::ReadOnlyFilesystem
                        ) =>
                {
                    return Ok(Self {
                        path: None,
                        unit: None,
                    });
                }
                Err(e) => return Err(e),
            }
        };
        let apply = || {
            cgroup.write_limits(&limits)?;
            cgroup.restrict_devices(&resources.devices)
        };
        if let Err(e) = apply() {
            cgroup.kill();
            // The caller still holds pid outside its reach; best effort.
            let _ = cgroup.remove();
            return Err(e);
        }
        Ok(cgroup)
    }

    fn create_dir(cgroups_path: &str, id: &str, pid: i32) -> Result<Self> {
        let relative = if cgroups_path.is_empty() {
            Path::new("nucleus").join(id)
        } else {
            super::spec::relative_destination(cgroups_path)?
        };
        if relative.as_os_str().is_empty() {
            return Err(err("cgroupsPath must not be the root cgroup"));
        }
        let mut created = Vec::new();
        let result = Self::enter_dir(&relative, pid, &mut created);
        if result.is_err() {
            for dir in created.iter().rev() {
                let _ = fs::remove_dir(dir);
            }
        }
        result
    }

    fn enter_dir(relative: &Path, pid: i32, created: &mut Vec<PathBuf>) -> Result<Self> {
        let mut dir = PathBuf::from(ROOT);
        for component in relative.components() {
            enable_controllers(&dir);
            if let Component::Normal(name) = component {
                dir.push(name);
            }
            match fs::create_dir(&dir) {
                Ok(()) => created.push(dir.clone()),
                Err(e) if e.kind() != ErrorKind::AlreadyExists => return Err(e.into()),
                Err(_) => (),
            }
        }
        if !fs::read_to_string(dir.join("cgroup.procs"))?
            .trim()
            .is_empty()
        {
            return Err(err(format!("cgroup {dir:?} already contains processes")));
        }
        fs::write(dir.join("cgroup.procs"), pid.to_string())?;
        Ok(Self {
            path: Some(dir),
            unit: None,
        })
    }

    fn create_scope(cgroups_path: &str, id: &str, pid: i32, resources: &Resources) -> Result<Self> {
        let (slice, unit) = parse_systemd_path(cgroups_path, id)?;
        let mut properties: Vec<Vec<String>> = [
            &["Description", "s", "nucleus OCI container"][..],
            &["Slice", "s", &slice],
            &["Delegate", "b", "true"],
            &["DefaultDependencies", "b", "false"],
            &["CollectMode", "s", "inactive-or-failed"],
            &["PIDs", "au", "1", &pid.to_string()],
        ]
        .iter()
        .map(|p| p.iter().map(ToString::to_string).collect())
        .collect();
        properties.extend(unit_properties(resources)?);
        let mut args: Vec<String> = ["StartTransientUnit", "ssa(sv)a(sa(sv))", &unit, "fail"]
            .map(String::from)
            .to_vec();
        args.push(properties.len().to_string());
        args.extend(properties.into_iter().flatten());
        args.push("0".into());
        busctl(&args)?;

        // The call only queues the job; the move into the scope is its result.
        let deadline = Instant::now() + SYSTEMD_TIMEOUT;
        loop {
            let path = of_process(pid)?;
            if path.file_name().is_some_and(|name| name == unit.as_str()) {
                return Ok(Self {
                    path: Some(path),
                    unit: Some(unit),
                });
            }
            if Instant::now() > deadline {
                return Err(err(format!("systemd did not start {unit} in time")));
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    fn write_limits(&self, limits: &[(String, String)]) -> Result<()> {
        let Some(path) = &self.path else {
            return if limits.is_empty() {
                Ok(())
            } else {
                Err(err("container has no cgroup to limit"))
            };
        };
        for (file, value) in limits {
            let missing = !path.join(file).exists();
            if missing && file == BFQ_WEIGHT {
                let weight = io_weight(value.parse().unwrap_or_default());
                write(path, "io.weight", &weight.to_string())?;
                continue;
            }
            // Without swap accounting there is no swap to grant or deny, and
            // older kernels do not account for reserved huge pages.
            let pointless = file == "memory.swap.max" && matches!(value.as_str(), "max" | "0");
            if missing && (pointless || file.ends_with(".rsvd.max")) {
                continue;
            }
            write(path, file, value)?;
        }
        Ok(())
    }

    pub fn update(&self, resources: &Resources) -> Result<()> {
        resources.validate()?;
        let mut resources = resources.clone();
        if let Some(path) = &self.path {
            let current = |file: &str| fs::read_to_string(path.join(file)).unwrap_or_default();
            complete_update(&mut resources, current);
            let memory = resources.memory.clone().unwrap_or_default();
            let used: i64 = current("memory.current").trim().parse().unwrap_or(0);
            if memory.check_before_update && memory.limit.is_some_and(|l| l > 0 && l < used) {
                return Err(err(format!(
                    "memory limit {} is below the current use of {used}",
                    memory.limit.unwrap_or_default()
                )));
            }
        }
        let limits = limits(&resources)?;
        // systemd first: it writes its own idea of every file, rounded and
        // with defaults for what it was not told.
        if let Some(unit) = &self.unit {
            let properties = unit_properties(&resources)?;
            if !properties.is_empty() {
                let mut args: Vec<String> = ["SetUnitProperties", "sba(sv)", unit, "true"]
                    .map(String::from)
                    .to_vec();
                args.push(properties.len().to_string());
                args.extend(properties.into_iter().flatten());
                busctl(&args)?;
            }
        }
        self.write_limits(&limits)
    }

    /// Attach the device filter. An empty list means the engine asked for no
    /// device control, which is what rootless engines do.
    fn restrict_devices(&self, rules: &[DeviceRule]) -> Result<()> {
        let Some(path) = self.path.as_ref().filter(|_| !rules.is_empty()) else {
            return Ok(());
        };
        let program = device_program(rules)?;
        let attach = || -> Result<()> {
            let dir = fs::File::open(path)?;
            let program = load_device_program(&program)?;
            attach_program(dir.as_raw_fd(), program.as_raw_fd())
        };
        match attach() {
            // Loading needs CAP_BPF on the host. Without it the container
            // cannot create device nodes either: mknod is refused there too.
            Err(e) if crate::isolation::in_nontrivial_userns() => {
                super::warn(&format!("continuing without a device filter: {e}"));
                Ok(())
            }
            result => result,
        }
    }

    pub fn add_process(&self, pid: i32) -> Result<()> {
        match &self.path {
            Some(path) => write(path, "cgroup.procs", &pid.to_string()),
            None => Ok(()),
        }
    }

    pub fn processes(&self) -> Result<Vec<i32>> {
        fn collect(dir: &Path, out: &mut Vec<i32>) -> std::io::Result<()> {
            match fs::read_to_string(dir.join("cgroup.procs")) {
                // Threaded: its processes are listed further up.
                Err(e) if e.raw_os_error() == Some(libc::EOPNOTSUPP) => (),
                result => out.extend(result?.lines().filter_map(|l| l.parse::<i32>().ok())),
            }
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    collect(&entry.path(), out)?;
                }
            }
            Ok(())
        }
        let mut out = Vec::new();
        if let Some(path) = &self.path {
            match collect(path, &mut out) {
                Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
                _ => (),
            }
        }
        Ok(out)
    }

    pub fn is_frozen(&self) -> bool {
        self.path.as_ref().is_some_and(|path| {
            fs::read_to_string(path.join("cgroup.freeze")).is_ok_and(|v| v.trim() == "1")
        })
    }

    pub fn set_frozen(&self, frozen: bool) -> Result<()> {
        let path = self
            .path
            .as_ref()
            .ok_or_else(|| err("container has no cgroup to freeze"))?;
        let result = Self::freeze(path, frozen);
        if frozen && result.is_err() {
            // The engine believes the container is running, so it has to be.
            let _ = write(path, "cgroup.freeze", "0");
        }
        result
    }

    fn freeze(path: &Path, frozen: bool) -> Result<()> {
        let value = if frozen { "1" } else { "0" };
        write(path, "cgroup.freeze", value)?;
        let expected = format!("frozen {value}");
        let deadline = Instant::now() + EMPTY_TIMEOUT;
        while !fs::read_to_string(path.join("cgroup.events"))?.contains(&expected) {
            if Instant::now() > deadline {
                return Err(err("timed out waiting for the cgroup freezer"));
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        Ok(())
    }

    /// Kill everything in the cgroup, including nested ones.
    pub fn kill(&self) {
        let _ = self.kill_all();
    }

    pub fn kill_all(&self) -> Result<()> {
        match self.path.as_ref().filter(|path| path.exists()) {
            Some(path) => write(path, "cgroup.kill", "1"),
            None => Ok(()),
        }
    }

    /// Remove the cgroup once its killed processes are gone.
    pub fn remove(&self) -> Result<()> {
        fn remove_tree(dir: &Path) -> std::io::Result<()> {
            for entry in fs::read_dir(dir)? {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    remove_tree(&entry.path())?;
                }
            }
            fs::remove_dir(dir)
        }
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(unit) = &self.unit {
            // Removing the directory first would leave systemd with an active
            // scope: it learns about empty scopes from events in there. This
            // fails if the scope has emptied and been collected already.
            let _ = busctl(&["StopUnit", "ss", unit, "replace"].map(String::from));
        }
        let deadline = Instant::now() + EMPTY_TIMEOUT;
        loop {
            match remove_tree(path) {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == ErrorKind::NotFound && !path.exists() => return Ok(()),
                Err(e) if Instant::now() > deadline => {
                    return Err(err(format!("cannot remove {path:?}: {e}")))
                }
                Err(_) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
    }
}

/// Make every available controller usable by children of `dir`. A controller
/// that cannot be enabled surfaces when a limit that needs it is written.
fn enable_controllers(dir: &Path) {
    let Ok(available) = fs::read_to_string(dir.join("cgroup.controllers")) else {
        return;
    };
    for controller in available.split_whitespace() {
        let _ = fs::write(dir.join("cgroup.subtree_control"), format!("+{controller}"));
    }
}

const ACCESS_MKNOD: u32 = 1;
const ACCESS_READ: u32 = 2;
const ACCESS_WRITE: u32 = 4;

/// Devices every container may use whatever the engine asked for, as runc
/// grants them: creating nodes, the standard nodes, and ptys.
fn default_devices() -> Vec<DeviceRule> {
    let rule = |major, minor, access: &str| DeviceRule {
        allow: true,
        kind: "c".into(),
        major,
        minor,
        access: access.into(),
    };
    let mut rules = vec![rule(None, None, "m")];
    rules.push(DeviceRule {
        kind: "b".into(),
        ..rule(None, None, "m")
    });
    for (major, minor) in [(1, 3), (1, 5), (1, 7), (1, 8), (1, 9), (5, 0), (5, 2)] {
        rules.push(rule(Some(major), Some(minor), "rwm"));
    }
    rules.push(rule(Some(136), None, "rwm"));
    rules
}

/// The last matching rule decides about each kind of access, so rules are
/// tested newest first. An allow rule strikes what it grants off the request,
/// which passes once nothing is left of it; a deny rule covering any of the
/// rest refuses it.
fn device_program(rules: &[DeviceRule]) -> Result<Vec<BpfInsn>> {
    const LDX_W: u8 = 0x61;
    const AND_IMM: u8 = 0x54;
    const RSH_IMM: u8 = 0x74;
    const MOV_REG: u8 = 0xbc;
    const MOV_IMM: u8 = 0xb4;
    const JNE_IMM: u8 = 0x56;
    const JEQ_IMM: u8 = 0x16;
    const EXIT: BpfInsn = BpfInsn::new(0x95, 0, 0, 0, 0);

    // r2 kind, r3 access, r4 major, r5 minor. r1 is scratch once they load.
    let mut program = vec![
        BpfInsn::new(LDX_W, 2, 1, 0, 0),
        BpfInsn::new(MOV_REG, 3, 2, 0, 0),
        BpfInsn::new(AND_IMM, 2, 0, 0, 0xffff),
        BpfInsn::new(RSH_IMM, 3, 0, 0, 16),
        BpfInsn::new(LDX_W, 4, 1, 4, 0),
        BpfInsn::new(LDX_W, 5, 1, 8, 0),
    ];
    let defaults = default_devices();
    for rule in rules.iter().chain(&defaults).rev() {
        let mut tests = Vec::new();
        match rule.kind.as_str() {
            "" | "a" => (),
            "c" | "u" => tests.push(BpfInsn::new(JNE_IMM, 2, 0, 0, BPF_DEVCG_DEV_CHAR as i32)),
            "b" => tests.push(BpfInsn::new(JNE_IMM, 2, 0, 0, BPF_DEVCG_DEV_BLOCK as i32)),
            kind => return Err(err(format!("invalid device type {kind:?}"))),
        }
        let mut access = 0;
        for mode in rule.access.chars() {
            access |= match mode {
                'r' => ACCESS_READ,
                'w' => ACCESS_WRITE,
                'm' => ACCESS_MKNOD,
                _ => return Err(err(format!("invalid device access {:?}", rule.access))),
            };
        }
        if access == 0 {
            access = ACCESS_READ | ACCESS_WRITE | ACCESS_MKNOD;
        }
        let partial = access != ACCESS_READ | ACCESS_WRITE | ACCESS_MKNOD;
        if partial && !rule.allow {
            tests.push(BpfInsn::new(MOV_REG, 1, 3, 0, 0));
            tests.push(BpfInsn::new(AND_IMM, 1, 0, 0, access as i32));
            tests.push(BpfInsn::new(JEQ_IMM, 1, 0, 0, 0));
        }
        for (register, number) in [(4, rule.major), (5, rule.minor)] {
            // Absent and negative numbers are wildcards.
            if let Some(number) = number.filter(|n| *n >= 0) {
                let number = u32::try_from(number)
                    .map_err(|_| err(format!("invalid device number {number}")))?;
                tests.push(BpfInsn::new(JNE_IMM, register, 0, 0, number as i32));
            }
        }
        let mut verdict = Vec::new();
        if partial && rule.allow {
            verdict.push(BpfInsn::new(AND_IMM, 3, 0, 0, !access as i32));
            verdict.push(BpfInsn::new(JNE_IMM, 3, 0, 2, 0));
        }
        verdict.push(BpfInsn::new(MOV_IMM, 0, 0, 0, i32::from(rule.allow)));
        verdict.push(EXIT);
        let unconditional = tests.is_empty() && !partial;
        let count = tests.len();
        for (at, test) in tests.iter_mut().enumerate() {
            test.skip_if_jump((count - at - 1 + verdict.len()) as i16);
        }
        program.append(&mut tests);
        program.append(&mut verdict);
        if unconditional {
            // Older rules are unreachable, which the verifier rejects.
            return Ok(program);
        }
    }
    program.push(BpfInsn::new(MOV_IMM, 0, 0, 0, 0));
    program.push(EXIT);
    Ok(program)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resources(value: serde_json::Value) -> Resources {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn limits_convert_to_cgroup_v2_units() {
        let out = limits(&resources(serde_json::json!({
            "memory": {"limit": 1000, "swap": 1500, "reservation": 500},
            "cpu": {"shares": 1024, "quota": 50000, "period": 100000, "cpus": "0-1"},
            "pids": {"limit": -1}
        })))
        .unwrap();
        for expected in [
            ("memory.max", "1000"),
            ("memory.swap.max", "500"),
            ("memory.low", "500"),
            ("cpu.weight", "39"),
            ("cpu.max", "50000 100000"),
            ("cpuset.cpus", "0-1"),
            ("pids.max", "max"),
        ] {
            assert!(
                out.iter()
                    .any(|(f, v)| (f.as_str(), v.as_str()) == expected),
                "{expected:?} missing from {out:?}"
            );
        }
    }

    #[test]
    fn swap_without_memory_and_foreign_unified_files_are_refused() {
        for bad in [
            serde_json::json!({"memory": {"swap": 100}}),
            serde_json::json!({"memory": {"limit": 200, "swap": 100}}),
            serde_json::json!({"unified": {"../memory.max": "1"}}),
            serde_json::json!({"unified": {"cgroup.procs": "1"}}),
        ] {
            assert!(limits(&resources(bad.clone())).is_err(), "{bad}");
        }
    }

    #[test]
    fn systemd_learns_every_limit_it_would_reset() {
        let properties = unit_properties(&resources(serde_json::json!({
            "memory": {"limit": 1000},
            "cpu": {"quota": 25000, "period": 50000, "cpus": "0-1,9", "mems": "0"},
            "blockIO": {"weight": 1000},
            "unified": {"memory.high": "900", "memory.max": "max"}
        })))
        .unwrap();
        let joined: Vec<String> = properties.iter().map(|p| p.join(" ")).collect();
        for expected in [
            "CPUQuotaPeriodUSec t 50000",
            "CPUQuotaPerSecUSec t 500000",
            "AllowedCPUs ay 2 3 2",
            "AllowedMemoryNodes ay 1 1",
            "IOWeight t 10000",
            "MemoryHigh t 900",
            "MemoryMax t 18446744073709551615",
        ] {
            assert!(
                joined.iter().any(|p| p == expected),
                "{expected}: {joined:?}"
            );
        }
        assert_eq!(joined.len(), 7, "{joined:?}");
    }

    #[test]
    fn partial_cpu_updates_keep_the_other_half() {
        for (update, current, expected) in [
            (
                serde_json::json!({"period": 50000}),
                "50000 100000",
                "50000 50000",
            ),
            (
                serde_json::json!({"quota": 40000}),
                "25000 50000",
                "40000 50000",
            ),
            (
                serde_json::json!({"quota": 40000}),
                "max 100000",
                "40000 100000",
            ),
            (
                serde_json::json!({"period": 50000}),
                "max 100000",
                "max 50000",
            ),
        ] {
            let mut wanted = resources(serde_json::json!({ "cpu": update }));
            complete_update(&mut wanted, |_| current.into());
            assert_eq!(
                limits(&wanted).unwrap(),
                [("cpu.max".to_string(), expected.to_string())]
            );
        }
        let mut other = resources(serde_json::json!({"cpu": {"cpus": "1"}}));
        complete_update(&mut other, |_| "25000 50000".into());
        assert_eq!(limits(&other).unwrap().len(), 1);

        // Engines send zero for what stays as it is.
        let mut swap = resources(serde_json::json!({"memory": {"limit": 0, "swap": 1000}}));
        complete_update(&mut swap, |_| "600\n".into());
        assert!(limits(&swap)
            .unwrap()
            .contains(&("memory.swap.max".into(), "400".into())));
    }

    #[test]
    fn idle_replaces_the_weight_everywhere() {
        for idle in [
            serde_json::json!({"cpu": {"idle": 1, "shares": 1024}}),
            serde_json::json!({"unified": {"cpu.idle": "1"}, "cpu": {"shares": 1024}}),
        ] {
            let idle = resources(idle);
            assert_eq!(unit_properties(&idle).unwrap(), [["CPUWeight", "t", "0"]]);
            assert_eq!(limits(&idle).unwrap(), [("cpu.idle".into(), "1".into())]);
        }
    }

    #[test]
    fn missing_files_only_matter_for_limits_they_would_enforce() {
        let dir = tempfile::tempdir().unwrap();
        let cgroup = Cgroup {
            path: Some(dir.path().into()),
            unit: None,
        };
        let apply = |value| cgroup.write_limits(&limits(&resources(value)).unwrap());
        fs::write(dir.path().join("memory.max"), "").unwrap();
        apply(serde_json::json!({"memory": {"limit": 5, "swap": -1}})).unwrap();
        apply(serde_json::json!({"memory": {"limit": 5, "swap": 5}})).unwrap();
        assert!(!dir.path().join("memory.swap.max").exists());
        fs::write(dir.path().join("io.bfq.weight"), "").unwrap();
        apply(serde_json::json!({"blockIO": {"weight": 500}})).unwrap();
        let weight = fs::read_to_string(dir.path().join("io.bfq.weight")).unwrap();
        assert_eq!(weight, "500");
    }

    #[test]
    fn systemd_paths_follow_the_engine_convention() {
        assert_eq!(
            parse_systemd_path("user.slice:libpod:abc", "x").unwrap(),
            ("user.slice".into(), "libpod-abc.scope".into())
        );
        assert!(parse_systemd_path("/docker/abc", "x").is_err());
        assert!(parse_systemd_path("a:b:../c", "x").is_err());
    }

    /// Interpreter for the instructions `device_program` emits.
    fn allowed(program: &[BpfInsn], block: bool, access: u32, major: u32, minor: u32) -> bool {
        let kind = if block {
            BPF_DEVCG_DEV_BLOCK
        } else {
            BPF_DEVCG_DEV_CHAR
        };
        let ctx = [access << 16 | kind, major, minor];
        let mut reg = [0u32; 6];
        let mut pc = 0i32;
        loop {
            let (code, dst, src, off, imm) = program[pc as usize].parts();
            let (dst, src) = (dst as usize, src as usize);
            pc += 1;
            let jump = match code {
                0x61 => {
                    reg[dst] = ctx[off as usize / 4];
                    false
                }
                0xbc => {
                    reg[dst] = reg[src];
                    false
                }
                0xb4 => {
                    reg[dst] = imm as u32;
                    false
                }
                0x54 => {
                    reg[dst] &= imm as u32;
                    false
                }
                0x74 => {
                    reg[dst] >>= imm;
                    false
                }
                0x56 => reg[dst] != imm as u32,
                0x16 => reg[dst] == imm as u32,
                0x95 => return reg[0] == 1,
                _ => panic!("unexpected instruction {code:#x}"),
            };
            if jump {
                pc += i32::from(off);
            }
        }
    }

    #[test]
    fn device_rules_apply_last_match_with_partial_access() {
        let rules = resources(serde_json::json!({"devices": [
            {"allow": false, "access": "rwm"},
            {"allow": true, "type": "b", "major": 8, "access": "r"},
            {"allow": true, "type": "c", "major": 10, "minor": 200, "access": "rwm"},
            {"allow": false, "type": "c", "major": 10, "minor": 200, "access": "w"},
            {"allow": true, "type": "c", "major": 10, "minor": 229, "access": "r"},
            {"allow": true, "type": "c", "major": 10, "minor": 229, "access": "w"}
        ]}))
        .devices;
        let program = device_program(&rules).unwrap();
        let (r, w, m) = (ACCESS_READ, ACCESS_WRITE, ACCESS_MKNOD);
        for (block, access, major, minor, expected) in [
            (false, r | w, 1, 3, true),   // default /dev/null
            (false, r | w, 136, 7, true), // any pty
            (false, r, 1, 1, false),      // /dev/mem
            (false, m, 1, 1, true),       // creating a node is harmless
            (true, r, 8, 0, true),        // granted for reading
            (true, r | w, 8, 0, false),   // but not for writing
            (false, r, 10, 200, true),
            (false, r | w, 10, 200, false), // later deny overlaps the request
            (false, r | w, 10, 229, true),  // granted by two rules together
            (false, r | w | m, 10, 229, true),
            (true, r | m, 8, 0, true),
        ] {
            assert_eq!(
                allowed(&program, block, access, major, minor),
                expected,
                "block={block} access={access} {major}:{minor}"
            );
        }
    }
}
