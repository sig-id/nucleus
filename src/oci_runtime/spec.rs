//! The part of the OCI runtime-spec `config.json` this runtime consumes.
//!
//! [`crate::oci::OciConfig`] describes the bundles Nucleus *writes* for runsc.
//! These types describe bundles an engine wrote. Optional fields follow the
//! spec, unknown fields are ignored as it requires, and [`Spec::validate`]
//! refuses the known features this runtime does not implement, so a container
//! never starts with a requested restriction silently missing.

use super::harden::Hardening;
use crate::error::{NucleusError, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Spec {
    pub oci_version: String,
    pub process: Option<Process>,
    pub root: Option<Root>,
    pub hostname: String,
    pub domainname: String,
    pub mounts: Vec<Mount>,
    pub hooks: Hooks,
    pub annotations: HashMap<String, String>,
    pub linux: Linux,
    /// Not part of the OCI spec. Whatever a bundle has here is overwritten;
    /// the field is for the saved state.
    #[serde(rename = "dev.nucleus.hardening")]
    pub hardening: Option<Hardening>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Root {
    pub path: PathBuf,
    pub readonly: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Process {
    pub terminal: bool,
    pub console_size: Option<ConsoleSize>,
    pub user: User,
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub cwd: String,
    pub capabilities: Option<Capabilities>,
    pub rlimits: Vec<Rlimit>,
    pub no_new_privileges: bool,
    pub apparmor_profile: String,
    pub oom_score_adj: Option<i32>,
    pub selinux_label: String,
    pub scheduler: Option<Scheduler>,
    pub io_priority: Option<IoPriority>,
    #[serde(rename = "execCPUAffinity")]
    pub exec_cpu_affinity: Option<CpuAffinity>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Scheduler {
    pub policy: String,
    pub nice: i32,
    pub priority: i32,
    pub flags: Vec<String>,
    pub runtime: u64,
    pub deadline: u64,
    pub period: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct IoPriority {
    pub class: String,
    pub priority: i32,
}

/// CPU lists for entering the container and for the process afterwards.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CpuAffinity {
    pub initial: String,
    #[serde(rename = "final")]
    pub last: String,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ConsoleSize {
    pub height: u16,
    pub width: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct User {
    pub uid: u32,
    pub gid: u32,
    pub umask: Option<u32>,
    pub additional_gids: Vec<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Capabilities {
    pub bounding: Vec<String>,
    pub effective: Vec<String>,
    pub inheritable: Vec<String>,
    pub permitted: Vec<String>,
    pub ambient: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rlimit {
    #[serde(rename = "type")]
    pub kind: String,
    pub hard: u64,
    pub soft: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Mount {
    pub destination: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub source: String,
    pub options: Vec<String>,
    pub uid_mappings: Vec<IdMap>,
    pub gid_mappings: Vec<IdMap>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Hooks {
    pub prestart: Vec<Hook>,
    pub create_runtime: Vec<Hook>,
    pub create_container: Vec<Hook>,
    pub start_container: Vec<Hook>,
    pub poststart: Vec<Hook>,
    pub poststop: Vec<Hook>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Hook {
    pub path: PathBuf,
    pub args: Vec<String>,
    pub env: Vec<String>,
    pub timeout: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Linux {
    pub uid_mappings: Vec<IdMap>,
    pub gid_mappings: Vec<IdMap>,
    pub sysctl: HashMap<String, String>,
    pub resources: Option<Resources>,
    pub cgroups_path: String,
    pub namespaces: Vec<Namespace>,
    pub devices: Vec<Device>,
    pub seccomp: Option<Seccomp>,
    pub rootfs_propagation: String,
    pub masked_paths: Vec<String>,
    pub readonly_paths: Vec<String>,
    pub mount_label: String,
    pub intel_rdt: Option<IntelRdt>,
    pub personality: Option<Personality>,
    pub time_offsets: BTreeMap<String, TimeOffset>,
    pub net_devices: BTreeMap<String, NetDevice>,
    pub memory_policy: Option<MemoryPolicy>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct IntelRdt {
    #[serde(rename = "closID")]
    pub clos_id: String,
    pub schemata: Vec<String>,
    pub l3_cache_schema: String,
    pub mem_bw_schema: String,
    pub enable_monitoring: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Personality {
    pub domain: String,
    pub flags: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TimeOffset {
    pub secs: i64,
    pub nanosecs: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NetDevice {
    /// Name inside the container; empty keeps the host's.
    pub name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MemoryPolicy {
    pub mode: String,
    pub nodes: String,
    pub flags: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IdMap {
    #[serde(rename = "containerID")]
    pub container_id: u32,
    #[serde(rename = "hostID")]
    pub host_id: u32,
    pub size: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Namespace {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub path: Option<PathBuf>,
}

impl Namespace {
    /// An empty path means "create a new namespace", like an absent one.
    pub fn join_path(&self) -> Option<&Path> {
        self.path.as_deref().filter(|p| !p.as_os_str().is_empty())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Device {
    #[serde(rename = "type")]
    pub kind: String,
    pub path: String,
    pub major: i64,
    pub minor: i64,
    pub file_mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Resources {
    pub devices: Vec<DeviceRule>,
    pub memory: Option<Memory>,
    pub cpu: Option<Cpu>,
    pub pids: Option<Pids>,
    #[serde(rename = "blockIO")]
    pub block_io: Option<BlockIo>,
    pub hugepage_limits: Vec<HugepageLimit>,
    pub rdma: BTreeMap<String, Rdma>,
    pub network: Option<NetworkLimits>,
    pub unified: HashMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Rdma {
    pub hca_handles: Option<u32>,
    pub hca_objects: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct NetworkLimits {
    #[serde(rename = "classID")]
    pub class_id: Option<u32>,
    pub priorities: Vec<Value>,
}

impl Resources {
    /// Refuse limits cgroup v2 has no equivalent for.
    pub fn validate(&self) -> Result<()> {
        let memory = self.memory.clone().unwrap_or_default();
        let cpu = self.cpu.clone().unwrap_or_default();
        let network = self.network.clone().unwrap_or_default();
        let nonzero = |value: Option<i64>| value.is_some_and(|v| v != 0);
        for (name, set) in [
            ("memory.swappiness", memory.swappiness.is_some()),
            ("memory.disableOOMKiller", memory.disable_oom_killer),
            ("cpu.realtimeRuntime", nonzero(cpu.realtime_runtime)),
            (
                "cpu.realtimePeriod",
                cpu.realtime_period.is_some_and(|v| v != 0),
            ),
            ("network.classID", network.class_id.is_some_and(|v| v != 0)),
            ("network.priorities", !network.priorities.is_empty()),
        ] {
            if set {
                return Err(unsupported(format!("resources.{name} with cgroup v2")));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DeviceRule {
    pub allow: bool,
    #[serde(rename = "type")]
    pub kind: String,
    pub major: Option<i64>,
    pub minor: Option<i64>,
    pub access: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Memory {
    pub limit: Option<i64>,
    pub reservation: Option<i64>,
    pub swap: Option<i64>,
    pub swappiness: Option<u64>,
    #[serde(rename = "disableOOMKiller")]
    pub disable_oom_killer: bool,
    #[serde(rename = "checkBeforeUpdate")]
    pub check_before_update: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Cpu {
    pub shares: Option<u64>,
    pub quota: Option<i64>,
    pub burst: Option<u64>,
    pub period: Option<u64>,
    pub cpus: String,
    pub mems: String,
    pub idle: Option<i64>,
    #[serde(rename = "realtimeRuntime")]
    pub realtime_runtime: Option<i64>,
    #[serde(rename = "realtimePeriod")]
    pub realtime_period: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Pids {
    pub limit: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct BlockIo {
    pub weight: Option<u16>,
    pub weight_device: Vec<Value>,
    pub throttle_read_bps_device: Vec<Throttle>,
    pub throttle_write_bps_device: Vec<Throttle>,
    #[serde(rename = "throttleReadIOPSDevice")]
    pub throttle_read_iops_device: Vec<Throttle>,
    #[serde(rename = "throttleWriteIOPSDevice")]
    pub throttle_write_iops_device: Vec<Throttle>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Throttle {
    pub major: i64,
    pub minor: i64,
    pub rate: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct HugepageLimit {
    pub page_size: String,
    pub limit: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Seccomp {
    pub default_action: String,
    pub default_errno_ret: Option<u32>,
    pub architectures: Vec<String>,
    pub flags: Vec<String>,
    pub listener_path: String,
    pub listener_metadata: String,
    pub syscalls: Vec<SeccompRule>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SeccompRule {
    pub names: Vec<String>,
    pub action: String,
    pub errno_ret: Option<u32>,
    pub args: Vec<SeccompArg>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SeccompArg {
    pub index: u8,
    pub value: u64,
    pub value_two: u64,
    pub op: String,
}

pub fn unsupported(what: impl std::fmt::Display) -> NucleusError {
    NucleusError::ConfigError(format!("unsupported by the nucleus OCI runtime: {what}"))
}

impl Spec {
    /// Read a bundle's configuration, hardened if it or the caller asks for it.
    pub fn load(bundle: &Path, hardened: bool) -> Result<Self> {
        let path = bundle.join("config.json");
        let data = std::fs::read(&path)
            .map_err(|e| NucleusError::ConfigError(format!("cannot read {path:?}: {e}")))?;
        let mut spec: Spec = serde_json::from_slice(&data)
            .map_err(|e| NucleusError::ConfigError(format!("invalid {path:?}: {e}")))?;
        spec.validate()?;
        spec.hardening = None;
        if let Some(hardening) = Hardening::requested(hardened, &spec.annotations)? {
            hardening.restrict(&mut spec)?;
        }
        Ok(spec)
    }

    pub fn process(&self) -> Result<&Process> {
        self.process
            .as_ref()
            .ok_or_else(|| NucleusError::ConfigError("config.json has no process".into()))
    }

    pub fn namespace(&self, kind: &str) -> Option<&Namespace> {
        self.linux.namespaces.iter().find(|ns| ns.kind == kind)
    }

    /// The container gets a namespace of this kind created for it.
    pub fn creates_namespace(&self, kind: &str) -> bool {
        self.namespace(kind)
            .is_some_and(|ns| ns.join_path().is_none())
    }

    fn validate(&self) -> Result<()> {
        if !self.oci_version.starts_with("1.") {
            return Err(unsupported(format!("ociVersion {:?}", self.oci_version)));
        }
        if self
            .root
            .as_ref()
            .is_none_or(|r| r.path.as_os_str().is_empty())
        {
            return Err(NucleusError::ConfigError("config.json has no root".into()));
        }
        self.process()?.validate()?;

        let mut seen = Vec::new();
        for ns in &self.linux.namespaces {
            if !matches!(
                ns.kind.as_str(),
                "pid" | "network" | "mount" | "ipc" | "uts" | "user" | "cgroup" | "time"
            ) {
                return Err(unsupported(format!("namespace type {:?}", ns.kind)));
            }
            if seen.contains(&&ns.kind) {
                return Err(NucleusError::ConfigError(format!(
                    "duplicate {} namespace",
                    ns.kind
                )));
            }
            seen.push(&ns.kind);
        }
        if !self.creates_namespace("mount") {
            return Err(unsupported("containers without a new mount namespace"));
        }
        for (kind, set) in [
            (
                "uts",
                !self.hostname.is_empty() || !self.domainname.is_empty(),
            ),
            (
                "user",
                !self.linux.uid_mappings.is_empty() || !self.linux.gid_mappings.is_empty(),
            ),
        ] {
            if set && self.namespace(kind).is_none() {
                return Err(NucleusError::ConfigError(format!(
                    "config.json sets {kind} namespace properties without a {kind} namespace"
                )));
            }
        }
        if self.creates_namespace("user")
            && (self.linux.uid_mappings.is_empty() || self.linux.gid_mappings.is_empty())
        {
            return Err(NucleusError::ConfigError(
                "a new user namespace needs uidMappings and gidMappings".into(),
            ));
        }

        let linux = &self.linux;
        if let Some(resources) = &linux.resources {
            resources.validate()?;
        }
        for (name, kind, set) in [
            ("timeOffsets", "time", !linux.time_offsets.is_empty()),
            ("netDevices", "network", !linux.net_devices.is_empty()),
        ] {
            let isolated = match kind {
                // The offsets of an existing time namespace are fixed.
                "time" => self.creates_namespace(kind),
                _ => self.namespace(kind).is_some(),
            };
            if set && !isolated {
                return Err(NucleusError::ConfigError(format!(
                    "linux.{name} needs a {kind} namespace of the container's own"
                )));
            }
        }
        for clock in linux.time_offsets.keys() {
            if !matches!(clock.as_str(), "monotonic" | "boottime") {
                return Err(unsupported(format!("time offset for clock {clock:?}")));
            }
        }
        for mount in &self.mounts {
            relative_destination(&mount.destination)?;
        }
        Ok(())
    }
}

impl Process {
    pub fn validate(&self) -> Result<()> {
        if self.args.first().is_none_or(String::is_empty) {
            return Err(NucleusError::ConfigError("process.args is empty".into()));
        }
        if !self.cwd.starts_with('/') {
            return Err(NucleusError::ConfigError(format!(
                "process.cwd {:?} is not absolute",
                self.cwd
            )));
        }
        Ok(())
    }
}

/// Lexically clean a container path into one relative to the rootfs. `..`
/// stops at the root, as it would for a process inside the container.
pub fn relative_destination(path: &str) -> Result<PathBuf> {
    if path.is_empty() || path.contains('\0') {
        return Err(NucleusError::ConfigError(format!(
            "invalid container path {path:?}"
        )));
    }
    let mut clean = PathBuf::new();
    for component in Path::new(path).components() {
        match component {
            Component::Normal(name) => clean.push(name),
            Component::ParentDir => {
                clean.pop();
            }
            _ => (),
        }
    }
    Ok(clean)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    pub(crate) fn minimal() -> Value {
        serde_json::json!({
            "ociVersion": "1.2.1",
            "root": {"path": "rootfs"},
            "process": {"args": ["sh"], "cwd": "/", "user": {"uid": 0, "gid": 0}},
            "linux": {"namespaces": [{"type": "mount"}, {"type": "pid"}]}
        })
    }

    fn check(value: Value) -> Result<()> {
        serde_json::from_value::<Spec>(value)?.validate()
    }

    #[test]
    fn engine_config_parses_with_optional_fields_absent() {
        check(minimal()).unwrap();
        let mut cfg = minimal();
        cfg["process"]["user"]["additionalGids"] = serde_json::json!([4, 10]);
        cfg["somethingNew"] = Value::Bool(true);
        let spec: Spec = serde_json::from_value(cfg).unwrap();
        spec.validate().unwrap();
        assert_eq!(spec.process().unwrap().user.additional_gids, [4, 10]);
    }

    #[test]
    fn settings_of_namespaces_the_container_lacks_are_refused() {
        for (key, value, kind) in [
            (
                "timeOffsets",
                serde_json::json!({"boottime": {"secs": 5}}),
                "time",
            ),
            ("netDevices", serde_json::json!({"eth9": {}}), "network"),
        ] {
            let mut cfg = minimal();
            cfg["linux"][key] = value;
            assert!(check(cfg.clone()).unwrap_err().to_string().contains(kind));
            let namespaces = cfg["linux"]["namespaces"].as_array_mut().unwrap();
            namespaces.push(serde_json::json!({"type": kind}));
            check(cfg).unwrap();
        }
        let mut cfg = minimal();
        cfg["linux"]["namespaces"] = serde_json::json!([{"type": "mount"}, {"type": "time"}]);
        cfg["linux"]["timeOffsets"] = serde_json::json!({"realtime": {"secs": 5}});
        assert!(check(cfg).is_err());
    }

    #[test]
    fn limits_without_an_implementation_are_refused() {
        for resources in [
            serde_json::json!({"memory": {"swappiness": 10}}),
            serde_json::json!({"memory": {"disableOOMKiller": true}}),
            serde_json::json!({"cpu": {"realtimeRuntime": 1000}}),
            serde_json::json!({"network": {"classID": 7}}),
        ] {
            let mut cfg = minimal();
            cfg["linux"]["resources"] = resources.clone();
            assert!(check(cfg).is_err(), "{resources}");
        }
        let mut cfg = minimal();
        cfg["linux"]["resources"] = serde_json::json!({
            "memory": {"disableOOMKiller": false}, "cpu": {"realtimeRuntime": 0}});
        check(cfg).unwrap();
    }

    #[test]
    fn mount_namespace_is_mandatory_and_namespaces_are_unique() {
        let mut cfg = minimal();
        cfg["linux"]["namespaces"] = serde_json::json!([{"type": "pid"}]);
        assert!(check(cfg.clone()).is_err());
        cfg["linux"]["namespaces"] = serde_json::json!([{"type": "mount"}, {"type": "mount"}]);
        assert!(check(cfg.clone()).is_err());
        cfg["linux"]["namespaces"] =
            serde_json::json!([{"type": "mount", "path": "/proc/1/ns/mnt"}]);
        assert!(check(cfg).is_err());
    }

    #[test]
    fn destinations_cannot_climb_out_of_the_rootfs() {
        for (input, expected) in [
            ("/proc", "proc"),
            ("/../../etc/passwd", "etc/passwd"),
            ("/a/./b/../c", "a/c"),
            ("/", ""),
        ] {
            assert_eq!(relative_destination(input).unwrap(), Path::new(expected));
        }
        assert!(relative_destination("").is_err());
    }
}
