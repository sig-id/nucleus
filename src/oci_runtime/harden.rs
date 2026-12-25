//! Opt-in hardening of an engine's containers.
//!
//! The engine's `config.json` still decides what a container gets. Hardening
//! only takes away from that, in the way `nucleus run` confines workloads: no
//! capabilities, no privilege gain, Nucleus' syscall allowlist on top of the
//! engine's profile, and Landlock rules under which a path can be written or
//! executed but not both.
//!
//! `nucleus run` knows its root filesystem. An image can keep its programs
//! anywhere, so here the paths follow from the container: read-only mounts and
//! the image's own directories can be executed; writable mounts and the usual
//! places for state can be written. The latter are `noexec` mounts as well, see
//! [`super::mounts::seal`]: Landlock does not cover the loader mapping a file.

use super::mount_table::{Entry, MountTable};
use super::mounts;
use super::spec::{unsupported, Capabilities, Process, Spec};
use crate::error::{NucleusError, Result};
use crate::security::{landlock_abi, NativeSeccomp};
use landlock::{
    Access, AccessFs, BitFlags, CompatLevel, Compatible, PathBeneath, Ruleset, RulesetAttr,
    RulesetCreatedAttr, RulesetStatus, Scope, ABI,
};
use nix::sys::stat::fstat;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

const HARDENED: &str = "dev.nucleus.hardened";
const ALLOW_JIT: &str = "dev.nucleus.hardened.allow-jit";

/// Before this ABI (Linux 6.2) Landlock cannot refuse to truncate a file.
const MIN_ABI: i32 = 3;
/// The first ABI (Linux 6.12) that confines signals and abstract sockets.
const SCOPE_ABI: i32 = 6;

/// Directories of an image that hold state and get write instead of execute.
pub const STATE_DIRS: &[&str] = &[
    "dev", "home", "media", "mnt", "root", "run", "srv", "tmp", "var",
];

/// What engines hide unless told otherwise, for example by
/// `--security-opt systempaths=unconfined`.
const MASKED_PATHS: &[&str] = &[
    "/proc/acpi",
    "/proc/asound",
    "/proc/interrupts",
    "/proc/kcore",
    "/proc/keys",
    "/proc/latency_stats",
    "/proc/sched_debug",
    "/proc/scsi",
    "/proc/timer_list",
    "/proc/timer_stats",
    "/sys/devices/virtual/powercap",
    "/sys/firmware",
];
const READONLY_PATHS: &[&str] = &[
    "/proc/bus",
    "/proc/fs",
    "/proc/irq",
    "/proc/sys",
    "/proc/sysrq-trigger",
];

/// Saved with the container, so `exec` confines its processes alike.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct Hardening {
    allow_jit: bool,
    /// Ways to reach host processes that a shared namespace leaves open. With
    /// namespaces of its own the container needs no scope, and `docker exec`
    /// could not signal init across one.
    scope_signals: bool,
    scope_sockets: bool,
    /// The engine did not ask for `no_new_privs`, so its filter goes first.
    pub filter_first: bool,
}

impl Hardening {
    /// `forced` is the runtime's own `--hardened`, which no container can undo.
    pub fn requested(forced: bool, annotations: &HashMap<String, String>) -> Result<Option<Self>> {
        for name in annotations.keys().filter(|n| n.starts_with(HARDENED)) {
            if name != HARDENED && name != ALLOW_JIT {
                return Err(unsupported(format!("annotation {name:?}")));
            }
        }
        let flag = |name: &str| match annotations.get(name).map(String::as_str) {
            None => Ok(None),
            Some("true") => Ok(Some(true)),
            Some("false") => Ok(Some(false)),
            Some(other) => Err(NucleusError::ConfigError(format!(
                "annotation {name} is {other:?}, expected \"true\" or \"false\""
            ))),
        };
        let wanted = flag(HARDENED)?;
        let allow_jit = flag(ALLOW_JIT)?.unwrap_or(false);
        if forced && wanted == Some(false) {
            return Err(NucleusError::ConfigError(format!(
                "annotation {HARDENED}=false contradicts the runtime's --hardened"
            )));
        }
        Ok((forced || wanted == Some(true)).then_some(Self {
            allow_jit,
            ..Self::default()
        }))
    }

    pub fn restrict_process(process: &mut Process) {
        process.capabilities = Some(Capabilities::default());
        process.no_new_privileges = true;
    }

    /// Take from the container what hardening does not allow, before anything
    /// is created from its configuration.
    pub fn restrict(mut self, spec: &mut Spec) -> Result<()> {
        self.scope_signals = !mounts::isolated(spec, "pid");
        self.scope_sockets = !mounts::isolated(spec, "network");
        self.check_host()?;
        let resources = spec.linux.resources.as_ref();
        let all_devices = resources.is_some_and(|r| {
            r.devices.iter().any(|rule| {
                rule.allow
                    && rule.major.is_none_or(|major| major < 0)
                    && (rule.access.is_empty() || rule.access.contains(['r', 'w']))
            })
        });
        if all_devices {
            return Err(NucleusError::ConfigError(
                "a hardened container cannot have access to all devices (--privileged)".into(),
            ));
        }
        if let Some(process) = &mut spec.process {
            self.filter_first = !process.no_new_privileges;
            Self::restrict_process(process);
        }
        let add = |paths: &mut Vec<String>, wanted: &[&str]| {
            for path in wanted {
                if !paths.iter().any(|p| p == path) {
                    paths.push((*path).into());
                }
            }
        };
        add(&mut spec.linux.masked_paths, MASKED_PATHS);
        add(&mut spec.linux.readonly_paths, READONLY_PATHS);
        spec.hardening = Some(self);
        Ok(())
    }

    fn check_host(self) -> Result<()> {
        let abi = landlock_abi()?;
        let needed = if self.scopes().is_empty() {
            MIN_ABI
        } else {
            SCOPE_ABI
        };
        if abi < needed {
            return Err(NucleusError::LandlockError(format!(
                "hardening this container needs Landlock ABI {needed}, the kernel has {abi}"
            )));
        }
        Ok(())
    }

    fn scopes(self) -> BitFlags<Scope> {
        let mut scopes = BitFlags::empty();
        if self.scope_signals {
            scopes |= Scope::Signal;
        }
        if self.scope_sockets {
            scopes |= Scope::AbstractUnixSocket;
        }
        scopes
    }

    /// Compiled ahead, as setup may no longer allocate freely when it is used.
    pub fn filter(self) -> Result<NativeSeccomp> {
        NativeSeccomp::for_engine(self.allow_jit)
    }

    /// Apply the Landlock rules to this process, inside the container's root.
    /// For `exec` the container has been running, and moving things around.
    pub fn confine_files(self, table: &MountTable) -> Result<()> {
        let fail = |e: &dyn std::fmt::Display| NucleusError::LandlockError(e.to_string());
        let abi = match landlock_abi()? {
            ..=3 => ABI::V3,
            4 => ABI::V4,
            5 => ABI::V5,
            _ => ABI::V6,
        };
        let scopes = self.scopes();
        let mut ruleset = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(AccessFs::from_all(abi))
            .map_err(|e| fail(&e))?;
        if !scopes.is_empty() {
            ruleset = ruleset.scope(scopes).map_err(|e| fail(&e))?;
        }
        let mut ruleset = ruleset.create().map_err(|e| fail(&e))?;
        let top: Vec<PathBuf> = std::fs::read_dir("/")?
            .map(|entry| Ok(entry?.path()))
            .collect::<Result<_>>()?;
        let mounted: Vec<&Entry> = table.visible().collect();
        for (path, mount, mut access) in grants(&top, &mounted, abi) {
            // What is not there, or not what it was, gets no rule. That leaves
            // it with what the directory above may do.
            let Some(fd) = mounts::open_exact(&path, mount)? else {
                continue;
            };
            if fstat(&fd)?.st_mode & libc::S_IFMT != libc::S_IFDIR {
                access &= AccessFs::from_file(abi);
            }
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, access))
                .map_err(|e| fail(&format!("{path:?}: {e}")))?;
        }
        let status = ruleset.restrict_self().map_err(|e| fail(&e))?;
        if status.ruleset != RulesetStatus::FullyEnforced {
            return Err(fail(&"the kernel did not enforce all rules"));
        }
        Ok(())
    }
}

type Grant = (PathBuf, Option<u64>, BitFlags<AccessFs>);

/// Rules for the entries of the root directory and for mounts, those with the ID
/// of the mount that has to be there.
fn grants(top: &[PathBuf], mounts: &[&Entry], abi: ABI) -> Vec<Grant> {
    let read = AccessFs::ReadFile | AccessFs::ReadDir;
    let run = read | AccessFs::Execute;
    let mut write = AccessFs::from_all(abi);
    write.remove(AccessFs::Execute);
    let kernel = ["/proc", "/sys", "/dev"].map(Path::new);

    // Applies to everything below, so it must not include more than listing.
    let mut grants: Vec<Grant> = vec![("/".into(), None, AccessFs::ReadDir.into())];
    for path in top {
        let access = match path.to_str() {
            Some("/proc" | "/sys") => read,
            Some("/dev") => write,
            // Has its own rule below, and rules add up.
            _ if mounts.iter().any(|m| m.path == *path) => continue,
            _ => run,
        };
        grants.push((path.clone(), None, access));
    }
    for mount in mounts {
        let path = &mount.path;
        if path == Path::new("/") || kernel.iter().any(|k| path.starts_with(k)) {
            continue;
        }
        let access = match (mount.writable, mount.executable) {
            (true, true) => AccessFs::from_all(abi),
            (true, false) => write,
            (false, _) => run,
        };
        grants.push((path.clone(), Some(mount.id), access));
    }
    grants
}

#[cfg(test)]
mod tests {
    use super::*;

    fn annotations(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn spec(change: impl FnOnce(&mut serde_json::Value)) -> Spec {
        let mut value = super::super::spec::tests::minimal();
        change(&mut value);
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn annotations_opt_in_but_never_out() {
        let requested = |forced, pairs: &[_]| Hardening::requested(forced, &annotations(pairs));
        assert!(requested(false, &[]).unwrap().is_none());
        assert!(requested(false, &[(HARDENED, "false")]).unwrap().is_none());
        assert!(requested(false, &[(ALLOW_JIT, "true")]).unwrap().is_none());
        assert!(!requested(true, &[]).unwrap().unwrap().allow_jit);
        let both = [(HARDENED, "true"), (ALLOW_JIT, "true")];
        assert!(requested(false, &both).unwrap().unwrap().allow_jit);
        for bad in [
            (HARDENED, "yes"),
            (HARDENED, "false"),
            ("dev.nucleus.hardened.allow-jitt", "true"),
        ] {
            assert!(requested(true, &[bad]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn everything_the_engine_granted_is_taken_away() {
        if landlock_abi().is_ok_and(|abi| abi < SCOPE_ABI) || landlock_abi().is_err() {
            eprintln!("skipping: no Landlock with scopes here");
            return;
        }
        let mut spec = spec(|v| {
            v["process"]["capabilities"] = serde_json::json!({
                "bounding": ["CAP_SYS_ADMIN"], "effective": ["CAP_SYS_ADMIN"],
                "permitted": ["CAP_SYS_ADMIN"], "ambient": ["CAP_SYS_ADMIN"]});
            v["linux"]["maskedPaths"] = serde_json::json!(["/proc/kcore", "/mine"]);
        });
        Hardening::default().restrict(&mut spec).unwrap();
        let process = spec.process().unwrap();
        let caps = process.capabilities.as_ref().unwrap();
        for set in [
            &caps.bounding,
            &caps.effective,
            &caps.permitted,
            &caps.inheritable,
            &caps.ambient,
        ] {
            assert!(set.is_empty());
        }
        assert!(process.no_new_privileges);
        let masked = &spec.linux.masked_paths;
        assert_eq!(masked.iter().filter(|p| *p == "/proc/kcore").count(), 1);
        assert!(masked.iter().any(|p| p == "/mine") && masked.iter().any(|p| p == "/sys/firmware"));
        // The engine's filter keeps its place, though no_new_privs is now set.
        assert!(spec.hardening.unwrap().filter_first);
    }

    #[test]
    fn access_to_all_devices_is_refused() {
        if landlock_abi().is_err() {
            return;
        }
        let with = |devices: serde_json::Value| {
            let mut spec = spec(|v| {
                v["linux"]["namespaces"] = serde_json::json!(
                    [{"type": "mount"}, {"type": "pid"}, {"type": "network"}]);
                v["linux"]["resources"] = serde_json::json!({"devices": devices});
            });
            Hardening::default().restrict(&mut spec)
        };
        for all in [
            serde_json::json!([{"allow": true, "access": "rwm"}]),
            serde_json::json!([{"allow": true, "type": "b", "major": -1, "access": "r"}]),
        ] {
            let message = with(all).unwrap_err().to_string();
            assert!(message.contains("all devices"), "{message}");
        }
        // Docker's defaults: create any node, use only some.
        with(serde_json::json!([
            {"allow": false, "access": "rwm"},
            {"allow": true, "type": "c", "access": "m"},
            {"allow": true, "type": "c", "major": 1, "minor": 3, "access": "rwm"}]))
        .unwrap();
    }

    #[test]
    fn rules_follow_the_mounts_that_are_there() {
        let top: Vec<PathBuf> = ["/usr", "/tmp", "/app", "/data", "/proc", "/dev", "/x.sh"]
            .map(PathBuf::from)
            .into();
        let table = MountTable::parse(
            b"1 0 0:1 / / rw - o o rw
2 1 0:1 / /tmp rw,noexec - o o rw
3 1 0:2 / /data rw,noexec - o o rw
4 1 0:3 / /usr/state rw,noexec - o o rw
5 1 0:3 / /var/lib/tool ro - o o rw
6 1 0:4 / /jit rw - o o rw
7 1 0:5 / /proc rw,noexec - proc proc rw
8 7 0:5 / /proc/sys ro - proc proc rw
",
        )
        .unwrap();
        let mounted: Vec<&Entry> = table.visible().collect();
        let grants = grants(&top, &mounted, ABI::V6);
        let of = |path: &str| {
            let mut found = grants.iter().filter(|(p, ..)| p == Path::new(path));
            let (_, mount, access) = found.next().unwrap_or_else(|| panic!("{path}"));
            assert!(found.next().is_none(), "{path} has two rules");
            (
                *mount,
                access.contains(AccessFs::WriteFile),
                access.contains(AccessFs::Execute),
            )
        };
        for (path, wanted) in [
            ("/", (None, false, false)),
            ("/usr", (None, false, true)),
            ("/app", (None, false, true)),
            ("/x.sh", (None, false, true)),
            ("/tmp", (Some(2), true, false)),
            ("/dev", (None, true, false)),
            ("/data", (Some(3), true, false)),
            ("/usr/state", (Some(4), true, false)),
            ("/var/lib/tool", (Some(5), false, true)),
            ("/proc", (None, false, false)),
            ("/jit", (Some(6), true, true)),
        ] {
            assert_eq!(of(path), wanted, "{path}");
        }
        assert!(!grants.iter().any(|(p, ..)| p == Path::new("/proc/sys")));
    }

    #[test]
    fn scopes_cover_namespaces_of_the_host_however_they_are_named() {
        if landlock_abi().map_or(true, |abi| abi < SCOPE_ABI) {
            return;
        }
        let scopes = |namespaces: serde_json::Value| {
            let mut spec = spec(|v| v["linux"]["namespaces"] = namespaces);
            Hardening::default().restrict(&mut spec).unwrap();
            spec.hardening.unwrap().scopes()
        };
        let own = serde_json::json!([{"type": "pid"}, {"type": "network"}]);
        assert!(scopes(own).is_empty());
        let both = Scope::Signal | Scope::AbstractUnixSocket;
        assert_eq!(scopes(serde_json::json!([{"type": "mount"}])), both);
        let joined = serde_json::json!([
            {"type": "pid", "path": "/proc/self/ns/pid"},
            {"type": "network", "path": "/proc/self/ns/net"}]);
        assert_eq!(scopes(joined), both);
    }
}
