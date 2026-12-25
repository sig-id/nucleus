//! Where and how the kernel runs a process: CPU affinity, scheduler, I/O
//! priority, NUMA memory policy, execution domain and Intel RDT classes.

use super::spec::{unsupported, IntelRdt, IoPriority, MemoryPolicy, Personality, Scheduler};
use crate::error::{NucleusError, Result};
use nix::errno::Errno;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

const RESCTRL: &str = "/sys/fs/resctrl";

fn config(message: impl Into<String>) -> NucleusError {
    NucleusError::ConfigError(message.into())
}

fn os(what: &str, e: Errno) -> NucleusError {
    NucleusError::ExecError(format!("{what}: {e}"))
}

/// Kernel list syntax, `0-3,7`, as used for CPUs and NUMA nodes.
pub fn parse_list(list: &str, limit: usize) -> Result<Vec<usize>> {
    let invalid = || config(format!("invalid CPU or node list {list:?}"));
    let mut out = Vec::new();
    for part in list.split(',') {
        let (first, last) = part.split_once('-').unwrap_or((part, part));
        let first: usize = first.trim().parse().map_err(|_| invalid())?;
        let last: usize = last.trim().parse().map_err(|_| invalid())?;
        if first > last || last >= limit {
            return Err(invalid());
        }
        out.extend(first..=last);
    }
    Ok(out)
}

/// Restrict `pid` to a CPU list. An empty list changes nothing.
pub fn set_affinity(pid: i32, cpus: &str) -> Result<()> {
    if cpus.is_empty() {
        return Ok(());
    }
    // SAFETY: zero is an empty cpu_set_t.
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    for cpu in parse_list(cpus, libc::CPU_SETSIZE as usize)? {
        // SAFETY: parse_list bounds the index by the size of the set.
        unsafe { libc::CPU_SET(cpu, &mut set) };
    }
    // SAFETY: the set is live and its size is passed along.
    Errno::result(unsafe { libc::sched_setaffinity(pid, std::mem::size_of_val(&set), &set) })
        .map(drop)
        .map_err(|e| os(&format!("CPU affinity {cpus:?}"), e))
}

/// The kernel's first version of the structure; later fields are clamps.
#[repr(C)]
struct SchedAttr {
    size: u32,
    policy: u32,
    flags: u64,
    nice: i32,
    priority: u32,
    runtime: u64,
    deadline: u64,
    period: u64,
}

pub fn set_scheduler(scheduler: &Scheduler) -> Result<()> {
    let policy = match scheduler.policy.as_str() {
        "SCHED_OTHER" => 0,
        "SCHED_FIFO" => 1,
        "SCHED_RR" => 2,
        "SCHED_BATCH" => 3,
        "SCHED_ISO" => 4,
        "SCHED_IDLE" => 5,
        "SCHED_DEADLINE" => 6,
        policy => return Err(unsupported(format!("scheduler policy {policy:?}"))),
    };
    let mut flags = 0;
    for flag in &scheduler.flags {
        flags |= match flag.as_str() {
            "SCHED_FLAG_RESET_ON_FORK" => 0x01,
            "SCHED_FLAG_RECLAIM" => 0x02,
            "SCHED_FLAG_DL_OVERRUN" => 0x04,
            "SCHED_FLAG_KEEP_POLICY" => 0x08,
            "SCHED_FLAG_KEEP_PARAMS" => 0x10,
            // The clamps these announce have no field in the runtime spec.
            flag => return Err(unsupported(format!("scheduler flag {flag:?}"))),
        };
    }
    let attr = SchedAttr {
        size: std::mem::size_of::<SchedAttr>() as u32,
        policy,
        flags,
        nice: scheduler.nice,
        priority: u32::try_from(scheduler.priority)
            .map_err(|_| config("negative scheduler priority"))?,
        runtime: scheduler.runtime,
        deadline: scheduler.deadline,
        period: scheduler.period,
    };
    // SAFETY: attr is live and states its own size.
    Errno::result(unsafe { libc::syscall(libc::SYS_sched_setattr, 0, &attr, 0) })
        .map(drop)
        .map_err(|e| os(&format!("scheduler {}", scheduler.policy), e))
}

pub fn set_io_priority(priority: &IoPriority) -> Result<()> {
    let class = match priority.class.as_str() {
        "IOPRIO_CLASS_RT" => 1,
        "IOPRIO_CLASS_BE" => 2,
        "IOPRIO_CLASS_IDLE" => 3,
        class => return Err(unsupported(format!("I/O priority class {class:?}"))),
    };
    if !(0..=7).contains(&priority.priority) {
        return Err(config(format!(
            "I/O priority {} is not within 0..=7",
            priority.priority
        )));
    }
    let value = class << 13 | priority.priority;
    const IOPRIO_WHO_PROCESS: i32 = 1;
    // SAFETY: integer arguments only.
    Errno::result(unsafe { libc::syscall(libc::SYS_ioprio_set, IOPRIO_WHO_PROCESS, 0, value) })
        .map(drop)
        .map_err(|e| os("I/O priority", e))
}

pub fn set_memory_policy(policy: &MemoryPolicy) -> Result<()> {
    let mut mode = match policy.mode.as_str() {
        "MPOL_DEFAULT" => 0,
        "MPOL_PREFERRED" => 1,
        "MPOL_BIND" => 2,
        "MPOL_INTERLEAVE" => 3,
        "MPOL_LOCAL" => 4,
        "MPOL_PREFERRED_MANY" => 5,
        "MPOL_WEIGHTED_INTERLEAVE" => 6,
        mode => return Err(unsupported(format!("memory policy {mode:?}"))),
    };
    for flag in &policy.flags {
        mode |= match flag.as_str() {
            "MPOL_F_NUMA_BALANCING" => 1 << 13,
            "MPOL_F_RELATIVE_NODES" => 1 << 14,
            "MPOL_F_STATIC_NODES" => 1 << 15,
            flag => return Err(unsupported(format!("memory policy flag {flag:?}"))),
        };
    }
    const WORD: usize = usize::BITS as usize;
    let mut mask = [0usize; 1024 / WORD];
    if !policy.nodes.is_empty() {
        for node in parse_list(&policy.nodes, 1024)? {
            mask[node / WORD] |= 1 << (node % WORD);
        }
    }
    // The kernel reads one bit less than it is told.
    let (pointer, bits) = if policy.nodes.is_empty() {
        (std::ptr::null(), 0)
    } else {
        (mask.as_ptr(), 1024 + 1)
    };
    // SAFETY: the pointer is null or covers 1024 bits, all the kernel reads.
    Errno::result(unsafe { libc::syscall(libc::SYS_set_mempolicy, mode, pointer, bits) })
        .map(drop)
        .map_err(|e| os(&format!("memory policy {}", policy.mode), e))
}

pub fn set_personality(personality: &Personality) -> Result<()> {
    if !personality.flags.is_empty() {
        return Err(unsupported("personality flags"));
    }
    let domain = match personality.domain.as_str() {
        "LINUX" => 0,
        "LINUX32" => 8,
        domain => return Err(unsupported(format!("personality {domain:?}"))),
    };
    // SAFETY: integer argument only.
    Errno::result(unsafe { libc::personality(domain) })
        .map(drop)
        .map_err(|e| os("personality", e))
}

/// A resctrl class of service, holding cache and memory bandwidth limits.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RdtClass {
    dir: PathBuf,
    /// Classes named in the configuration belong to the administrator.
    owned: bool,
    /// Monitoring group of this container in a class shared with others.
    monitor: Option<PathBuf>,
}

impl RdtClass {
    pub fn create(rdt: &IntelRdt, id: &str, pid: i32) -> Result<Self> {
        Self::create_in(Path::new(RESCTRL), rdt, id, pid)
    }

    fn create_in(root: &Path, rdt: &IntelRdt, id: &str, pid: i32) -> Result<Self> {
        let fail = |what: &Path, e: std::io::Error| {
            NucleusError::CgroupError(format!("Intel RDT {what:?}: {e}"))
        };
        if !root.join("schemata").exists() {
            return Err(config(format!(
                "Intel RDT requested but resctrl is not mounted at {root:?}"
            )));
        }
        let name = if rdt.clos_id.is_empty() {
            id
        } else {
            &rdt.clos_id
        };
        // "/" is the default class. Anything else names one directory in it.
        if name != "/" && (name.contains('/') || name == "." || name == "..") {
            return Err(config(format!("invalid intelRdt.closID {name:?}")));
        }
        let dir = root.join(name.trim_start_matches('/'));
        let schemata: Vec<&str> = [&rdt.l3_cache_schema, &rdt.mem_bw_schema]
            .into_iter()
            .chain(&rdt.schemata)
            .flat_map(|s| s.lines())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        // A new class has no limits, so a name alone has to exist already.
        if schemata.is_empty() && !rdt.clos_id.is_empty() && !dir.is_dir() {
            return Err(config(format!(
                "intelRdt.closID {name:?} does not exist and has no schema"
            )));
        }
        let created = match fs::create_dir(&dir) {
            Ok(()) => true,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => false,
            Err(e) => return Err(fail(&dir, e)),
        };
        let mut class = Self {
            dir,
            // One with a name of its own may gain other users.
            owned: created && rdt.clos_id.is_empty(),
            monitor: None,
        };
        let apply = |class: &mut Self| -> Result<()> {
            let file = class.dir.join("schemata");
            for line in schemata {
                // One write per line: the kernel applies each on its own.
                fs::write(&file, format!("{line}\n")).map_err(|e| {
                    let reason = fs::read_to_string(root.join("info/last_cmd_status"));
                    let reason = reason.unwrap_or_default();
                    fail(
                        &file,
                        std::io::Error::new(e.kind(), format!("{line:?}: {e} {reason}")),
                    )
                })?;
            }
            if rdt.enable_monitoring {
                let group = class.dir.join("mon_groups").join(id);
                fs::create_dir(&group).map_err(|e| fail(&group, e))?;
                class.monitor = Some(group);
            }
            class.add(pid)
        };
        match apply(&mut class) {
            Ok(()) => Ok(class),
            Err(e) => {
                class.owned = created;
                class.remove();
                Err(e)
            }
        }
    }

    /// Put a process into the class. Its later children follow by themselves.
    pub fn add(&self, pid: i32) -> Result<()> {
        for group in [Some(&self.dir), self.monitor.as_ref()]
            .into_iter()
            .flatten()
        {
            let tasks = group.join("tasks");
            fs::write(&tasks, pid.to_string())
                .map_err(|e| NucleusError::CgroupError(format!("Intel RDT {tasks:?}: {e}")))?;
        }
        Ok(())
    }

    pub fn remove(&self) {
        let owned = self.owned.then_some(&self.dir);
        for dir in self.monitor.iter().chain(owned) {
            match fs::remove_dir(dir) {
                Err(e) if e.kind() != ErrorKind::NotFound => {
                    super::warn(&format!("cannot remove Intel RDT group {dir:?}: {e}"));
                }
                _ => (),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_expand_and_reject_nonsense() {
        assert_eq!(parse_list("0-2,7", 8).unwrap(), [0, 1, 2, 7]);
        for bad in ["", "3-1", "8", "a", "1,,2", "-1"] {
            assert!(parse_list(bad, 8).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn affinity_narrows_and_an_empty_list_keeps_it() {
        // On a thread of its own, whose affinity ends with it.
        std::thread::spawn(|| {
            let allowed = || {
                let status = fs::read_to_string("/proc/thread-self/status").unwrap();
                let line = status.lines().find(|l| l.starts_with("Cpus_allowed_list"));
                line.unwrap().split_whitespace().nth(1).unwrap().to_string()
            };
            let own = allowed();
            let first = own.split(['-', ',']).next().unwrap();
            for cpus in [first, ""] {
                set_affinity(0, cpus).unwrap();
                assert_eq!(allowed(), first);
            }
        })
        .join()
        .unwrap();
    }

    #[test]
    fn unknown_settings_are_refused() {
        assert!(set_scheduler(&Scheduler::default()).is_err());
        assert!(set_io_priority(&IoPriority::default()).is_err());
        let idle = |priority| IoPriority {
            class: "IOPRIO_CLASS_IDLE".into(),
            priority,
        };
        assert!(set_io_priority(&idle(8)).is_err());
        assert!(set_memory_policy(&MemoryPolicy::default()).is_err());
        assert!(set_personality(&Personality::default()).is_err());
    }

    #[test]
    fn rdt_classes_are_created_filled_and_removed_only_if_ours() {
        let root = tempfile::tempdir().unwrap();
        let rdt = |clos: &str| IntelRdt {
            clos_id: clos.into(),
            l3_cache_schema: "L3:0=f".into(),
            ..Default::default()
        };
        assert!(RdtClass::create_in(root.path(), &rdt(""), "c1", 1).is_err());
        fs::write(root.path().join("schemata"), "").unwrap();
        assert!(RdtClass::create_in(root.path(), &rdt("../x"), "c1", 1).is_err());

        let class = RdtClass::create_in(root.path(), &rdt(""), "c1", 42).unwrap();
        assert!(class.owned);
        let read = |file: &str| fs::read_to_string(root.path().join("c1").join(file)).unwrap();
        assert_eq!(read("schemata"), "L3:0=f\n");
        assert_eq!(read("tasks"), "42");
        // Unlike here, resctrl removes a class together with its files.
        let shared = RdtClass::create_in(root.path(), &rdt("c1"), "c2", 43).unwrap();
        shared.remove();
        assert!(root.path().join("c1").is_dir());
        class.add(44).unwrap();
        assert_eq!(read("tasks"), "44");

        // A name without limits has to exist; with limits it outlives us.
        let mut named = rdt("batch");
        named.l3_cache_schema.clear();
        assert!(RdtClass::create_in(root.path(), &named, "c3", 1).is_err());
        assert!(!root.path().join("batch").exists());
        let batch = RdtClass::create_in(root.path(), &rdt("batch"), "c3", 1).unwrap();
        assert!(!batch.owned);
        RdtClass::create_in(root.path(), &named, "c4", 1).unwrap();
    }
}
