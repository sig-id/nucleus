//! Compiles an engine-supplied OCI seccomp profile to classic BPF.
//!
//! The hardened modes use [`crate::security::SeccompManager`], which accepts
//! allowlists only and merges Nucleus' own argument filters into them. Here
//! the profile is the caller's policy and is applied as written: each rule has
//! its own action and errno, and argument predicates work on any syscall.

use super::spec::{unsupported, Seccomp, SeccompArg, SeccompRule};
use crate::error::{NucleusError, Result};
use crate::security::syscall_name_to_number;
use seccompiler::sock_filter;
use std::collections::BTreeMap;
use std::os::fd::{FromRawFd, OwnedFd};

const LD_ABS: u16 = 0x20;
const JA: u16 = 0x05;
const JEQ: u16 = 0x15;
const JGT: u16 = 0x25;
const JGE: u16 = 0x35;
const AND: u16 = 0x54;
const RET: u16 = 0x06;

/// One syscall numbering the kernel accepts, and how to match its arguments.
#[derive(Clone, Copy)]
struct Abi {
    name: &'static str,
    audit: u32,
    number: fn(&str) -> Option<i64>,
    /// Arguments have 64 bits. In 32-bit ABIs only the low word carries one.
    wide: bool,
    /// Has `socketcall` and `ipc`, which bundle other syscalls.
    bundles: bool,
}

const fn native(name: &'static str, audit: u32) -> Abi {
    Abi {
        name,
        audit,
        number: syscall_name_to_number,
        wide: true,
        bundles: false,
    }
}

#[cfg(target_arch = "x86_64")]
const NATIVE: Abi = native("SCMP_ARCH_X86_64", 0xc000_003e);
#[cfg(target_arch = "aarch64")]
const NATIVE: Abi = native("SCMP_ARCH_AARCH64", 0xc000_00b7);
#[cfg(target_arch = "riscv64")]
const NATIVE: Abi = native("SCMP_ARCH_RISCV64", 0xc000_00f3);

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", test))]
fn lookup(table: &[(&str, u32)], name: &str) -> Option<i64> {
    let entry = table.iter().find(|(known, _)| *known == name);
    entry.map(|(_, number)| i64::from(*number))
}

#[cfg(any(target_arch = "x86_64", test))]
const I386: Abi = Abi {
    name: "SCMP_ARCH_X86",
    audit: 0x4000_0003,
    number: |name| lookup(super::compat_syscalls::I386, name),
    wide: false,
    bundles: true,
};
#[cfg(any(target_arch = "aarch64", test))]
const ARM: Abi = Abi {
    name: "SCMP_ARCH_ARM",
    audit: 0x4000_0028,
    number: |name| lookup(super::compat_syscalls::ARM, name),
    wide: false,
    // The EABI has neither.
    bundles: false,
};

/// ABIs besides the native one that this kernel may run. x32 is left out: it
/// shares x86_64's numbers up to a bit, and is refused below.
#[cfg(target_arch = "x86_64")]
const COMPAT: &[Abi] = &[I386];
#[cfg(target_arch = "aarch64")]
const COMPAT: &[Abi] = &[ARM];
#[cfg(target_arch = "riscv64")]
const COMPAT: &[Abi] = &[];

/// ARM's private calls, far above the table. They say nothing about how new a
/// profile is.
const PRIVATE_CALLS: i64 = 0xf0000;

/// `(bundling syscall, bits of its first argument naming the call, calls)`.
type Bundle = (&'static str, u64, &'static [(&'static str, u64)]);

const BUNDLES: &[Bundle] = &[
    (
        "socketcall",
        u32::MAX as u64,
        &[
            ("socket", 1),
            ("bind", 2),
            ("connect", 3),
            ("listen", 4),
            ("accept", 5),
            ("getsockname", 6),
            ("getpeername", 7),
            ("socketpair", 8),
            ("send", 9),
            ("recv", 10),
            ("sendto", 11),
            ("recvfrom", 12),
            ("shutdown", 13),
            ("setsockopt", 14),
            ("getsockopt", 15),
            ("sendmsg", 16),
            ("recvmsg", 17),
            ("accept4", 18),
            ("recvmmsg", 19),
            ("sendmmsg", 20),
        ],
    ),
    // The upper half of ipc's first argument is a version.
    (
        "ipc",
        0xffff,
        &[
            ("semop", 1),
            ("semget", 2),
            ("semctl", 3),
            ("semtimedop", 4),
            ("msgsnd", 11),
            ("msgrcv", 12),
            ("msgget", 13),
            ("msgctl", 14),
            ("shmat", 21),
            ("shmdt", 22),
            ("shmget", 23),
            ("shmctl", 24),
        ],
    ),
];

const KNOWN_FLAGS: &[(&str, libc::c_ulong)] = &[
    // Single-threaded callers gain nothing from TSYNC; accept and drop it.
    ("SECCOMP_FILTER_FLAG_TSYNC", 0),
    ("SECCOMP_FILTER_FLAG_LOG", 2),
    ("SECCOMP_FILTER_FLAG_SPEC_ALLOW", 4),
    ("SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV", 32),
];

pub const ACTIONS: &[&str] = &[
    "SCMP_ACT_ALLOW",
    "SCMP_ACT_ERRNO",
    "SCMP_ACT_KILL",
    "SCMP_ACT_KILL_PROCESS",
    "SCMP_ACT_KILL_THREAD",
    "SCMP_ACT_LOG",
    "SCMP_ACT_NOTIFY",
    "SCMP_ACT_TRACE",
    "SCMP_ACT_TRAP",
];

pub const OPERATORS: &[&str] = &[
    "SCMP_CMP_EQ",
    "SCMP_CMP_GE",
    "SCMP_CMP_GT",
    "SCMP_CMP_LE",
    "SCMP_CMP_LT",
    "SCMP_CMP_MASKED_EQ",
    "SCMP_CMP_NE",
];

pub fn architectures() -> impl Iterator<Item = &'static str> {
    [NATIVE].iter().chain(COMPAT).map(|abi| abi.name)
}

pub fn known_flags() -> impl Iterator<Item = &'static str> {
    KNOWN_FLAGS.iter().map(|(name, _)| *name)
}

#[derive(Debug)]
pub struct Filter {
    program: Vec<sock_filter>,
    flags: libc::c_ulong,
    notifies: bool,
}

fn action(name: &str, errno: Option<u32>) -> Result<u32> {
    let data = errno.unwrap_or(libc::EPERM as u32) & 0xffff;
    Ok(match name {
        "SCMP_ACT_ALLOW" => libc::SECCOMP_RET_ALLOW,
        "SCMP_ACT_ERRNO" => libc::SECCOMP_RET_ERRNO | data,
        "SCMP_ACT_KILL" | "SCMP_ACT_KILL_THREAD" => libc::SECCOMP_RET_KILL_THREAD,
        "SCMP_ACT_KILL_PROCESS" => libc::SECCOMP_RET_KILL_PROCESS,
        "SCMP_ACT_LOG" => libc::SECCOMP_RET_LOG,
        "SCMP_ACT_NOTIFY" => libc::SECCOMP_RET_USER_NOTIF,
        "SCMP_ACT_TRACE" => libc::SECCOMP_RET_TRACE | data,
        "SCMP_ACT_TRAP" => libc::SECCOMP_RET_TRAP,
        _ => return Err(unsupported(format!("seccomp action {name:?}"))),
    })
}

fn insn(code: u16, k: u32, jt: u8, jf: u8) -> sock_filter {
    sock_filter { code, jt, jf, k }
}

/// Append a predicate. Execution continues after it on a match and jumps by
/// `FAIL` on a mismatch, a placeholder resolved once the rule's length is known.
const FAIL: u8 = u8::MAX;

fn predicate(out: &mut Vec<sock_filter>, arg: &SeccompArg, wide: bool) -> Result<()> {
    if arg.index > 5 {
        return Err(NucleusError::SeccompError(format!(
            "invalid argument index {}",
            arg.index
        )));
    }
    let base = 16 + u32::from(arg.index) * 8;
    let (low_at, high_at) = if cfg!(target_endian = "little") {
        (base, base + 4)
    } else {
        (base + 4, base)
    };
    let (high, low) = ((arg.value >> 32) as u32, arg.value as u32);
    let load = |at| insn(LD_ABS, at, 0, 0);
    if !wide {
        out.push(load(low_at));
        out.extend(match arg.op.as_str() {
            "SCMP_CMP_EQ" => vec![insn(JEQ, low, 0, FAIL)],
            "SCMP_CMP_NE" => vec![insn(JEQ, low, FAIL, 0)],
            "SCMP_CMP_GT" => vec![insn(JGT, low, 0, FAIL)],
            "SCMP_CMP_GE" => vec![insn(JGE, low, 0, FAIL)],
            "SCMP_CMP_LT" => vec![insn(JGE, low, FAIL, 0)],
            "SCMP_CMP_LE" => vec![insn(JGT, low, FAIL, 0)],
            "SCMP_CMP_MASKED_EQ" => vec![
                insn(AND, low, 0, 0),
                insn(JEQ, arg.value_two as u32, 0, FAIL),
            ],
            op => return Err(unsupported(format!("seccomp operator {op:?}"))),
        });
        return Ok(());
    }
    match arg.op.as_str() {
        "SCMP_CMP_EQ" => out.extend([
            load(high_at),
            insn(JEQ, high, 0, FAIL),
            load(low_at),
            insn(JEQ, low, 0, FAIL),
        ]),
        "SCMP_CMP_NE" => out.extend([
            load(high_at),
            insn(JEQ, high, 0, 2),
            load(low_at),
            insn(JEQ, low, FAIL, 0),
        ]),
        "SCMP_CMP_MASKED_EQ" => {
            // OCI: value is the mask, valueTwo the expected result.
            let (want_high, want_low) = ((arg.value_two >> 32) as u32, arg.value_two as u32);
            out.extend([
                load(high_at),
                insn(AND, high, 0, 0),
                insn(JEQ, want_high, 0, FAIL),
                load(low_at),
                insn(AND, low, 0, 0),
                insn(JEQ, want_low, 0, FAIL),
            ]);
        }
        // Greater: decided by the high word unless both are equal.
        "SCMP_CMP_GT" | "SCMP_CMP_GE" => {
            let code = if arg.op == "SCMP_CMP_GT" { JGT } else { JGE };
            out.extend([
                load(high_at),
                insn(JGT, high, 3, 0),
                insn(JEQ, high, 0, FAIL),
                load(low_at),
                insn(code, low, 0, FAIL),
            ]);
        }
        "SCMP_CMP_LT" | "SCMP_CMP_LE" => {
            let code = if arg.op == "SCMP_CMP_LT" { JGE } else { JGT };
            out.extend([
                load(high_at),
                insn(JGT, high, FAIL, 0),
                insn(JEQ, high, 0, 2),
                load(low_at),
                insn(code, low, FAIL, 0),
            ]);
        }
        op => return Err(unsupported(format!("seccomp operator {op:?}"))),
    }
    Ok(())
}

/// All predicates must hold for `ret`; otherwise fall through to the next rule.
fn rule(args: &[&SeccompArg], ret: u32, wide: bool) -> Result<Vec<sock_filter>> {
    let mut out = Vec::new();
    for arg in args {
        predicate(&mut out, arg, wide)?;
    }
    out.push(insn(RET, ret, 0, 0));
    let end = out.len();
    for (at, ins) in out.iter_mut().enumerate() {
        let distance = u8::try_from(end - at - 1)
            .ok()
            .filter(|d| *d != FAIL)
            .ok_or_else(|| NucleusError::SeccompError("seccomp rule is too long".into()))?;
        if ins.jt == FAIL {
            ins.jt = distance;
        }
        if ins.jf == FAIL {
            ins.jf = distance;
        }
    }
    Ok(out)
}

fn is_permissive(ret: u32) -> bool {
    [libc::SECCOMP_RET_ALLOW, libc::SECCOMP_RET_LOG].contains(&ret)
}

/// Syscalls a denylist names in vain.
fn unknown_denials(profile: &Seccomp) -> Vec<&str> {
    let known = |name: &str| {
        let mut abis = [NATIVE].iter().chain(COMPAT);
        abis.any(|abi| (abi.number)(name).is_some())
    };
    let denials = profile.syscalls.iter().filter(|group| {
        let ret = action(&group.action, group.errno_ret);
        !ret.is_ok_and(is_permissive)
    });
    let names = denials.flat_map(|group| &group.names).map(String::as_str);
    names.filter(|name| !known(name)).collect()
}

/// Tests some argument more than once. libseccomp allows one predicate per
/// argument, so runc then reads every predicate as an alternative, and
/// profiles depend on that reading.
fn repeats_an_argument(group: &SeccompRule) -> bool {
    let mut indices: Vec<u8> = group.args.iter().map(|a| a.index).collect();
    indices.sort_unstable();
    indices.dedup();
    indices.len() < group.args.len()
}

/// Rules that also test another argument, which the alternatives no longer
/// require: `[arg0 == A, arg0 == B, arg1 == C]` matches `arg1 == C` alone.
fn loosened_rules(profile: &Seccomp) -> impl Iterator<Item = &SeccompRule> {
    profile.syscalls.iter().filter(|group| {
        let first = group.args.first().map(|a| a.index);
        repeats_an_argument(group) && group.args.iter().any(|a| Some(a.index) != first)
    })
}

/// The rules of one profile for one ABI, by syscall number.
struct Table {
    abi: Abi,
    conditional: BTreeMap<i64, Vec<sock_filter>>,
    /// Applies whenever no conditional rule for the same syscall matched,
    /// whatever order the profile lists them in.
    unconditional: BTreeMap<i64, u32>,
    newest: i64,
}

impl Table {
    fn new(profile: &Seccomp, abi: Abi) -> Result<Self> {
        let mut table = Self {
            abi,
            conditional: BTreeMap::new(),
            unconditional: BTreeMap::new(),
            newest: 0,
        };
        for group in &profile.syscalls {
            let ret = action(&group.action, group.errno_ret)?;
            for name in &group.names {
                if abi.bundles {
                    table.add_bundled(profile, name, group, ret)?;
                }
                // Profiles list syscalls of every architecture and kernel.
                if let Some(nr) = (abi.number)(name) {
                    if nr < PRIVATE_CALLS {
                        table.newest = table.newest.max(nr);
                    }
                    table.add(nr, group, ret)?;
                }
            }
        }
        Ok(table)
    }

    fn add(&mut self, nr: i64, group: &SeccompRule, ret: u32) -> Result<()> {
        if group.args.is_empty() {
            self.unconditional.entry(nr).or_insert(ret);
            return Ok(());
        }
        let wide = self.abi.wide;
        let body = self.conditional.entry(nr).or_default();
        if !repeats_an_argument(group) {
            body.extend(rule(&group.args.iter().collect::<Vec<_>>(), ret, wide)?);
        } else {
            // As runc does, even when other arguments are tested too; see
            // `loosened_rules`.
            for arg in &group.args {
                body.extend(rule(&[arg], ret, wide)?);
            }
        }
        Ok(())
    }

    /// Apply a rule for, say, `connect` to `socketcall(SYS_CONNECT, ..)` too.
    fn add_bundled(
        &mut self,
        profile: &Seccomp,
        name: &str,
        group: &SeccompRule,
        ret: u32,
    ) -> Result<()> {
        for (bundle, mask, calls) in BUNDLES {
            let Some((_, call)) = calls.iter().find(|(known, _)| *known == name) else {
                continue;
            };
            if !group.args.is_empty() {
                // The arguments are behind a pointer, which filters cannot
                // follow. Never grant on an unchecked condition, and refuse
                // the whole call instead of leaving a way around the rule,
                // unless the profile decides about the bundle itself.
                let decided = profile
                    .syscalls
                    .iter()
                    .any(|g| g.args.is_empty() && g.names.iter().any(|n| n == bundle));
                if is_permissive(ret) || decided {
                    continue;
                }
            }
            let Some(nr) = (self.abi.number)(bundle) else {
                continue;
            };
            let selector = SeccompArg {
                index: 0,
                value: *mask,
                value_two: *call,
                op: "SCMP_CMP_MASKED_EQ".into(),
            };
            let body = rule(&[&selector], ret, self.abi.wide)?;
            self.conditional.entry(nr).or_default().extend(body);
        }
        Ok(())
    }

    /// Instructions deciding any syscall of this ABI.
    fn program(mut self, default: u32) -> Vec<sock_filter> {
        let mut syscalls: Vec<i64> = self
            .conditional
            .keys()
            .chain(self.unconditional.keys())
            .copied()
            .collect();
        syscalls.sort_unstable();
        syscalls.dedup();

        let mut program = vec![insn(LD_ABS, 0, 0, 0)];
        for nr in syscalls {
            let mut body = self.conditional.remove(&nr).unwrap_or_default();
            let otherwise = self.unconditional.get(&nr).copied().unwrap_or(default);
            body.push(insn(RET, otherwise, 0, 0));
            // Conditional jumps reach 255 instructions; JA has no such limit.
            program.push(insn(JEQ, nr as u32, 1, 0));
            program.push(insn(JA, body.len() as u32, 0, 0));
            program.append(&mut body);
        }
        // libc falls back to an older syscall on ENOSYS but not on EPERM, so
        // syscalls newer than the profile must look absent, not forbidden.
        if default & libc::SECCOMP_RET_ACTION_FULL == libc::SECCOMP_RET_ERRNO && self.newest > 0 {
            program.extend([
                insn(JGT, self.newest as u32, 0, 1),
                insn(RET, libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32, 0, 0),
            ]);
        }
        program.push(insn(RET, default, 0, 0));
        program
    }
}

impl Filter {
    pub fn compile(profile: &Seccomp) -> Result<Self> {
        Self::compile_for(profile, COMPAT)
    }

    fn compile_for(profile: &Seccomp, compat: &[Abi]) -> Result<Self> {
        let mut flags = 0;
        for flag in &profile.flags {
            flags |= KNOWN_FLAGS
                .iter()
                .find(|(name, _)| name == flag)
                .ok_or_else(|| unsupported(format!("seccomp flag {flag:?}")))?
                .1;
        }
        let default = action(&profile.default_action, profile.default_errno_ret)?;
        const NOTIFY: &str = "SCMP_ACT_NOTIFY";
        let mut notified = profile.syscalls.iter().filter(|g| g.action == NOTIFY);
        // The listener is handed over with write(), before anyone answers.
        if profile.default_action == NOTIFY
            || notified
                .clone()
                .any(|g| g.names.iter().any(|n| n == "write"))
        {
            return Err(unsupported("SCMP_ACT_NOTIFY for write or by default"));
        }
        let notifies = notified.next().is_some();
        if notifies && profile.listener_path.is_empty() {
            return Err(NucleusError::SeccompError(
                "SCMP_ACT_NOTIFY needs a listenerPath".into(),
            ));
        }

        // An ABI has its own syscall numbers. Refuse those the profile does
        // not name with the default action, or kill if that would let them
        // through unfiltered.
        let foreign = if is_permissive(default) {
            libc::SECCOMP_RET_KILL_PROCESS
        } else {
            default
        };
        if is_permissive(default) {
            for name in unknown_denials(profile) {
                super::warn(&format!(
                    "seccomp profile denies {name:?}, which this build does not know: allowed"
                ));
            }
        }
        for group in loosened_rules(profile) {
            super::warn(&format!(
                "seccomp rule {} for {:?} tests an argument more than once: like runc, \
                 any single predicate matching applies it, whatever the other arguments",
                group.action, group.names
            ));
        }
        let mut native = Table::new(profile, NATIVE)?.program(default);
        if cfg!(target_arch = "x86_64") {
            // x32 calls share the x86_64 audit architecture. The table's
            // first instruction has loaded the syscall number.
            let x32 = [insn(JGE, 0x4000_0000, 0, 1), insn(RET, foreign, 0, 0)];
            native.splice(1..1, x32);
        }
        let mut program = vec![insn(LD_ABS, 4, 0, 0)];
        let compat = compat
            .iter()
            .filter(|abi| profile.architectures.iter().any(|a| a == abi.name));
        let mut tables = vec![(NATIVE.audit, native)];
        for abi in compat {
            tables.push((abi.audit, Table::new(profile, *abi)?.program(default)));
        }
        for (audit, mut table) in tables {
            program.push(insn(JEQ, audit, 1, 0));
            program.push(insn(JA, table.len() as u32, 0, 0));
            program.append(&mut table);
        }
        program.push(insn(RET, foreign, 0, 0));
        if program.len() > libc::BPF_MAXINSNS as usize {
            return Err(NucleusError::SeccompError(format!(
                "seccomp profile needs {} BPF instructions; the kernel allows {}",
                program.len(),
                libc::BPF_MAXINSNS
            )));
        }
        Ok(Self {
            program,
            flags,
            notifies,
        })
    }

    /// Some syscalls are answered by an agent listening for them.
    pub fn notifies(&self) -> bool {
        self.notifies
    }

    /// Install on the calling thread. The caller has set `no_new_privs` or
    /// holds CAP_SYS_ADMIN; the kernel refuses otherwise. Returns the listener
    /// of a filter that notifies.
    pub fn install(&self) -> Result<Option<OwnedFd>> {
        let prog = libc::sock_fprog {
            len: self.program.len() as u16,
            filter: self.program.as_ptr().cast_mut().cast(),
        };
        let listener = if self.notifies {
            libc::SECCOMP_FILTER_FLAG_NEW_LISTENER
        } else {
            0
        };
        // SAFETY: prog points at a live program the kernel copies.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                libc::SECCOMP_SET_MODE_FILTER,
                self.flags | listener,
                &prog,
            )
        };
        if rc < 0 {
            return Err(NucleusError::SeccompError(
                std::io::Error::last_os_error().to_string(),
            ));
        }
        // SAFETY: with the listener flag, success returns a new descriptor.
        Ok(self
            .notifies
            .then(|| unsafe { OwnedFd::from_raw_fd(rc as i32) }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::seccomp_bpf_tests::{bpf_eval, make_seccomp_data};

    const EPERM: u32 = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
    const ENOSYS: u32 = libc::SECCOMP_RET_ERRNO | libc::ENOSYS as u32;
    const ALLOW: u32 = libc::SECCOMP_RET_ALLOW;

    fn compile(profile: serde_json::Value) -> Filter {
        Filter::compile(&serde_json::from_value(profile).unwrap()).unwrap()
    }

    fn eval(filter: &Filter, nr: i64, args: [u64; 6]) -> u32 {
        bpf_eval(
            &filter.program,
            &make_seccomp_data(nr as u32, NATIVE.audit, args),
        )
    }

    #[test]
    fn actions_errnos_and_unknown_syscalls() {
        let filter = compile(serde_json::json!({
            "defaultAction": "SCMP_ACT_ERRNO",
            "syscalls": [
                {"names": ["read", "openat2", "not_a_syscall"], "action": "SCMP_ACT_ALLOW"},
                {"names": ["clone3"], "action": "SCMP_ACT_ERRNO", "errnoRet": 38}
            ]
        }));
        assert_eq!(eval(&filter, libc::SYS_read, [0; 6]), ALLOW);
        assert_eq!(eval(&filter, libc::SYS_clone3, [0; 6]), ENOSYS);
        assert_eq!(eval(&filter, libc::SYS_write, [0; 6]), EPERM);
        // Newer than anything the profile knows about.
        assert_eq!(eval(&filter, 9999, [0; 6]), ENOSYS);
    }

    #[test]
    fn foreign_abis_never_reach_the_native_table() {
        let strict = compile(serde_json::json!({
            "defaultAction": "SCMP_ACT_ERRNO",
            "syscalls": [{"names": ["read"], "action": "SCMP_ACT_ALLOW"}]
        }));
        let open = compile(serde_json::json!({
            "defaultAction": "SCMP_ACT_ALLOW",
            "syscalls": [{"names": ["read"], "action": "SCMP_ACT_ERRNO"}]
        }));
        let i386 = make_seccomp_data(libc::SYS_read as u32, 0x4000_0003, [0; 6]);
        assert_eq!(bpf_eval(&strict.program, &i386), EPERM);
        assert_eq!(
            bpf_eval(&open.program, &i386),
            libc::SECCOMP_RET_KILL_PROCESS
        );
        #[cfg(target_arch = "x86_64")]
        assert_eq!(
            eval(&open, libc::SYS_read | 0x4000_0000, [0; 6]),
            libc::SECCOMP_RET_KILL_PROCESS
        );
    }

    #[test]
    fn every_operator_compares_all_64_bits() {
        let big = 0x1_0000_0005u64;
        let samples = [0, 4, 5, 6, big - 1, big, big + 1, 0x2_0000_0000, u64::MAX];
        type Op = fn(u64, u64) -> bool;
        let ops: [(&str, Op); 6] = [
            ("SCMP_CMP_EQ", |a, b| a == b),
            ("SCMP_CMP_NE", |a, b| a != b),
            ("SCMP_CMP_LT", |a, b| a < b),
            ("SCMP_CMP_LE", |a, b| a <= b),
            ("SCMP_CMP_GT", |a, b| a > b),
            ("SCMP_CMP_GE", |a, b| a >= b),
        ];
        for (op, expected) in ops {
            for value in [5, big] {
                let filter = compile(serde_json::json!({
                    "defaultAction": "SCMP_ACT_ERRNO",
                    "syscalls": [{"names": ["read"], "action": "SCMP_ACT_ALLOW",
                                  "args": [{"index": 2, "value": value, "op": op}]}]
                }));
                for sample in samples {
                    let allowed = eval(&filter, libc::SYS_read, [0, 0, sample, 0, 0, 0]) == ALLOW;
                    assert_eq!(
                        allowed,
                        expected(sample, value),
                        "{sample:#x} {op} {value:#x}"
                    );
                }
            }
        }
    }

    #[test]
    fn masked_clone_flags_block_new_namespaces() {
        let filter = compile(serde_json::json!({
            "defaultAction": "SCMP_ACT_ERRNO",
            "syscalls": [{"names": ["clone"], "action": "SCMP_ACT_ALLOW", "args": [
                {"index": 0, "value": 2114060288, "valueTwo": 0, "op": "SCMP_CMP_MASKED_EQ"}]}]
        }));
        let eval = |flags: i32| eval(&filter, libc::SYS_clone, [flags as u64, 0, 0, 0, 0, 0]);
        assert_eq!(eval(libc::SIGCHLD), ALLOW);
        assert_eq!(eval(libc::CLONE_NEWUSER | libc::SIGCHLD), EPERM);
    }

    #[test]
    fn repeated_arguments_are_alternatives_and_distinct_ones_conjunctive() {
        let arg =
            |index, value| serde_json::json!({"index": index, "value": value, "op": "SCMP_CMP_EQ"});
        let profile = |args| {
            compile(serde_json::json!({
                "defaultAction": "SCMP_ACT_ERRNO",
                "syscalls": [{"names": ["socket"], "action": "SCMP_ACT_ALLOW", "args": args}]
            }))
        };
        let either = profile(vec![arg(0, 1), arg(0, 2)]);
        assert_eq!(eval(&either, libc::SYS_socket, [2, 0, 0, 0, 0, 0]), ALLOW);
        assert_eq!(eval(&either, libc::SYS_socket, [3, 0, 0, 0, 0, 0]), EPERM);
        let both = profile(vec![arg(0, 1), arg(1, 2)]);
        assert_eq!(eval(&both, libc::SYS_socket, [1, 2, 0, 0, 0, 0]), ALLOW);
        assert_eq!(eval(&both, libc::SYS_socket, [1, 3, 0, 0, 0, 0]), EPERM);
    }

    #[test]
    fn mixed_repeated_arguments_read_as_runc_does_and_are_noticed() {
        let (inet, unix, netlink) = (libc::AF_INET as u64, libc::AF_UNIX as u64, 16);
        let (stream, dgram) = (libc::SOCK_STREAM as u64, libc::SOCK_DGRAM as u64);
        let arg =
            |index, value| serde_json::json!({"index": index, "value": value, "op": "SCMP_CMP_EQ"});
        let profile = |default: &str, action: &str, args| {
            serde_json::from_value::<Seccomp>(serde_json::json!({
                "defaultAction": default,
                "syscalls": [{"names": ["socket"], "action": action, "args": args}]
            }))
            .unwrap()
        };
        let mixed = vec![arg(0, inet), arg(0, unix), arg(1, stream)];
        let socket = |filter: &Filter, family, kind| {
            eval(filter, libc::SYS_socket, [family, kind, 0, 0, 0, 0])
        };

        // Every predicate is an alternative, for allowing and denying alike.
        let allow = profile("SCMP_ACT_ERRNO", "SCMP_ACT_ALLOW", mixed.clone());
        let deny = profile("SCMP_ACT_ALLOW", "SCMP_ACT_ERRNO", mixed);
        let (allow_filter, deny_filter) = (
            Filter::compile(&allow).unwrap(),
            Filter::compile(&deny).unwrap(),
        );
        for (family, kind) in [
            (inet, stream),
            (unix, dgram),
            (inet, dgram),
            (netlink, stream),
        ] {
            assert_eq!(socket(&allow_filter, family, kind), ALLOW);
            assert_eq!(socket(&deny_filter, family, kind), EPERM);
        }
        assert_eq!(socket(&allow_filter, netlink, dgram), EPERM);
        assert_eq!(socket(&deny_filter, netlink, dgram), ALLOW);
        assert_eq!(loosened_rules(&allow).count(), 1);
        assert_eq!(loosened_rules(&deny).count(), 1);

        // Only mixing repeated and other arguments changes the meaning.
        for args in [
            vec![arg(0, inet), arg(0, unix)],
            vec![arg(0, inet), arg(1, stream)],
            vec![],
        ] {
            let unambiguous = profile("SCMP_ACT_ERRNO", "SCMP_ACT_ALLOW", args);
            assert_eq!(loosened_rules(&unambiguous).count(), 0);
        }
    }

    fn compile_with(abi: Abi, profile: serde_json::Value) -> impl Fn(&str, [u64; 6]) -> u32 {
        let profile = serde_json::from_value(profile).unwrap();
        let filter = Filter::compile_for(&profile, &[abi]).unwrap();
        move |name, args| {
            let nr = (abi.number)(name).unwrap() as u32;
            bpf_eval(&filter.program, &make_seccomp_data(nr, abi.audit, args))
        }
    }

    #[test]
    fn compat_abis_use_their_own_numbers() {
        for abi in [I386, ARM] {
            let profile = |arch: &[&str]| {
                serde_json::json!({
                    "defaultAction": "SCMP_ACT_ERRNO",
                    "architectures": arch,
                    "syscalls": [
                        {"names": ["read", "chown32"], "action": "SCMP_ACT_ALLOW"},
                        {"names": ["personality"], "action": "SCMP_ACT_ALLOW", "args": [
                            {"index": 0, "value": 0xffff_ffffu32, "op": "SCMP_CMP_EQ"}]}
                    ]
                })
            };
            let eval = compile_with(abi, profile(&[abi.name]));
            assert_eq!(eval("read", [0; 6]), ALLOW);
            assert_eq!(eval("chown32", [0; 6]), ALLOW);
            assert_eq!(eval("write", [0; 6]), EPERM);
            assert_eq!(eval("personality", [0xffff_ffff, 0, 0, 0, 0, 0]), ALLOW);
            assert_eq!(eval("personality", [8, 0, 0, 0, 0, 0]), EPERM);
            assert_eq!(eval("file_setattr", [0; 6]), ENOSYS);
            // Not listed: every call of that ABI gets the default.
            let eval = compile_with(abi, profile(&[]));
            assert_eq!(eval("read", [0; 6]), EPERM);
        }
    }

    #[test]
    fn bundled_calls_are_no_way_around_a_rule() {
        let call = |nr: u64| [nr, 0, 0, 0, 0, 0];
        let args = serde_json::json!([{"index": 0, "value": 38, "op": "SCMP_CMP_EQ"}]);
        let deny = compile_with(
            I386,
            serde_json::json!({
                "defaultAction": "SCMP_ACT_ALLOW",
                "architectures": ["SCMP_ARCH_X86"],
                "syscalls": [
                    {"names": ["connect", "shmget"], "action": "SCMP_ACT_ERRNO"},
                    {"names": ["socket"], "action": "SCMP_ACT_ERRNO", "args": args}
                ]
            }),
        );
        assert_eq!(deny("socketcall", call(3)), EPERM);
        assert_eq!(deny("socketcall", call(1)), EPERM);
        assert_eq!(deny("socketcall", call(4)), ALLOW);
        assert_eq!(deny("ipc", call(23)), EPERM);
        assert_eq!(deny("ipc", call(1 << 16 | 23)), EPERM);
        assert_eq!(deny("ipc", call(2)), ALLOW);

        let allow = |extra: &[&str]| {
            compile_with(
                I386,
                serde_json::json!({
                    "defaultAction": "SCMP_ACT_ERRNO",
                    "architectures": ["SCMP_ARCH_X86"],
                    "syscalls": [
                        {"names": ["connect"], "action": "SCMP_ACT_ALLOW"},
                        {"names": ["socket"], "action": "SCMP_ACT_ALLOW", "args": args},
                        {"names": extra, "action": "SCMP_ACT_ALLOW"}
                    ]
                }),
            )
        };
        let eval = allow(&[]);
        assert_eq!(eval("socketcall", call(3)), ALLOW);
        assert_eq!(eval("socketcall", call(1)), EPERM);
        // Docker's profile accepts the unchecked bundle knowingly.
        assert_eq!(allow(&["socketcall"])("socketcall", call(1)), ALLOW);
    }

    #[test]
    fn denials_of_unknown_syscalls_are_noticed() {
        let profile = serde_json::from_value(serde_json::json!({
            "defaultAction": "SCMP_ACT_ALLOW",
            "syscalls": [
                {"names": ["file_setattr", "from_the_future"], "action": "SCMP_ACT_ERRNO"},
                {"names": ["also_unknown"], "action": "SCMP_ACT_ALLOW"}
            ]
        }))
        .unwrap();
        assert_eq!(unknown_denials(&profile), ["from_the_future"]);
        let filter = Filter::compile(&profile).unwrap();
        assert_eq!(eval(&filter, 469, [0; 6]), EPERM);
    }

    #[test]
    fn unenforceable_profiles_are_refused() {
        for profile in [
            serde_json::json!({"defaultAction": "SCMP_ACT_NOTIFY"}),
            serde_json::json!({"defaultAction": "SCMP_ACT_ALLOW",
                "syscalls": [{"names": ["mkdir"], "action": "SCMP_ACT_NOTIFY"}]}),
            serde_json::json!({"defaultAction": "SCMP_ACT_ALLOW", "listenerPath": "/x",
                "syscalls": [{"names": ["write"], "action": "SCMP_ACT_NOTIFY"}]}),
            serde_json::json!({"defaultAction": "SCMP_ACT_ALLOW", "flags": ["NOPE"]}),
        ] {
            assert!(Filter::compile(&serde_json::from_value(profile).unwrap()).is_err());
        }
    }
}
