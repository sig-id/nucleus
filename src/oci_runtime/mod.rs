//! Nucleus as an OCI runtime for Docker, containerd and Podman.
//!
//! In this role the engine owns the policy. Mounts, capabilities, seccomp and
//! limits are applied as its `config.json` states them, which is weaker than
//! Nucleus' own modes: those drop every capability and use Landlock and a
//! small syscall allowlist. A setting that cannot be applied is an error. The
//! opt-in `--hardened` brings most of that strictness here, see [`harden`].
//!
//! The command line follows runc. Four commands also exist with a different
//! meaning for Nucleus' own containers, so [`dispatch`] decides who handles
//! an invocation: `create` is the engine's when it names a bundle and an ID,
//! and `start`, `state`, `kill` and `delete` are when the ID is one of ours or
//! the state directory is an engine's.

mod cgroup;
mod checkpoint;
mod compat_syscalls;
mod container;
mod criu;
mod harden;
mod mount_table;
mod mounts;
mod placement;
mod process;
mod seccomp;
mod spec;

use crate::error::{NucleusError, Result};
use clap::{Args, Parser, Subcommand};
use container::{Container, CreateOptions, ExecOptions};
use nix::errno::Errno;
use nix::sys::memfd::{memfd_create, MFdFlags};
use std::ffi::{CString, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Parser, Debug)]
#[command(name = "nucleus", disable_version_flag = true)]
struct Cli {
    /// Directory for container state
    #[arg(long, global = true)]
    root: Option<PathBuf>,
    /// File for errors and warnings
    #[arg(long, global = true)]
    log: Option<PathBuf>,
    #[arg(long, global = true, default_value = "text", value_parser = ["text", "json"])]
    log_format: String,
    /// Accepted for compatibility with runc
    #[arg(long, global = true)]
    debug: bool,
    /// Create cgroups through systemd; cgroupsPath is slice:prefix:name
    #[arg(long, global = true)]
    systemd_cgroup: bool,
    /// Confine every container beyond what the engine asks for
    #[arg(long, global = true)]
    hardened: bool,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Create a container from a bundle and hold it before the workload
    Create {
        #[arg(short, long)]
        bundle: PathBuf,
        #[arg(long)]
        pid_file: Option<PathBuf>,
        #[arg(long)]
        console_socket: Option<PathBuf>,
        #[arg(long)]
        no_new_keyring: bool,
        #[arg(long, default_value_t = 0)]
        preserve_fds: u32,
        id: String,
    },
    /// Release a created container's workload
    Start {
        id: String,
    },
    /// Print the OCI state document
    State {
        id: String,
    },
    /// Send a signal to a container
    Kill {
        /// Signal every process, not only init
        #[arg(short, long)]
        all: bool,
        id: String,
        #[arg(default_value = "TERM")]
        signal: String,
    },
    /// Remove a stopped container
    Delete {
        #[arg(short, long)]
        force: bool,
        id: String,
    },
    /// Run another process in a container
    Exec(ExecArgs),
    Pause {
        id: String,
    },
    Resume {
        id: String,
    },
    /// Change resource limits
    Update {
        /// JSON file with OCI linux.resources, or - for stdin
        #[arg(short, long)]
        resources: PathBuf,
        id: String,
    },
    /// Save a running container with CRIU
    Checkpoint {
        #[command(flatten)]
        criu: checkpoint::CriuArgs,
        #[arg(long)]
        leave_running: bool,
        /// Save memory only and leave the container running
        #[arg(long)]
        pre_dump: bool,
        /// Earlier pre-dump to save only the difference to
        #[arg(long)]
        parent_path: Option<PathBuf>,
        #[arg(long)]
        link_remap: bool,
        #[arg(long)]
        tcp_skip_in_flight: bool,
        id: String,
    },
    /// Create a container from a checkpoint
    Restore {
        #[command(flatten)]
        criu: checkpoint::CriuArgs,
        #[arg(short, long)]
        bundle: PathBuf,
        #[arg(long)]
        pid_file: Option<PathBuf>,
        #[arg(long)]
        console_socket: Option<PathBuf>,
        #[arg(short, long)]
        detach: bool,
        /// Accepted for compatibility with runc
        #[arg(long)]
        no_subreaper: bool,
        #[arg(long)]
        lsm_profile: Option<String>,
        #[arg(long)]
        lsm_mount_context: Option<String>,
        id: String,
    },
    /// List a container's processes
    Ps {
        #[arg(short, long, default_value = "table", value_parser = ["table", "json"])]
        format: String,
        id: String,
    },
    /// Describe the supported parts of the runtime spec
    Features,
}

#[derive(Args, Debug)]
struct ExecArgs {
    /// JSON file with an OCI process; excludes the flags that build one
    #[arg(short, long, conflicts_with_all = ["tty", "cwd", "env", "user", "command"])]
    process: Option<PathBuf>,
    #[arg(short, long)]
    detach: bool,
    #[arg(short, long)]
    tty: bool,
    #[arg(long)]
    pid_file: Option<PathBuf>,
    #[arg(long)]
    console_socket: Option<PathBuf>,
    #[arg(long)]
    no_new_keyring: bool,
    #[arg(long, default_value_t = 0)]
    preserve_fds: u32,
    #[arg(long)]
    cwd: Option<String>,
    #[arg(short, long)]
    env: Vec<String>,
    /// UID[:GID]
    #[arg(short, long)]
    user: Option<String>,
    id: String,
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<String>,
}

struct Log {
    file: Option<File>,
    json: bool,
}

static LOG: OnceLock<Log> = OnceLock::new();

/// containerd shows users the last error in this log, so its records have
/// the field names of runc's.
fn log(level: &str, message: &str) {
    let Some(log) = LOG.get() else { return };
    let Some(mut file) = log.file.as_ref() else {
        if level != "error" {
            eprintln!("nucleus: {message}");
        }
        return;
    };
    let time = rfc3339(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    );
    let line = if log.json {
        serde_json::json!({"level": level, "msg": message, "time": time}).to_string()
    } else {
        format!("time={time:?} level={level} msg={message:?}")
    };
    let _ = writeln!(file, "{line}");
}

fn warn(message: &str) {
    log("warning", message);
}

fn rfc3339(seconds: u64) -> String {
    // Howard Hinnant's days-to-civil conversion, for dates after 1970.
    let days = seconds / 86_400 + 719_468;
    let (era, day_of_era) = (days / 146_097, days % 146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 {
        shifted + 3
    } else {
        shifted - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    let (hour, minute, second) = (seconds / 3600 % 24, seconds / 60 % 60, seconds % 60);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn default_root() -> PathBuf {
    let rootless = nix::unistd::geteuid().as_raw() != 0 || crate::isolation::in_nontrivial_userns();
    match std::env::var_os("XDG_RUNTIME_DIR").filter(|dir| !dir.is_empty()) {
        Some(dir) if rootless => PathBuf::from(dir).join("nucleus-oci"),
        _ => PathBuf::from("/run/nucleus-oci"),
    }
}

/// Handle `args` if they address the OCI runtime and return the exit code.
/// `None` leaves them to Nucleus' own command line.
pub fn dispatch(mut args: Vec<OsString>) -> Option<i32> {
    // Commands only this interface has. Their usage errors are ours to report.
    let command = subcommand(&args)?;
    if command == "restore" {
        // containerd's spelling, which Go's flag parser accepts.
        for arg in args.iter_mut().filter(|a| *a == "-no-subreaper") {
            *arg = "--no-subreaper".into();
        }
    }
    let exclusive = matches!(
        command.as_str(),
        "exec" | "pause" | "resume" | "update" | "ps" | "features"
    );
    let cli = match Cli::try_parse_from(&args) {
        Ok(cli) => cli,
        Err(e) if exclusive => {
            if e.use_stderr() {
                // Engines show what is in the log, not on stderr.
                open_log(option_value(&args, "--log").map(Path::new), true);
                log("error", e.to_string().trim());
            }
            e.exit()
        }
        Err(_) => return None,
    };
    let root = cli.root.clone().unwrap_or_else(default_root);
    let ours = match &cli.command {
        // After `--` the native `create` takes a command, not an ID.
        Cmd::Create { .. } => command == "create" && !args.iter().any(|a| a == "--"),
        Cmd::Start { id } | Cmd::State { id } | Cmd::Kill { id, .. } | Cmd::Delete { id, .. } => {
            container::exists(&root, id) || from_engine(&cli, id)
        }
        _ => true,
    };
    if !ours {
        return None;
    }

    open_log(cli.log.as_deref(), cli.log_format == "json");
    Some(run(cli, &root, &args).unwrap_or_else(|e| {
        let message = e.to_string();
        log("error", &message);
        // One write: conmon reports what a single read of stderr returns.
        let _ = std::io::stderr().write_all(format!("nucleus: {message}\n").as_bytes());
        1
    }))
}

fn open_log(path: Option<&Path>, json: bool) {
    let file = path.and_then(|path| {
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| eprintln!("nucleus: log file {path:?}: {e}"))
            .ok()
    });
    let _ = LOG.set(Log { file, json });
}

fn option_value<'a>(args: &'a [OsString], name: &str) -> Option<&'a OsString> {
    let at = args.iter().position(|arg| arg == name)?;
    args.get(at + 1)
}

/// Engines ask about containers that are gone already and expect runc's
/// answers. They are recognizable by their 64-digit IDs, where Nucleus' own
/// have 32, or by options nobody types: a systemd cgroup driver, or a log file
/// next to a state directory free of native containers.
fn from_engine(cli: &Cli, id: &str) -> bool {
    let engine_id = id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit());
    if cli.systemd_cgroup || engine_id {
        return true;
    }
    let (Some(root), Some(_)) = (&cli.root, &cli.log) else {
        return false;
    };
    match fs::read_dir(root) {
        Ok(mut entries) => !entries.any(|entry| {
            entry.is_ok_and(|e| e.path().extension().is_some_and(|ext| ext == "json"))
        }),
        Err(_) => true,
    }
}

/// The first argument that is not a global option or its value.
fn subcommand(args: &[OsString]) -> Option<String> {
    let mut args = args.iter().skip(1);
    while let Some(arg) = args.next() {
        let arg = arg.to_str()?;
        match arg {
            "--root" | "--log" | "--log-format" => {
                args.next();
            }
            _ if arg.starts_with('-') => (),
            _ => return Some(arg.into()),
        }
    }
    None
}

fn run(cli: Cli, root: &Path, args: &[OsString]) -> Result<i32> {
    let load = |id: &str| Container::load(root, id);
    match cli.command {
        Cmd::Create {
            bundle,
            pid_file,
            console_socket,
            no_new_keyring,
            preserve_fds,
            id,
        } => {
            run_from_sealed_copy(args)?;
            process::preserve_fds(preserve_fds);
            container::create(&CreateOptions {
                root,
                id: &id,
                bundle: &bundle,
                pid_file: pid_file.as_deref(),
                console_socket: console_socket.as_deref(),
                systemd_cgroup: cli.systemd_cgroup,
                new_keyring: !no_new_keyring,
                hardened: cli.hardened,
            })?;
        }
        Cmd::Start { id } => load(&id)?.start()?,
        Cmd::State { id } => {
            println!("{}", serde_json::to_string_pretty(&load(&id)?.state())?);
        }
        Cmd::Kill { all, id, signal } => load(&id)?.kill(parse_signal(&signal)?, all)?,
        Cmd::Delete { force, id } => match load(&id) {
            // Forcing makes an absent container a success.
            Err(NucleusError::ContainerNotFound(_)) if force => {
                container::discard_unfinished(&root.join(&id))?;
            }
            container => container?.delete(force)?,
        },
        Cmd::Exec(exec) => {
            run_from_sealed_copy(args)?;
            process::preserve_fds(exec.preserve_fds);
            let container = load(&exec.id)?;
            let process = exec_process(&exec, container.process()?)?;
            return container.exec(
                &process,
                &ExecOptions {
                    pid_file: exec.pid_file.as_deref(),
                    console_socket: exec.console_socket.as_deref(),
                    detach: exec.detach,
                    new_keyring: !exec.no_new_keyring,
                    hardened: cli.hardened,
                },
            );
        }
        Cmd::Checkpoint {
            criu,
            leave_running,
            pre_dump,
            parent_path,
            link_remap,
            tcp_skip_in_flight,
            id,
        } => checkpoint::checkpoint(
            &load(&id)?,
            &checkpoint::CheckpointOptions {
                criu: &criu,
                leave_running,
                pre_dump,
                parent_path: parent_path.as_deref(),
                link_remap,
                tcp_skip_in_flight,
            },
        )?,
        Cmd::Restore {
            criu,
            bundle,
            pid_file,
            console_socket,
            detach,
            no_subreaper: _,
            lsm_profile,
            lsm_mount_context,
            id,
        } => {
            return checkpoint::restore(&checkpoint::RestoreOptions {
                criu: &criu,
                create: CreateOptions {
                    root,
                    id: &id,
                    bundle: &bundle,
                    pid_file: pid_file.as_deref(),
                    console_socket: console_socket.as_deref(),
                    systemd_cgroup: cli.systemd_cgroup,
                    new_keyring: false,
                    hardened: cli.hardened,
                },
                detach,
                lsm_profile: lsm_profile.as_deref(),
                lsm_mount_context: lsm_mount_context.as_deref(),
            })
        }
        Cmd::Pause { id } => load(&id)?.set_paused(true)?,
        Cmd::Resume { id } => load(&id)?.set_paused(false)?,
        Cmd::Update { resources, id } => {
            let mut data = Vec::new();
            if resources == Path::new("-") {
                std::io::stdin().read_to_end(&mut data)?;
            } else {
                data = fs::read(&resources)?;
            }
            load(&id)?.update(&serde_json::from_slice(&data)?)?;
        }
        Cmd::Ps { format, id } => {
            let pids = load(&id)?.processes()?;
            if format == "json" {
                println!("{}", serde_json::to_string(&pids)?);
            } else {
                println!("PID");
                pids.iter().for_each(|pid| println!("{pid}"));
            }
        }
        Cmd::Features => println!("{}", serde_json::to_string_pretty(&features())?),
    }
    Ok(0)
}

fn exec_process(exec: &ExecArgs, template: &spec::Process) -> Result<spec::Process> {
    if let Some(path) = &exec.process {
        let data = fs::read(path)
            .map_err(|e| NucleusError::ConfigError(format!("process file {path:?}: {e}")))?;
        return Ok(serde_json::from_slice(&data)?);
    }
    let mut process = template.clone();
    process.terminal = exec.tty;
    process.args.clone_from(&exec.command);
    for variable in &exec.env {
        // Programs read the first of two entries with the same name.
        let name = variable.split('=').next().unwrap_or_default();
        process.env.retain(|v| v.split('=').next() != Some(name));
        process.env.push(variable.clone());
    }
    if let Some(cwd) = &exec.cwd {
        process.cwd.clone_from(cwd);
    }
    if let Some(user) = &exec.user {
        let (uid, gid) = user.split_once(':').unwrap_or((user, "0"));
        let parse = |id: &str| {
            id.parse().map_err(|_| {
                NucleusError::ConfigError(format!("invalid user {user:?}, expected UID[:GID]"))
            })
        };
        process.user = spec::User {
            uid: parse(uid)?,
            gid: parse(gid)?,
            ..Default::default()
        };
    }
    Ok(process)
}

fn parse_signal(signal: &str) -> Result<i32> {
    let invalid = || NucleusError::ConfigError(format!("invalid signal {signal:?}"));
    if let Ok(number) = signal.parse::<i32>() {
        // 0 probes for existence, as with kill(2).
        return (0..=64)
            .contains(&number)
            .then_some(number)
            .ok_or_else(invalid);
    }
    let name = signal.to_uppercase();
    let name = name.strip_prefix("SIG").unwrap_or(&name);
    format!("SIG{name}")
        .parse::<nix::sys::signal::Signal>()
        .map(|signal| signal as i32)
        .map_err(|_| invalid())
}

fn features() -> serde_json::Value {
    let capabilities: Vec<String> = {
        let mut all: Vec<_> = caps::all().into_iter().collect();
        all.sort_by_key(|cap| cap.index());
        all.iter().map(ToString::to_string).collect()
    };
    serde_json::json!({
        "ociVersionMin": "1.0.0",
        "ociVersionMax": "1.2.1",
        "hooks": ["prestart", "createRuntime", "createContainer", "startContainer",
                  "poststart", "poststop"],
        "mountOptions": ["async", "bind", "defaults", "dev", "diratime", "dirsync", "exec", "idmap",
            "iversion", "lazytime", "loud", "mand", "noatime", "nodev", "nodiratime", "noexec",
            "noiversion", "nolazytime", "nomand", "nosuid", "nosymfollow", "private", "rbind",
            "rdev", "rdiratime", "relatime", "rexec", "ridmap", "rnoatime", "rnodev", "rnodiratime",
            "rnoexec", "rnosuid", "rnosymfollow", "ro", "rprivate", "rrelatime", "rro", "rrw",
            "rshared", "rslave", "rstrictatime", "rsuid", "rsymfollow", "runbindable", "rw",
            "shared", "silent", "slave", "strictatime", "suid", "symfollow", "sync",
            "tmpcopyup", "unbindable"],
        "linux": {
            "namespaces": ["cgroup", "ipc", "mount", "network", "pid", "time", "user", "uts"],
            "capabilities": capabilities,
            "cgroup": {"v1": false, "v2": true, "systemd": true, "systemdUser": true, "rdma": false},
            "seccomp": {
                "enabled": true,
                "actions": seccomp::ACTIONS,
                "operators": seccomp::OPERATORS,
                "archs": seccomp::architectures().collect::<Vec<_>>(),
                "knownFlags": seccomp::known_flags().collect::<Vec<_>>(),
                "supportedFlags": seccomp::known_flags().collect::<Vec<_>>(),
            },
            "apparmor": {"enabled": true},
            "selinux": {"enabled": true},
            "intelRdt": {"enabled": true, "schemata": true, "monitoring": true},
            "mountExtensions": {"idmap": {"enabled": true}},
            "netDevices": {"enabled": true},
        },
        "annotations": {"dev.nucleus.version": env!("CARGO_PKG_VERSION")},
    })
}

/// Continue from a sealed in-memory copy of this binary.
///
/// A container process can open `/proc/PID/exe` of the runtime entering it. If
/// that were the file on the host, the container could overwrite it and run
/// code on the host the next time an engine starts anything (CVE-2019-5736).
fn run_from_sealed_copy(args: &[OsString]) -> Result<()> {
    const SEALS: libc::c_int =
        libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    let fail = |e: &dyn std::fmt::Display| {
        NucleusError::ExecError(format!("cannot run from a sealed copy: {e}"))
    };
    let mut binary = File::open("/proc/self/exe").map_err(|e| fail(&e))?;
    // SAFETY: the query takes no pointer and fails on files without seals.
    if unsafe { libc::fcntl(binary.as_raw_fd(), libc::F_GET_SEALS) } == SEALS {
        return Ok(());
    }
    let flags = MFdFlags::MFD_CLOEXEC | MFdFlags::MFD_ALLOW_SEALING;
    let exec = MFdFlags::from_bits_retain(libc::MFD_EXEC);
    let copy: Option<OwnedFd> = match memfd_create(c"nucleus", flags | exec) {
        // Kernels before 6.3 do not know the flag and need none.
        Err(Errno::EINVAL) => memfd_create(c"nucleus", flags),
        result => result,
    }
    .and_then(|copy| {
        let mut copy = File::from(copy);
        std::io::copy(&mut binary, &mut copy).map_err(|_| Errno::EIO)?;
        // SAFETY: adds seals to a descriptor this function owns.
        Errno::result(unsafe { libc::fcntl(copy.as_raw_fd(), libc::F_ADD_SEALS, SEALS) })?;
        Ok(Some(copy.into()))
    })
    .or_else(|e| match e {
        // Administrators can forbid executable memfds (vm.memfd_noexec). A
        // read-only mount that only this process holds protects as well.
        Errno::EACCES => {
            let stat = nix::sys::statvfs::fstatvfs(&binary)?;
            if stat.flags().contains(nix::sys::statvfs::FsFlags::ST_RDONLY) {
                return Ok(None);
            }
            mounts::read_only_view(Path::new("/proc/self/exe")).map(Some)
        }
        e => Err(e),
    })
    .map_err(|e| fail(&e))?;
    let Some(copy) = copy else {
        return Ok(());
    };
    let args: Vec<CString> = args
        .iter()
        .map(|a| CString::new(a.as_bytes()))
        .collect::<std::result::Result<_, _>>()
        .map_err(|e| fail(&e))?;
    let env: Vec<CString> = std::env::vars_os()
        .filter_map(|(mut key, value)| {
            key.push("=");
            key.push(value);
            CString::new(key.as_bytes()).ok()
        })
        .collect();
    match nix::unistd::fexecve(&copy, &args, &env) {
        Ok(never) => match never {},
        Err(e) => Err(fail(&e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(line: &str) -> Vec<OsString> {
        line.split_whitespace().map(OsString::from).collect()
    }

    #[test]
    fn engine_command_lines_parse() {
        for line in [
            "nucleus --root /r --log /l --log-format json --systemd-cgroup create --bundle /b --pid-file /p abc",
            "nucleus --systemd-cgroup create --bundle /b --pid-file /p --console-socket /c abc",
            "nucleus start abc",
            "nucleus kill abc 15",
            "nucleus kill --all abc KILL",
            "nucleus delete --force abc",
            "nucleus exec --pid-file /p --process /x --detach abc",
            "nucleus exec --process /x --console-socket /s --detach --pid-file /p abc",
            "nucleus exec -e A=b abc sh -c true",
            "nucleus update --resources - abc",
            "nucleus ps --format json abc",
            "nucleus features",
            "nucleus checkpoint --image-path /i --work-path /w --leave-running --empty-ns network abc",
            "nucleus restore --image-path /i --work-path /w --empty-ns network --detach --pid-file /p --bundle /b abc",
        ] {
            Cli::try_parse_from(args(line)).unwrap_or_else(|e| panic!("{line}: {e}"));
        }
    }

    #[test]
    fn native_commands_stay_native() {
        for line in [
            "nucleus run --bundle /b abc",
            "nucleus create --bundle /b --pid-file /p -- sh",
            "nucleus create --memory 1G -- sh",
            "nucleus state",
            "nucleus --root /nonexistent delete abc",
            "nucleus --root /nonexistent kill abc",
            "nucleus --version",
            "nucleus compose up",
            "nucleus checkpoint abc --output /o",
            "nucleus restore --input /i",
        ] {
            assert_eq!(dispatch(args(line)), None, "{line}");
        }
    }

    #[test]
    fn engines_get_answers_about_absent_containers() {
        let dir = tempfile::tempdir().unwrap();
        let line = |command: &str| {
            let root = dir.path().display();
            args(&format!("nucleus --root {root} --log {root}/log {command}"))
        };
        assert_eq!(dispatch(line("delete --force gone")), Some(0));
        assert_eq!(dispatch(line("delete gone")), Some(1));
        assert_eq!(dispatch(line("kill gone 9")), Some(1));
        let podman = format!("nucleus delete --force {}", "0f".repeat(32));
        assert_eq!(dispatch(args(&podman)), Some(0));
        // A native container's state file makes the directory a native one.
        fs::write(dir.path().join("abc.json"), "{}").unwrap();
        assert_eq!(dispatch(line("delete --force gone")), None);
    }

    #[test]
    fn signals_parse_by_number_and_name() {
        for signal in ["15", "TERM", "SIGTERM", "sigterm"] {
            assert_eq!(parse_signal(signal).unwrap(), libc::SIGTERM);
        }
        assert!(parse_signal("65").is_err());
        assert!(parse_signal("NOPE").is_err());
    }

    #[test]
    fn timestamps_are_rfc3339() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_798_140_098), "2026-12-24T19:21:38Z");
    }
}
