//! Live Linux cgroup v2 statistics. A stream belongs to one process
//! generation and ends if that process exits or moves to another cgroup.
use super::*;
use std::time::Duration;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

pub fn pid(c: &Value) -> Result<u64> {
    c["State"]["Pid"]
        .as_u64()
        .filter(|pid| *pid > 0 && c["State"]["Running"] == true)
        .ok_or_else(|| conflict("container is not running"))
}

pub async fn top(e: &Engine, name: &str, q: &Query) -> Result<Response> {
    let c = e.inspect("container", name).await?;
    pid(&c)?;
    let mut args = vec!["top", "--", string(&c["Id"])];
    args.extend(q.get("ps_args").split_whitespace());
    let out = e.run(&args).await?;
    let mut lines = out.lines();
    let titles: Vec<_> = lines
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .collect();
    if titles.is_empty() {
        return Err(internal("missing process table"));
    }
    let mut rows = vec![];
    for line in lines {
        let mut fields = line.split_whitespace();
        let mut row: Vec<_> = fields
            .by_ref()
            .take(titles.len() - 1)
            .map(str::to_owned)
            .collect();
        row.push(fields.collect::<Vec<_>>().join(" "));
        if row.len() == titles.len() {
            rows.push(row)
        }
    }
    Ok(ok(json!({"Titles":titles,"Processes":rows})))
}

fn counters(s: &str) -> HashMap<&str, u64> {
    s.lines()
        .filter_map(|line| {
            let mut p = line.split_whitespace();
            Some((p.next()?, p.next()?.parse().ok()?))
        })
        .collect()
}
fn network(s: &str) -> Value {
    let mut net = json!({});
    for line in s.lines() {
        let Some((name, values)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name == "lo" {
            continue;
        }
        let v: Vec<u64> = values
            .split_whitespace()
            .filter_map(|s| s.parse().ok())
            .collect();
        if v.len() == 16 {
            net[name] = json!({"rx_bytes":v[0],"rx_packets":v[1],"rx_errors":v[2],"rx_dropped":v[3],
                "tx_bytes":v[8],"tx_packets":v[9],"tx_errors":v[10],"tx_dropped":v[11]});
        }
    }
    net
}
fn block_io(s: &str) -> Vec<Value> {
    let mut devices = vec![];
    for line in s.lines() {
        let mut fields = line.split_whitespace();
        let Some((major, minor)) = fields.next().and_then(|d| d.split_once(':')) else {
            continue;
        };
        for field in fields {
            let Some((k, v)) = field.split_once('=') else {
                continue;
            };
            let op = match k {
                "rbytes" => "Read",
                "wbytes" => "Write",
                _ => continue,
            };
            if let (Ok(major), Ok(minor), Ok(value)) =
                (major.parse::<u32>(), minor.parse::<u32>(), v.parse::<u64>())
            {
                devices.push(json!({"major":major,"minor":minor,"op":op,"value":value}));
            }
        }
    }
    devices
}

struct Source {
    proc: PathBuf,
    group: PathBuf,
    start: String,
    cgroup: String,
    id: String,
    name: String,
}
fn starttime(path: &Path) -> io::Result<String> {
    // Field 22, after a parenthesized comm that may contain spaces or ')'.
    let stat = fs::read_to_string(path.join("stat"))?;
    stat.rsplit_once(')')
        .and_then(|(_, s)| s.split_whitespace().nth(19))
        .map(str::to_owned)
        .ok_or_else(|| io::Error::other("missing process start time"))
}
impl Source {
    fn new(c: &Value) -> Result<Self> {
        let proc = PathBuf::from(format!("/proc/{}", pid(c)?));
        let start = starttime(&proc)?;
        let cgroup = fs::read_to_string(proc.join("cgroup"))?;
        let path = cgroup
            .lines()
            .find_map(|s| s.strip_prefix("0::/"))
            .filter(|s| !s.is_empty() && !s.split('/').any(|v| matches!(v, ".." | "")))
            .ok_or_else(|| unsupported("expected private cgroup v2"))?;
        let group = Path::new("/sys/fs/cgroup").join(path);
        Ok(Self {
            proc,
            group,
            start,
            cgroup,
            id: string(&c["Id"]).into(),
            name: string(&c["Name"]).into(),
        })
    }
    fn sample(&self, previous: &Value) -> Result<Value> {
        let read = |key: &str| fs::read_to_string(self.group.join(key));
        let number = |key: &str| -> Result<u64> { read(key)?.trim().parse().map_err(internal) };
        let cpu = read("cpu.stat")?;
        let cpu = counters(&cpu);
        let ns = |key: &str| {
            cpu.get(key)
                .copied()
                .unwrap_or_default()
                .saturating_mul(1000)
        };
        let stat = fs::read_to_string("/proc/stat")?;
        let ticks: u128 = stat
            .lines()
            .next()
            .unwrap_or_default()
            .split_whitespace()
            .skip(1)
            .take(8)
            .filter_map(|s| s.parse::<u128>().ok())
            .sum();
        // SAFETY: sysconf reads a constant and takes no pointer arguments.
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        if hz <= 0 {
            return Err(internal("invalid clock frequency"));
        }
        let system = (ticks * 1_000_000_000 / hz as u128) as u64;
        let online = stat
            .lines()
            .filter(|s| {
                s.strip_prefix("cpu")
                    .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_digit()))
            })
            .count();
        let meminfo = fs::read_to_string("/proc/meminfo")?;
        let host = counters(&meminfo)
            .get("MemTotal:")
            .copied()
            .unwrap_or_default()
            * 1024;
        let limit = read("memory.max")?
            .trim()
            .parse::<u64>()
            .unwrap_or(host)
            .min(host);
        let now = OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .map_err(internal)?;
        let data = json!({
            "id":self.id,"name":self.name,"read":now,"preread":previous["read"].as_str().unwrap_or("0001-01-01T00:00:00Z"),
            "cpu_stats":{"cpu_usage":{"total_usage":ns("usage_usec"),"usage_in_kernelmode":ns("system_usec"),
            "usage_in_usermode":ns("user_usec")},"system_cpu_usage":system,"online_cpus":online},
            "precpu_stats":previous.get("cpu_stats").cloned().unwrap_or_else(||json!({})),
            "memory_stats":{"usage":number("memory.current")?,"limit":limit,"stats":counters(&read("memory.stat")?)},
            "pids_stats":{"current":number("pids.current")?,"limit":number("pids.max").unwrap_or(0)},
            "blkio_stats":{"io_service_bytes_recursive":block_io(&read("io.stat").unwrap_or_default())},
            "networks":network(&fs::read_to_string(self.proc.join("net/dev"))?)
        });
        if starttime(&self.proc)? != self.start
            || fs::read_to_string(self.proc.join("cgroup"))? != self.cgroup
        {
            return Err(conflict("container process changed"));
        }
        Ok(data)
    }
}
pub async fn stats(e: Shared, name: &str, q: &Query) -> Result<Response> {
    let streaming = !matches!(q.get("stream"), "0" | "false" | "False");
    if streaming && q.flag("one-shot") {
        return Err(bad("one-shot requires stream=false"));
    }
    let src = Source::new(&e.inspect("container", name).await?)?;
    let mut data = src.sample(&Value::Null)?;
    if !streaming {
        if !q.flag("one-shot") {
            tokio::time::sleep(Duration::from_secs(1)).await;
            data = src.sample(&data)?;
        }
        return Ok(ok(data));
    }
    let (tx, body) = stream::channel();
    tokio::spawn(async move {
        loop {
            if tx.send(Ok(format!("{data}\n").into_bytes())).await.is_err() {
                break;
            }
            tokio::select! {
                _=tx.closed()=>break,
                _=tokio::time::sleep(Duration::from_secs(1))=>()
            }
            let Ok(next) = src.sample(&data) else { break };
            data = next;
        }
    });
    Ok(([(header::CONTENT_TYPE, "application/json")], body).into_response())
}
#[test]
fn kernel_counter_layout() {
    let n = network(
        "lo: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16\n eth0: 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16",
    );
    assert_eq!(n["eth0"]["tx_bytes"], 9);
    assert_eq!(n["eth0"]["rx_packets"], 2);
    assert!(n.get("lo").is_none());
    let io = block_io("8:1 rbytes=25 wbytes=64 rios=3");
    assert_eq!(io.len(), 2);
    assert_eq!(io[1]["op"], "Write");
    assert_eq!(io[1]["value"], 64);
}
