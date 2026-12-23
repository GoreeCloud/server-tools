#![forbid(unsafe_code)]
use std::io::{self, Read};
pub mod admin;
pub mod agent;
pub mod attention;
pub mod config;
pub mod containers;
pub mod cross;
pub mod data;
pub mod diagnostics;
pub mod endpoint;
pub mod evidence;
pub mod filesystem;
pub mod fleet;
pub mod history;
pub mod native;
pub mod process_inventory;
pub mod readiness;
pub mod repair;
pub mod restart;
pub mod sampling;
pub mod security;
pub mod service_cgroups;
pub mod tasks;
pub mod units;
pub mod updates;

pub const SCHEMA: u32 = 1;
pub const MAX_INPUT: u64 = 65_536;

#[derive(Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub memory_total_kib: u64,
    pub memory_available_kib: u64,
    pub uptime_seconds: u64,
    pub parallelism: usize,
}

pub fn bounded_read(reader: impl Read) -> io::Result<String> {
    let mut data = Vec::new();
    reader.take(MAX_INPUT + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_INPUT {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "input limit exceeded",
        ));
    }
    String::from_utf8(data).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8"))
}

fn memory_field(text: &str, name: &str) -> Result<u64, &'static str> {
    let mut value = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(name) {
            if value.is_some() {
                return Err("duplicate memory field");
            }
            let mut parts = rest.split_ascii_whitespace();
            let n = parts
                .next()
                .ok_or("missing memory value")?
                .parse::<u64>()
                .map_err(|_| "invalid memory value")?;
            if parts.next() != Some("kB") || parts.next().is_some() {
                return Err("invalid memory unit");
            }
            value = Some(n);
        }
    }
    value.ok_or("missing memory field")
}

pub fn parse_snapshot(
    mem: &str,
    uptime: &str,
    parallelism: usize,
) -> Result<Snapshot, &'static str> {
    let total = memory_field(mem, "MemTotal:")?;
    let available = memory_field(mem, "MemAvailable:")?;
    if total == 0 || available > total || parallelism == 0 {
        return Err("inconsistent resource values");
    }
    let first = uptime
        .split_ascii_whitespace()
        .next()
        .ok_or("missing uptime")?;
    let (whole, fraction) = first.split_once('.').ok_or("invalid uptime")?;
    if whole.is_empty()
        || fraction.is_empty()
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|x| x.is_ascii_digit())
    {
        return Err("invalid uptime");
    }
    let uptime_seconds = whole.parse().map_err(|_| "invalid uptime")?;
    Ok(Snapshot {
        memory_total_kib: total,
        memory_available_kib: available,
        uptime_seconds,
        parallelism,
    })
}

pub fn snapshot() -> Result<Snapshot, &'static str> {
    if !cfg!(target_os = "linux") {
        return Err("unsupported platform");
    }
    let read = |path| {
        let file = std::fs::File::open(path).map_err(|_| "procfs unavailable")?;
        bounded_read(file).map_err(|_| "procfs read failed")
    };
    let mem = read("/proc/meminfo")?;
    let up = read("/proc/uptime")?;
    let cpus = std::thread::available_parallelism()
        .map_err(|_| "parallelism unavailable")?
        .get();
    parse_snapshot(&mem, &up, cpus)
}

impl Snapshot {
    pub fn json(&self) -> String {
        format!(
            r#"{{"schema":{},"scope":"local_kernel_view","memory_total_kib":{},"memory_available_kib":{},"uptime_seconds":{},"available_parallelism":{},"identity_included":false}}"#,
            SCHEMA,
            self.memory_total_kib,
            self.memory_available_kib,
            self.uptime_seconds,
            self.parallelism
        )
    }
}

pub struct Capability {
    pub id: &'static str,
    pub command: &'static str,
}

pub const CAPABILITIES: &[Capability] = &[
    Capability {
        id: "server.attention",
        command: "attention",
    },
    Capability {
        id: "server.service.failures",
        command: "service failures",
    },
    Capability {
        id: "server.service.timers",
        command: "service timers",
    },
    Capability {
        id: "server.host.restart-check",
        command: "host restart-check",
    },
    Capability {
        id: "server.resource.pressure",
        command: "resource pressure",
    },
    Capability {
        id: "server.storage.performance",
        command: "storage performance",
    },
    Capability {
        id: "server.process.resources",
        command: "process resources",
    },
    Capability {
        id: "server.service.cgroups",
        command: "service cgroups",
    },
    Capability {
        id: "server.update.native",
        command: "update native",
    },
    Capability {
        id: "server.task.lineage",
        command: "task lineage",
    },
    Capability {
        id: "server.task.successor-recover",
        command: "task successor-recover",
    },
    Capability {
        id: "server.task.rollover-plan",
        command: "task rollover-plan",
    },
    Capability {
        id: "server.task.seal",
        command: "task seal",
    },
    Capability {
        id: "server.task.archive-inspect",
        command: "task archive-inspect",
    },
    Capability {
        id: "server.task.successor",
        command: "task successor",
    },
    Capability {
        id: "server.task.capacity",
        command: "task capacity",
    },
    Capability {
        id: "server.task.checkpoint",
        command: "task checkpoint",
    },
    Capability {
        id: "server.task.schedule-set",
        command: "task schedule-set",
    },
    Capability {
        id: "server.task.schedule-status",
        command: "task schedule-status",
    },
    Capability {
        id: "server.task.schedule-tick",
        command: "task schedule-tick",
    },
    Capability {
        id: "server.task.schedule-stop",
        command: "task schedule-stop",
    },
    Capability {
        id: "server.network.rate",
        command: "network rate",
    },
    Capability {
        id: "server.process.inventory",
        command: "process inventory",
    },
    Capability {
        id: "server.storage.native",
        command: "storage native",
    },
    Capability {
        id: "server.resource.cpu-sample",
        command: "resource cpu-sample",
    },
    Capability {
        id: "server.storage.io-sample",
        command: "storage io-sample",
    },
    Capability {
        id: "server.storage.mounts",
        command: "storage mounts",
    },
    Capability {
        id: "server.resource.memory",
        command: "resource memory",
    },
    Capability {
        id: "server.process.summary",
        command: "process summary",
    },
    Capability {
        id: "server.network.sockets",
        command: "network sockets",
    },
    Capability {
        id: "server.tool.matrix",
        command: "tool matrix",
    },
    Capability {
        id: "server.data.inspect",
        command: "data inspect",
    },
    Capability {
        id: "server.fleet.init",
        command: "fleet init",
    },
    Capability {
        id: "server.fleet.stage",
        command: "fleet stage",
    },
    Capability {
        id: "server.fleet.list",
        command: "fleet list",
    },
    Capability {
        id: "server.fleet.retire",
        command: "fleet retire",
    },
    Capability {
        id: "server.container.inspect",
        command: "container inspect",
    },
    Capability {
        id: "server.update.inspect",
        command: "update inspect",
    },
    Capability {
        id: "server.security.audit",
        command: "security audit",
    },
    Capability {
        id: "server.endpoint.check",
        command: "endpoint check",
    },
    Capability {
        id: "server.integration.contract",
        command: "integration contract",
    },
    Capability {
        id: "server.recovery.verify",
        command: "recovery verify",
    },
    Capability {
        id: "server.repair.plan",
        command: "repair plan",
    },
    Capability {
        id: "server.config.init",
        command: "config init",
    },
    Capability {
        id: "server.config.inspect",
        command: "config inspect",
    },
    Capability {
        id: "server.config.checkpoint",
        command: "config checkpoint",
    },
    Capability {
        id: "server.config.diff",
        command: "config diff",
    },
    Capability {
        id: "server.config.set",
        command: "config set",
    },
    Capability {
        id: "server.config.recover",
        command: "config recover",
    },
    Capability {
        id: "server.config.restore-copy",
        command: "config restore-copy",
    },
    Capability {
        id: "server.config.assess",
        command: "config assess",
    },
    Capability {
        id: "server.history.drift",
        command: "history drift",
    },
    Capability {
        id: "server.history.forecast",
        command: "history forecast",
    },
    Capability {
        id: "server.history.init",
        command: "history init",
    },
    Capability {
        id: "server.history.capture",
        command: "history capture",
    },
    Capability {
        id: "server.history.list",
        command: "history list",
    },
    Capability {
        id: "server.history.verify",
        command: "history verify",
    },
    Capability {
        id: "server.history.compare",
        command: "history compare",
    },
    Capability {
        id: "server.history.recover",
        command: "history recover",
    },
    Capability {
        id: "server.task.init",
        command: "task init",
    },
    Capability {
        id: "server.task.list",
        command: "task list",
    },
    Capability {
        id: "server.task.submit",
        command: "task submit",
    },
    Capability {
        id: "server.task.cancel",
        command: "task cancel",
    },
    Capability {
        id: "server.task.run-next",
        command: "task run-next",
    },
    Capability {
        id: "server.task.recover",
        command: "task recover",
    },
    Capability {
        id: "server.preflight.check",
        command: "preflight check",
    },
    Capability {
        id: "server.proof.capture",
        command: "proof capture",
    },
    Capability {
        id: "server.logs.inspect",
        command: "logs inspect",
    },
    Capability {
        id: "server.diagnose",
        command: "diagnose",
    },
    Capability {
        id: "server.storage.inspect",
        command: "storage inspect",
    },
    Capability {
        id: "server.service.inspect",
        command: "service inspect",
    },
    Capability {
        id: "server.storage.growth",
        command: "storage growth",
    },
    Capability {
        id: "server.health.check",
        command: "health check",
    },
    Capability {
        id: "server.network.inspect",
        command: "network inspect",
    },
    Capability {
        id: "server.status",
        command: "status",
    },
    Capability {
        id: "server.doctor",
        command: "doctor",
    },
    Capability {
        id: "server.host.snapshot",
        command: "host snapshot",
    },
    Capability {
        id: "server.capability.list",
        command: "capability list",
    },
];

pub fn capability_json() -> String {
    let values = CAPABILITIES.iter().map(|c| format!(r#"{{"id":"{}","command":"{}","risk":"{}","scope":"local","mesh":"not_qualified"}}"#, c.id,c.command,if c.id.starts_with("server.task.") && !matches!(c.id,"server.task.list"|"server.task.schedule-status"|"server.task.capacity"|"server.task.rollover-plan"|"server.task.archive-inspect"|"server.task.lineage") {"local_queue_write"} else if matches!(c.id,"server.history.init"|"server.history.capture"|"server.history.recover") {"local_history_write"} else if matches!(c.id,"server.config.init"|"server.config.checkpoint"|"server.config.set"|"server.config.recover"|"server.config.restore-copy") {"local_policy_write"} else if c.id=="server.endpoint.check" {"local_connectivity_probe"} else if matches!(c.id,"server.fleet.init"|"server.fleet.stage"|"server.fleet.retire") {"local_fleet_write"} else {"read_only"})).collect::<Vec<_>>().join(",");
    format!(r#"{{"schema":{},"capabilities":[{}]}}"#, SCHEMA, values)
}

#[cfg(test)]
mod tests {
    use super::*;
    const MEM: &str = "MemTotal: 1000 kB\nMemAvailable: 400 kB\n";
    #[test]
    fn valid() {
        let s = parse_snapshot(MEM, "123.45 50.00", 2).unwrap();
        assert_eq!(s.uptime_seconds, 123);
        assert_eq!(s.memory_available_kib, 400);
    }
    #[test]
    fn missing() {
        assert!(parse_snapshot("MemTotal: 1 kB", "1.00", 1).is_err());
    }
    #[test]
    fn duplicate() {
        assert!(parse_snapshot(&format!("{MEM}MemAvailable: 1 kB"), "1.00", 1).is_err());
    }
    #[test]
    fn invalid_unit() {
        assert!(parse_snapshot("MemTotal: 1 MB\nMemAvailable: 1 kB", "1.00", 1).is_err());
    }
    #[test]
    fn impossible_memory() {
        assert!(parse_snapshot("MemTotal: 1 kB\nMemAvailable: 2 kB", "1.00", 1).is_err());
    }
    #[test]
    fn bad_uptime() {
        for x in ["-1.0", "NaN", "1.x", "1.", "", "18446744073709551616.0"] {
            assert!(parse_snapshot(MEM, x, 1).is_err());
        }
    }
    #[test]
    fn zero_cpu() {
        assert!(parse_snapshot(MEM, "1.00", 0).is_err());
    }
    #[test]
    fn bounds() {
        assert!(bounded_read(vec![b'a'; MAX_INPUT as usize + 1].as_slice()).is_err());
        assert_eq!(
            bounded_read(vec![b'a'; MAX_INPUT as usize].as_slice())
                .unwrap()
                .len(),
            MAX_INPUT as usize
        );
    }
    #[test]
    fn invalid_encoding() {
        assert!(bounded_read([255].as_slice()).is_err());
    }
    #[test]
    fn unique_capabilities() {
        let ids = CAPABILITIES
            .iter()
            .map(|c| c.id)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(ids.len(), CAPABILITIES.len());
    }
}
