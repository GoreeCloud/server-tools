//! Local resource evidence; no host identifiers or external commands.
use super::{bounded_read, memory_field, parse_snapshot, Snapshot};
use std::fs::File;

fn read(path: &str) -> Option<String> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    bounded_read(File::open(path).ok()?).ok()
}

pub(crate) fn decimal_bp(value: &str) -> Option<u64> {
    let (whole, frac) = value.split_once('.')?;
    if whole.is_empty()
        || frac.len() != 2
        || !whole
            .bytes()
            .chain(frac.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    whole
        .parse::<u64>()
        .ok()?
        .checked_mul(100)?
        .checked_add(frac.parse().ok()?)
}

fn pressure(text: &str) -> Option<u64> {
    let mut rows = text
        .lines()
        .filter(|l| l.split_ascii_whitespace().next() == Some("some"));
    let row = rows.next()?;
    if rows.next().is_some() {
        return None;
    }
    let mut values = row
        .split_ascii_whitespace()
        .filter_map(|v| v.strip_prefix("avg10="));
    let bp = decimal_bp(values.next()?)?;
    if values.next().is_some() || bp > 10000 {
        return None;
    }
    Some(bp)
}

fn load(text: &str) -> Option<[u64; 3]> {
    let mut words = text.split_ascii_whitespace();
    Some([
        decimal_bp(words.next()?)?,
        decimal_bp(words.next()?)?,
        decimal_bp(words.next()?)?,
    ])
}

fn swap(text: &str) -> Option<(u64, u64)> {
    let total = memory_field(text, "SwapTotal:").ok()?;
    let free = memory_field(text, "SwapFree:").ok()?;
    Some((total, total.checked_sub(free)?))
}

fn mem_level(bp: u64) -> &'static str {
    if bp < 500 {
        "critical"
    } else if bp < 1500 {
        "warning"
    } else {
        "normal"
    }
}

pub(crate) fn pressure_level(bp: u64) -> &'static str {
    if bp >= 2000 {
        "critical"
    } else if bp >= 500 {
        "warning"
    } else {
        "normal"
    }
}

pub struct Health {
    snapshot: Snapshot,
    load: Option<[u64; 3]>,
    swap: Option<(u64, u64)>,
    psi: [Option<u64>; 3],
}

impl Health {
    fn available_bp(&self) -> u64 {
        ((u128::from(self.snapshot.memory_available_kib) * 10000)
            / u128::from(self.snapshot.memory_total_kib)) as u64
    }

    pub(crate) fn state(&self) -> &'static str {
        let bp = self.available_bp();
        let memory = mem_level(bp);
        let levels = self.psi.map(|p| p.map(pressure_level).unwrap_or("unknown"));
        let complete =
            self.load.is_some() && self.swap.is_some() && self.psi.iter().all(Option::is_some);
        if memory == "critical" || levels.contains(&"critical") {
            "critical"
        } else if memory == "warning" || levels.contains(&"warning") {
            "warning"
        } else if !complete {
            "unknown"
        } else {
            "normal"
        }
    }
    pub fn json(&self) -> String {
        let bp = self.available_bp();
        let memory = mem_level(bp);
        let levels = self.psi.map(|p| p.map(pressure_level).unwrap_or("unknown"));
        let complete =
            self.load.is_some() && self.swap.is_some() && self.psi.iter().all(Option::is_some);
        let overall = self.state();
        let num = |x: Option<u64>| x.map(|v| v.to_string()).unwrap_or_else(|| "null".into());
        let loads = self
            .load
            .map(|x| format!("[{},{},{}]", x[0], x[1], x[2]))
            .unwrap_or_else(|| "null".into());
        let swaps = self
            .swap
            .map(|(t, u)| format!(r#"{{"total_kib":{t},"used_kib":{u}}}"#))
            .unwrap_or_else(|| "null".into());
        format!(
            r#"{{"schema":1,"scope":"local_kernel_view","policy":"pulse-preview-v1","state":"{overall}","coverage":"{}","memory_available_bp":{bp},"memory_state":"{memory}","load_hundredths":{loads},"swap":{swaps},"psi_some_avg10_bp":{{"cpu":{},"memory":{},"io":{}}},"psi_state":{{"cpu":"{}","memory":"{}","io":"{}"}},"identity_included":false,"remediation_performed":false}}"#,
            if complete { "complete" } else { "partial" },
            num(self.psi[0]),
            num(self.psi[1]),
            num(self.psi[2]),
            levels[0],
            levels[1],
            levels[2]
        )
    }
}

pub fn health() -> Option<Health> {
    let mem = read("/proc/meminfo")?;
    let uptime = read("/proc/uptime")?;
    let snapshot = parse_snapshot(
        &mem,
        &uptime,
        std::thread::available_parallelism().ok()?.get(),
    )
    .ok()?;
    Some(Health {
        snapshot,
        load: read("/proc/loadavg").as_deref().and_then(load),
        swap: swap(&mem),
        psi: [
            "/proc/pressure/cpu",
            "/proc/pressure/memory",
            "/proc/pressure/io",
        ]
        .map(|p| read(p).as_deref().and_then(pressure)),
    })
}

#[derive(Debug, PartialEq, Eq)]
pub struct Network {
    interfaces: u64,
    rx_bytes: u64,
    tx_bytes: u64,
    rx_errors: u64,
    tx_errors: u64,
    rx_drops: u64,
    tx_drops: u64,
}
fn parse_network(s: &str) -> Option<Network> {
    let mut lines = s.lines();
    if !lines.next()?.contains("Receive") || !lines.next()?.contains("bytes") {
        return None;
    }
    let mut n = Network {
        interfaces: 0,
        rx_bytes: 0,
        tx_bytes: 0,
        rx_errors: 0,
        tx_errors: 0,
        rx_drops: 0,
        tx_drops: 0,
    };
    let mut seen = std::collections::BTreeSet::new();
    for line in lines {
        let (name, values) = line.rsplit_once(':')?;
        let name = name.trim();
        if name.is_empty() || name.len() > 255 || !seen.insert(name) || seen.len() > 1024 {
            return None;
        }
        let values = values
            .split_ascii_whitespace()
            .map(str::parse::<u64>)
            .collect::<Result<Vec<_>, _>>()
            .ok()?;
        if values.len() != 16 {
            return None;
        }
        if name == "lo" {
            continue;
        }
        n.interfaces += 1;
        n.rx_bytes = n.rx_bytes.checked_add(values[0])?;
        n.rx_errors = n.rx_errors.checked_add(values[2])?;
        n.rx_drops = n.rx_drops.checked_add(values[3])?;
        n.tx_bytes = n.tx_bytes.checked_add(values[8])?;
        n.tx_errors = n.tx_errors.checked_add(values[10])?;
        n.tx_drops = n.tx_drops.checked_add(values[11])?;
    }
    if seen.is_empty() {
        return None;
    }
    Some(n)
}
impl Network {
    pub fn json(&self) -> String {
        format!(
            r#"{{"schema":1,"scope":"local_network_namespace","interfaces_excluding_loopback":{},"rx_bytes":{},"tx_bytes":{},"rx_errors":{},"tx_errors":{},"rx_drops":{},"tx_drops":{},"counter_kind":"cumulative_interface_sum","identity_included":false}}"#,
            self.interfaces,
            self.rx_bytes,
            self.tx_bytes,
            self.rx_errors,
            self.tx_errors,
            self.rx_drops,
            self.tx_drops
        )
    }
}
pub fn network() -> Option<Network> {
    parse_network(&read("/proc/net/dev")?)
}

#[cfg(test)]
mod tests {
    use super::*;
    const HEAD:&str="Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n";
    fn row(name: &str, rx: u64) -> String {
        format!("{name}: {rx} 1 2 3 0 0 0 0 5 1 6 7 0 0 0 0\n")
    }
    fn fixture(psi: [Option<u64>; 3], avail: u64) -> Health {
        Health {
            snapshot: Snapshot {
                memory_total_kib: 10000,
                memory_available_kib: avail,
                uptime_seconds: 1,
                parallelism: 1,
            },
            load: Some([1, 2, 3]),
            swap: Some((0, 0)),
            psi,
        }
    }
    #[test]
    fn decimals() {
        assert_eq!(decimal_bp("12.34"), Some(1234));
        for s in ["NaN", "-1.00", "0.1", "1.000", "18446744073709551615.99"] {
            assert!(decimal_bp(s).is_none());
        }
    }
    #[test]
    fn psi_valid() {
        assert_eq!(
            pressure("some avg10=2.50 avg60=0.00 avg300=0.00 total=1\nfull avg10=0.00"),
            Some(250)
        );
    }
    #[test]
    fn psi_bad() {
        for s in [
            "full avg10=1.00",
            "some avg10=101.00",
            "some avg10=1.00 avg10=2.00",
            "some avg10=1.00\nsome avg10=2.00",
        ] {
            assert!(pressure(s).is_none());
        }
    }
    #[test]
    fn load_valid() {
        assert_eq!(load("1.00 2.50 0.10 1/3 10"), Some([100, 250, 10]));
        assert!(load("1.00 2.00").is_none());
    }
    #[test]
    fn swap_bounds() {
        assert_eq!(swap("SwapTotal: 10 kB\nSwapFree: 8 kB"), Some((10, 2)));
        assert!(swap("SwapTotal: 1 kB\nSwapFree: 2 kB").is_none());
    }
    #[test]
    fn policy_boundaries() {
        assert_eq!(mem_level(499), "critical");
        assert_eq!(mem_level(500), "warning");
        assert_eq!(mem_level(1500), "normal");
        assert_eq!(pressure_level(499), "normal");
        assert_eq!(pressure_level(500), "warning");
        assert_eq!(pressure_level(2000), "critical");
    }
    #[test]
    fn unknown_not_normal() {
        assert!(fixture([None, Some(0), Some(0)], 9000)
            .json()
            .contains("\"state\":\"unknown\""));
    }
    #[test]
    fn critical_with_partial() {
        assert!(fixture([None, Some(2000), Some(0)], 9000)
            .json()
            .contains("\"state\":\"critical\""));
    }
    #[test]
    fn normal_complete() {
        assert!(fixture([Some(0); 3], 9000)
            .json()
            .contains("\"state\":\"normal\""));
    }
    #[test]
    fn net_aggregate() {
        let n = parse_network(&format!(
            "{HEAD}{}{}{}",
            row("lo", 100),
            row("eth0", 10),
            row("private", 20)
        ))
        .unwrap();
        assert_eq!(n.interfaces, 2);
        assert_eq!(n.rx_bytes, 30);
        assert_eq!(n.tx_errors, 12);
        assert!(!n.json().contains("private"));
    }
    #[test]
    fn net_overflow() {
        assert!(parse_network(&format!("{HEAD}{}{}", row("a", u64::MAX), row("b", 1))).is_none());
    }
    #[test]
    fn net_duplicate() {
        assert!(parse_network(&format!("{HEAD}{}{}", row("a", 1), row("a", 2))).is_none());
    }
    #[test]
    fn net_malformed() {
        assert!(parse_network(&format!("{HEAD}a: 1 2")).is_none());
    }
    #[test]
    fn net_loopback_only() {
        assert_eq!(
            parse_network(&format!("{HEAD}{}", row("lo", 100)))
                .unwrap()
                .interfaces,
            0
        );
    }
}
