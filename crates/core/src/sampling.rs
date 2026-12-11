//! Native bounded interval and mount evidence.
use crate::bounded_read;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    time::{Duration, Instant},
};
fn read(path: &str) -> Option<String> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    bounded_read(File::open(path).ok()?).ok()
}
fn integer(s: &str) -> Option<u64> {
    let n = s.parse::<u64>().ok()?;
    (n.to_string() == s).then_some(n)
}
fn numbers<'a>(w: impl Iterator<Item = &'a str>) -> Option<Vec<u64>> {
    w.map(integer).collect()
}
type Cpu = [u64; 10];
fn cpus(s: &str) -> Option<BTreeMap<String, Cpu>> {
    let mut m = BTreeMap::new();
    for line in s.lines() {
        let mut w = line.split_ascii_whitespace();
        let Some(k) = w.next() else {
            continue;
        };
        if k != "cpu" && k.strip_prefix("cpu").is_none_or(|n| integer(n).is_none()) {
            continue;
        }
        let v: Cpu = numbers(w)?.try_into().ok()?;
        if v[8] > v[0] || v[9] > v[1] || m.insert(k.into(), v).is_some() || m.len() > 4097 {
            return None;
        }
    }
    if m.contains_key("cpu") && m.len() > 1 {
        Some(m)
    } else {
        None
    }
}
fn cpu_delta(a: &BTreeMap<String, Cpu>, b: &BTreeMap<String, Cpu>) -> Option<[u128; 4]> {
    if a.keys().ne(b.keys()) {
        return None;
    }
    for (k, v) in a {
        if v.iter().zip(b.get(k)?).any(|(x, y)| *x > *y) {
            return None;
        }
    }
    let x = a.get("cpu")?;
    let y = b.get("cpu")?;
    let mut d = [0u128; 8];
    for i in 0..8 {
        d[i] = u128::from(y[i].checked_sub(x[i])?);
    }
    let total = d.iter().sum::<u128>();
    if total == 0 {
        return None;
    }
    let idle = d[3];
    let wait = d[4];
    let steal = d[7];
    let active = total - idle - wait - steal;
    Some([
        active * 10000 / total,
        idle * 10000 / total,
        wait * 10000 / total,
        steal * 10000 / total,
    ])
}
fn interval(start: Instant) -> Option<u128> {
    let ms = start.elapsed().as_millis();
    (500..=5000).contains(&ms).then_some(ms)
}
pub fn cpu_sample() -> Option<String> {
    let a = cpus(&read("/proc/stat")?)?;
    let start = Instant::now();
    std::thread::sleep(Duration::from_millis(500));
    let b = cpus(&read("/proc/stat")?)?;
    let elapsed = interval(start)?;
    let [active, idle, wait, steal] = cpu_delta(&a, &b)?;
    Some(format!(
        r#"{{"schema":1,"scope":"visible_kernel_cpu_counters","elapsed_ms":{elapsed},"requested_interval_ms":500,"logical_cpu_rows":{},"active_bp":{active},"idle_bp":{idle},"iowait_bp":{wait},"steal_bp":{steal},"guest_counted_twice":false,"iowait_reliable":false,"cgroup_budget_assessed":false,"external_command_used":false,"identity_included":false}}"#,
        a.len() - 1
    ))
}
type Disk = BTreeMap<(u64, u64, String), [u64; 4]>;
type DiskRows = BTreeMap<(u64, u64, String), Vec<u64>>;
fn disk_rows(s: &str) -> Option<DiskRows> {
    let mut m = DiskRows::new();
    let mut ids = BTreeSet::new();
    for l in s.lines() {
        let mut w = l.split_ascii_whitespace();
        let major = integer(w.next()?)?;
        let minor = integer(w.next()?)?;
        let name = w.next()?;
        if name.len() > 255 || name.is_empty() || !ids.insert((major, minor)) {
            return None;
        }
        let v = numbers(w)?;
        if !matches!(v.len(), 11 | 15 | 17)
            || m.insert((major, minor, name.into()), v).is_some()
            || m.len() > 2048
        {
            return None;
        }
    }
    (!m.is_empty()).then_some(m)
}
fn disks(s: &str) -> Option<Disk> {
    Some(
        disk_rows(s)?
            .into_iter()
            .map(|(k, v)| (k, [v[0], v[2], v[4], v[6]]))
            .collect(),
    )
}
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct DiskObservation {
    // Sort by transferred bytes, then only reportable values (never identity).
    bytes: u128,
    reads: u128,
    writes: u128,
    read_bytes: u128,
    write_bytes: u128,
    read_ms: u128,
    write_ms: u128,
    busy_ms: u128,
    weighted_ms: u128,
    inflight: u128,
}
fn disk_observations(a: &DiskRows, b: &DiskRows) -> Option<Vec<DiskObservation>> {
    if a.is_empty() || a.keys().ne(b.keys()) {
        return None;
    }
    let mut rows = Vec::new();
    for (key, v) in a {
        let w = b.get(key)?;
        if v.len() != w.len() {
            return None;
        }
        let mut d = Vec::new();
        for (i, (x, y)) in v.iter().zip(w).enumerate() {
            d.push(u128::from(if i == 8 { *y } else { y.checked_sub(*x)? }));
        }
        let row = DiskObservation {
            bytes: (d[2] + d[6]) * 512,
            reads: d[0],
            writes: d[4],
            read_bytes: d[2] * 512,
            write_bytes: d[6] * 512,
            read_ms: d[3],
            write_ms: d[7],
            busy_ms: d[9],
            weighted_ms: d[10],
            inflight: d[8],
        };
        if d.iter().any(|n| *n > 0) {
            rows.push(row);
        }
    }
    rows.sort_unstable_by(|a, b| b.cmp(a));
    Some(rows)
}
fn ratio(n: u128, d: u128, scale: u128) -> String {
    if d == 0 {
        "null".into()
    } else {
        (n * scale / d).to_string()
    }
}
fn disk_performance_report(a: &DiskRows, b: &DiskRows, elapsed: u128) -> Option<String> {
    if !(500..=5000).contains(&elapsed) {
        return None;
    }
    let rows = disk_observations(a, b)?;
    let mut values = Vec::new();
    for r in rows.iter().take(8) {
        values.push(format!(r#"{{"read_operations_delta":{},"write_operations_delta":{},"read_bytes_delta":{},"write_bytes_delta":{},"read_bytes_per_second_estimate":{},"write_bytes_per_second_estimate":{},"read_time_ms_delta":{},"write_time_ms_delta":{},"read_time_per_completion_us_estimate":{},"write_time_per_completion_us_estimate":{},"io_busy_ms_delta":{},"busy_bp_estimate":{},"weighted_io_ms_delta":{},"mean_inflight_milli_estimate":{},"second_inflight":{}}}"#,r.reads,r.writes,r.read_bytes,r.write_bytes,r.read_bytes*1000/elapsed,r.write_bytes*1000/elapsed,r.read_ms,r.write_ms,ratio(r.read_ms,r.reads,1000),ratio(r.write_ms,r.writes,1000),r.busy_ms,r.busy_ms*10000/elapsed,r.weighted_ms,r.weighted_ms*1000/elapsed,r.inflight));
    }
    Some(format!(
        r#"{{"schema":1,"scope":"visible_block_device_rows","requested_interval_ms":500,"elapsed_ms":{elapsed},"rows_observed":{},"active_rows":{},"rows_reported":{},"rows_omitted":{},"ranked_by":"read_write_bytes_delta_descending","rows":[{}],"layered_devices_may_double_count":true,"physical_device_throughput_verified":false,"physical_device_utilization_verified":false,"device_identity_verified":false,"identity_included":false,"cross_sample_row_linkage_supported":false,"atomic_snapshot":false,"external_command_used":false,"io_generated":false}}"#,
        a.len(),
        rows.len(),
        values.len(),
        rows.len() - values.len(),
        values.join(",")
    ))
}
pub fn disk_performance() -> Option<String> {
    let a = disk_rows(&read("/proc/diskstats")?)?;
    let start = Instant::now();
    std::thread::sleep(Duration::from_millis(500));
    let b = disk_rows(&read("/proc/diskstats")?)?;
    disk_performance_report(&a, &b, interval(start)?)
}
fn disk_delta(a: &Disk, b: &Disk) -> Option<[u128; 4]> {
    if a.keys().ne(b.keys()) {
        return None;
    }
    let mut d = [0u128; 4];
    for (k, v) in a {
        let w = b.get(k)?;
        for i in 0..4 {
            d[i] += u128::from(w[i].checked_sub(v[i])?);
        }
    }
    Some(d)
}
pub fn disk_sample() -> Option<String> {
    let a = disks(&read("/proc/diskstats")?)?;
    let start = Instant::now();
    std::thread::sleep(Duration::from_millis(500));
    let b = disks(&read("/proc/diskstats")?)?;
    let elapsed = interval(start)?;
    let [r, rs, w, ws] = disk_delta(&a, &b)?;
    Some(format!(
        r#"{{"schema":1,"scope":"visible_block_device_row_sum","elapsed_ms":{elapsed},"requested_interval_ms":500,"rows_observed":{},"read_operations_delta":{r},"write_operations_delta":{w},"read_bytes_delta":{},"write_bytes_delta":{},"read_bytes_per_second_estimate":{},"write_bytes_per_second_estimate":{},"layered_devices_may_double_count":true,"physical_device_throughput_verified":false,"device_identity_verified":false,"identity_included":false,"external_command_used":false}}"#,
        a.len(),
        rs * 512,
        ws * 512,
        rs * 512 * 1000 / elapsed,
        ws * 512 * 1000 / elapsed
    ))
}
#[derive(Debug, PartialEq, Eq)]
struct Mounts {
    total: usize,
    ro: usize,
    rw: usize,
    nosuid: usize,
    nodev: usize,
    noexec: usize,
    root: usize,
}
fn mounts(s: &str) -> Option<Mounts> {
    let mut m = Mounts {
        total: 0,
        ro: 0,
        rw: 0,
        nosuid: 0,
        nodev: 0,
        noexec: 0,
        root: 0,
    };
    let mut ids = BTreeSet::new();
    for l in s.lines() {
        let (a, b) = l.split_once(" - ")?;
        let f: Vec<_> = a.split_ascii_whitespace().collect();
        let g: Vec<_> = b.split_ascii_whitespace().collect();
        if f.len() < 6
            || g.len() != 3
            || !ids.insert(integer(f[0])?)
            || integer(f[1]).is_none()
            || !f[3].starts_with('/')
            || !f[4].starts_with('/')
        {
            return None;
        }
        let (major, minor) = f[2].split_once(':')?;
        integer(major)?;
        integer(minor)?;
        let opts: BTreeSet<_> = f[5].split(',').collect();
        match (opts.contains("ro"), opts.contains("rw")) {
            (true, false) => m.ro += 1,
            (false, true) => m.rw += 1,
            _ => return None,
        }
        m.nosuid += usize::from(opts.contains("nosuid"));
        m.nodev += usize::from(opts.contains("nodev"));
        m.noexec += usize::from(opts.contains("noexec"));
        m.root += usize::from(f[4] == "/");
        m.total += 1;
        if m.total > 4096 {
            return None;
        }
    }
    (m.total > 0 && m.root > 0).then_some(m)
}
pub fn mount_summary() -> Option<String> {
    let m = mounts(&read("/proc/self/mountinfo")?)?;
    Some(format!(
        r#"{{"schema":1,"scope":"current_mount_namespace","mount_rows":{},"per_mount_read_only":{},"per_mount_read_write":{},"nosuid_rows":{},"nodev_rows":{},"noexec_rows":{},"root_mountpoint_rows":{},"capacity_assessed":false,"security_compliance_verified":false,"paths_included":false,"sources_included":false,"external_command_used":false}}"#,
        m.total, m.ro, m.rw, m.nosuid, m.nodev, m.noexec, m.root
    ))
}
#[cfg(test)]
mod tests {
    use super::*;
    fn cpu(a: u64, b: u64) -> String {
        format!("cpu {a} 0 0 {b} 0 0 0 0 0 0\ncpu0 {a} 0 0 {b} 0 0 0 0 0 0\n")
    }
    #[test]
    fn cpu_known() {
        let a = cpus(&cpu(10, 10)).unwrap();
        let b = cpus(&cpu(12, 18)).unwrap();
        assert_eq!(cpu_delta(&a, &b), Some([2000, 8000, 0, 0]));
    }
    #[test]
    fn cpu_discontinuities() {
        let a = cpus(&cpu(10, 10)).unwrap();
        assert!(cpu_delta(&a, &a).is_none());
        assert!(cpu_delta(&a, &cpus(&cpu(9, 12)).unwrap()).is_none());
        assert!(cpu_delta(&a, &cpus(&cpu(12, 18).replace("cpu0", "cpu1")).unwrap()).is_none());
    }
    #[test]
    fn cpu_guest() {
        let a = cpus(&cpu(10, 10)).unwrap();
        let b = cpus("cpu 12 0 0 18 0 0 0 0 2 0\ncpu0 12 0 0 18 0 0 0 0 2 0\n").unwrap();
        assert_eq!(cpu_delta(&a, &b), Some([2000, 8000, 0, 0]));
    }
    #[test]
    fn cpu_malformed() {
        assert!(cpus("cpu 1 2 3\n").is_none());
        assert!(cpus(&format!("{}{}", cpu(1, 1), cpu(1, 1))).is_none());
    }
    fn disk(name: &str, n: u64) -> String {
        format!("8 0 {name} {n} 0 {n} 0 {n} 0 {n} 0 0 0 0\n")
    }
    #[test]
    fn disk_known() {
        let a = disks(&disk("a", 1)).unwrap();
        let b = disks(&disk("a", 3)).unwrap();
        assert_eq!(disk_delta(&a, &b), Some([2, 2, 2, 2]));
    }
    #[test]
    fn disk_discontinuity() {
        let a = disks(&disk("a", 3)).unwrap();
        assert!(disk_delta(&a, &disks(&disk("a", 2)).unwrap()).is_none());
        assert!(disk_delta(&a, &disks(&disk("b", 4)).unwrap()).is_none());
    }
    #[test]
    fn disk_malformed() {
        assert!(disks("8 0 a 1 2").is_none());
        assert!(disks(&format!("{}{}", disk("a", 1), disk("b", 1))).is_none());
    }
    #[test]
    fn performance_arithmetic_and_order() {
        let a =
            disk_rows("8 0 private-a 0 0 0 0 0 0 0 0 2 0 0\n8 1 private-b 0 0 0 0 0 0 0 0 0 0 0\n")
                .unwrap();
        let b = disk_rows(
            "8 0 private-a 2 0 4 10 1 0 2 7 0 250 750\n8 1 private-b 0 0 0 0 1 0 10 3 1 100 150\n",
        )
        .unwrap();
        let r = disk_observations(&a, &b).unwrap();
        assert_eq!(r[0].bytes, 5120);
        assert_eq!(r[1].bytes, 3072);
        let s = disk_performance_report(&a, &b, 500).unwrap();
        for f in [
            r#""read_time_per_completion_us_estimate":5000"#,
            r#""busy_bp_estimate":5000"#,
            r#""mean_inflight_milli_estimate":1500"#,
            r#""write_time_per_completion_us_estimate":7000"#,
        ] {
            assert!(s.contains(f), "{f}");
        }
        assert!(!s.contains("private-"));
        assert!(disk_performance_report(&a, &b, 499).is_none());
        assert!(disk_observations(&b, &a).is_none());
    }
    #[test]
    fn performance_limits_and_layout() {
        let a = disk_rows("8 0 a 0 0 0 0 0 0 0 0 0 0 0\n").unwrap();
        let b = disk_rows("8 0 a 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n").unwrap();
        assert!(disk_observations(&a, &b).is_none());
        assert!(disk_observations(&a, &a).unwrap().is_empty());
        assert_eq!(ratio(1, 0, 1000), "null");
        let before = (0..10)
            .map(|i| format!("8 {i} a{i} 0 0 0 0 0 0 0 0 0 0 0\n"))
            .collect::<Vec<_>>()
            .join("");
        let after = (0..10)
            .map(|i| format!("8 {i} a{i} 1 0 1 1 0 0 0 0 0 1 1\n"))
            .collect::<Vec<_>>()
            .join("");
        let s = disk_performance_report(
            &disk_rows(&before).unwrap(),
            &disk_rows(&after).unwrap(),
            500,
        )
        .unwrap();
        assert!(s.contains(r#""rows_reported":8,"rows_omitted":2"#));
    }
    const M:&str="1 0 8:1 / / rw,relatime - ext4 /dev/private rw\n2 1 0:2 / /private\\040path ro,nosuid,nodev,noexec - tmpfs tmpfs rw\n";
    #[test]
    fn mount_counts() {
        assert_eq!(
            mounts(M),
            Some(Mounts {
                total: 2,
                ro: 1,
                rw: 1,
                nosuid: 1,
                nodev: 1,
                noexec: 1,
                root: 1
            })
        );
    }
    #[test]
    fn mount_reject() {
        for s in [
            "",
            "1 0 8:1 / / ro,rw - ext4 x rw\n",
            "1 0 8:1 / / rw - ext4 x\n",
        ] {
            assert!(mounts(s).is_none());
        }
        assert!(mounts(&format!("{M}{M}")).is_none());
    }
}

type NetRows = BTreeMap<String, [u64; 16]>;
fn net_rows(s: &str) -> Option<NetRows> {
    let mut lines = s.lines();
    let first: Vec<_> = lines.next()?.split('|').map(str::trim).collect();
    if first != ["Inter-", "Receive", "Transmit"] {
        return None;
    }
    let header: Vec<_> = lines
        .next()?
        .split('|')
        .map(|v| v.split_ascii_whitespace().collect::<Vec<_>>())
        .collect();
    if header
        != [
            vec!["face"],
            vec![
                "bytes",
                "packets",
                "errs",
                "drop",
                "fifo",
                "frame",
                "compressed",
                "multicast",
            ],
            vec![
                "bytes",
                "packets",
                "errs",
                "drop",
                "fifo",
                "colls",
                "carrier",
                "compressed",
            ],
        ]
    {
        return None;
    }
    let mut rows = NetRows::new();
    for line in lines {
        let (name, values) = line.rsplit_once(':')?;
        let name = name.trim();
        if name.is_empty()
            || name.len() > 255
            || name
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return None;
        }
        let values: [u64; 16] = numbers(values.split_ascii_whitespace())?.try_into().ok()?;
        if rows.insert(name.into(), values).is_some() || rows.len() > 1024 {
            return None;
        }
    }
    if rows.is_empty() {
        return None;
    }
    rows.remove("lo");
    Some(rows)
}
fn net_delta(a: &NetRows, b: &NetRows) -> Option<[u128; 8]> {
    if a.is_empty() || a.keys().ne(b.keys()) {
        return None;
    }
    let mut delta = [0u128; 8];
    for (k, v) in a {
        let next = b.get(k)?;
        for (i, j) in [0, 1, 2, 3, 8, 9, 10, 11].into_iter().enumerate() {
            delta[i] += u128::from(next[j].checked_sub(v[j])?);
        }
    }
    Some(delta)
}
pub fn network_sample() -> Option<String> {
    let a = net_rows(&read("/proc/net/dev")?)?;
    let start = Instant::now();
    std::thread::sleep(Duration::from_millis(500));
    let b = net_rows(&read("/proc/net/dev")?)?;
    let elapsed = interval(start)?;
    let [rx, rp, re, rd, tx, tp, te, td] = net_delta(&a, &b)?;
    Some(format!(
        r#"{{"schema":1,"scope":"visible_nonloopback_interface_row_sum","elapsed_ms":{elapsed},"requested_interval_ms":500,"interfaces_observed":{},"rx_bytes_delta":{rx},"tx_bytes_delta":{tx},"rx_packets_delta":{rp},"tx_packets_delta":{tp},"rx_errors_delta":{re},"tx_errors_delta":{te},"rx_drops_delta":{rd},"tx_drops_delta":{td},"rx_bytes_per_second_estimate":{},"tx_bytes_per_second_estimate":{},"layered_interfaces_may_double_count":true,"physical_link_throughput_verified":false,"interface_identity_verified":false,"loopback_excluded":true,"identity_included":false,"external_command_used":false,"traffic_generated":false}}"#,
        a.len(),
        rx * 1000 / elapsed,
        tx * 1000 / elapsed
    ))
}
#[cfg(test)]
mod network_tests {
    use super::*;
    const HEAD:&str="Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n";
    fn row(name: &str, n: u64) -> String {
        format!("{name}: {n} {n} {n} {n} 0 0 0 0 {n} {n} {n} {n} 0 0 0 0\n")
    }
    fn fixture(name: &str, n: u64) -> NetRows {
        net_rows(&format!("{HEAD}{}", row(name, n))).unwrap()
    }
    #[test]
    fn deltas() {
        let a = net_rows(&format!(
            "{HEAD}{}{}{}",
            row("a", 1),
            row("b", 2),
            row("lo", 100)
        ))
        .unwrap();
        let b = net_rows(&format!(
            "{HEAD}{}{}{}",
            row("b", 4),
            row("a", 2),
            row("lo", 0)
        ))
        .unwrap();
        assert_eq!(net_delta(&a, &b), Some([3; 8]));
    }
    #[test]
    fn reset_hidden_by_other_interface() {
        let a = net_rows(&format!("{HEAD}{}{}", row("a", 10), row("b", 2))).unwrap();
        let b = net_rows(&format!("{HEAD}{}{}", row("a", 1), row("b", 100))).unwrap();
        assert!(net_delta(&a, &b).is_none());
    }
    #[test]
    fn membership_change() {
        assert!(net_delta(&fixture("a", 1), &fixture("b", 2)).is_none());
    }
    #[test]
    fn loopback_only() {
        let a = fixture("lo", 1);
        assert!(net_delta(&a, &a).is_none());
    }
    #[test]
    fn zero_traffic() {
        let a = fixture("a", 1);
        assert_eq!(net_delta(&a, &a), Some([0; 8]));
    }
    #[test]
    fn wide_sum() {
        let a = net_rows(&format!("{HEAD}{}{}", row("a", 0), row("b", 0))).unwrap();
        let b = net_rows(&format!(
            "{HEAD}{}{}",
            row("a", u64::MAX),
            row("b", u64::MAX)
        ))
        .unwrap();
        assert_eq!(net_delta(&a, &b), Some([u128::from(u64::MAX) * 2; 8]));
    }
    #[test]
    fn malformed() {
        for s in [
            format!("{HEAD}a: 1 2\n"),
            format!("{HEAD}{}{}", row("a", 1), row("a", 2)),
            format!("{HEAD}{}", row("a b", 1)),
            format!("{}{}", HEAD.replace("Receive", "Wrong"), row("a", 1)),
        ] {
            assert!(net_rows(&s).is_none());
        }
    }
}
