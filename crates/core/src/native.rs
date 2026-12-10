//! Native, scoped alternatives to common server diagnostic commands.
use crate::{bounded_read, memory_field};
use std::fs::File;
fn read(path: &str) -> Option<String> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    bounded_read(File::open(path).ok()?).ok()
}
fn mem(s: &str) -> Option<[u64; 6]> {
    let t = memory_field(s, "MemTotal:").ok()?;
    let a = memory_field(s, "MemAvailable:").ok()?;
    let f = memory_field(s, "MemFree:").ok()?;
    let st = memory_field(s, "SwapTotal:").ok()?;
    let sf = memory_field(s, "SwapFree:").ok()?;
    if t == 0 || a > t || f > t || sf > st {
        return None;
    }
    Some([t, a, f, t - a, st, st - sf])
}
pub fn memory() -> Option<String> {
    let [t, a, f, u, st, su] = mem(&read("/proc/meminfo")?)?;
    Some(format!(
        r#"{{"schema":1,"scope":"local_kernel_view","memory_total_kib":{t},"memory_available_kib":{a},"memory_free_kib":{f},"memory_used_total_minus_available_kib":{u},"swap_total_kib":{st},"swap_used_kib":{su},"external_command_used":false,"cgroup_budget_assessed":false}}"#
    ))
}
fn field(s: &str, key: &str) -> Option<u64> {
    let mut rows = s.lines().filter_map(|l| {
        let mut w = l.split_ascii_whitespace();
        if w.next() == Some(key) {
            Some(w)
        } else {
            None
        }
    });
    let mut row = rows.next()?;
    let n = row.next()?.parse::<u64>().ok()?;
    if row.next().is_some() || rows.next().is_some() {
        return None;
    }
    Some(n)
}
fn process(s: &str) -> Option<[u64; 4]> {
    Some([
        field(s, "procs_running")?,
        field(s, "procs_blocked")?,
        field(s, "processes")?,
        field(s, "ctxt")?,
    ])
}
pub fn processes() -> Option<String> {
    let [r, b, p, c] = process(&read("/proc/stat")?)?;
    Some(format!(
        r#"{{"schema":1,"scope":"local_kernel_view","runnable_threads":{r},"io_blocked_tasks":{b},"forks_since_boot":{p},"context_switches_since_boot":{c},"rates_calculated":false,"process_identity_included":false,"external_command_used":false}}"#
    ))
}
fn inuse(s: &str, kind: &str) -> Option<u64> {
    let mut rows = s.lines().filter_map(|l| {
        let mut w = l.split_ascii_whitespace();
        if w.next() == Some(kind) {
            Some(w)
        } else {
            None
        }
    });
    let mut row = rows.next()?;
    if rows.next().is_some() {
        return None;
    }
    let mut found = None;
    let mut seen = std::collections::BTreeSet::new();
    while let Some(key) = row.next() {
        let value = row.next()?.parse::<u64>().ok()?;
        if !seen.insert(key) {
            return None;
        }
        if key == "inuse" {
            found = Some(value);
        }
    }
    found
}
pub fn sockets() -> Option<String> {
    let v4 = read("/proc/net/sockstat")?;
    let tcp = inuse(&v4, "TCP:")?;
    let udp = inuse(&v4, "UDP:")?;
    let v6 = read("/proc/net/sockstat6");
    let tcp6 = v6.as_deref().and_then(|s| inuse(s, "TCP6:"));
    let udp6 = v6.as_deref().and_then(|s| inuse(s, "UDP6:"));
    let num = |n: Option<u64>| n.map(|v| v.to_string()).unwrap_or_else(|| "null".into());
    Some(format!(
        r#"{{"schema":1,"scope":"visible_network_namespace_sockstat","tcp4_inuse":{tcp},"udp4_inuse":{udp},"tcp6_inuse":{},"udp6_inuse":{},"ipv6_observed":{},"atomic_snapshot":false,"connection_inventory_performed":false,"addresses_included":false,"external_command_used":false}}"#,
        num(tcp6),
        num(udp6),
        tcp6.is_some() && udp6.is_some()
    ))
}
pub fn matrix() -> String {
    r#"{"schema":1,"policy":"replacement-scope-v1","replacements":[{"legacy":"free","command":"resource memory","coverage":"native_selected_metrics"},{"legacy":"uptime / nproc","command":"host snapshot","coverage":"native_selected_metrics"},{"legacy":"vmstat / top","command":"process summary","coverage":"native_selected_metrics"},{"legacy":"ss -s","command":"network sockets","coverage":"native_selected_metrics"},{"legacy":"ip -s link","command":"network inspect","coverage":"native_selected_metrics"},{"legacy":"df","command":"storage native","coverage":"native_selected_metrics","legacy_adapter_retained":"storage inspect"},{"legacy":"systemctl","command":"service inspect","coverage":"legacy_adapter"},{"legacy":"journalctl","command":"logs inspect","coverage":"legacy_adapter"},{"legacy":"dpkg-query","command":"update native","coverage":"native_selected_metrics","legacy_adapter_retained":"update inspect"},{"legacy":"sha256sum","command":"proof capture","coverage":"native_selected_workflow"},{"legacy":"mpstat","command":"resource cpu-sample","coverage":"native_selected_metrics"},{"legacy":"iostat","command":"storage io-sample","coverage":"native_selected_metrics"},{"legacy":"findmnt","command":"storage mounts","coverage":"native_selected_metrics"},{"legacy":"ps","command":"process inventory","coverage":"native_selected_metrics"},{"legacy":"sar -n DEV","command":"network rate","coverage":"native_selected_metrics"}],"drop_in_compatible":false,"production_cutover_authorized":false,"legacy_removal_authorized":false}"#.into()
}
#[cfg(test)]
mod tests {
    use super::*;
    const M: &str =
        "MemTotal: 100 kB\nMemAvailable: 70 kB\nMemFree: 20 kB\nSwapTotal: 10 kB\nSwapFree: 3 kB\n";
    #[test]
    fn memory_fields() {
        assert_eq!(mem(M), Some([100, 70, 20, 30, 10, 7]));
        assert!(mem(&M.replace("70 kB", "101 kB")).is_none());
        assert!(mem(&format!("{M}MemFree: 1 kB\n")).is_none());
    }
    #[test]
    fn swap_invalid() {
        assert!(mem(&M.replace("3 kB", "11 kB")).is_none());
    }
    #[test]
    fn process_fields() {
        assert_eq!(
            process("cpu 1 2 3\nprocs_running 2\nprocs_blocked 0\nprocesses 42\nctxt 100\n"),
            Some([2, 0, 42, 100])
        );
    }
    #[test]
    fn process_reject() {
        for s in [
            "ctxt 1 2",
            "ctxt -1",
            "ctxt 1\nctxt 2",
            "ctxt 18446744073709551616",
        ] {
            assert!(field(s, "ctxt").is_none());
        }
    }
    #[test]
    fn sockets_fields() {
        assert_eq!(
            inuse(
                "TCP: inuse 9 orphan 0 tw 1 alloc 10 mem 2\nUDP: inuse 3 mem 1\n",
                "TCP:"
            ),
            Some(9)
        );
        assert_eq!(inuse("TCP6: inuse 0\n", "TCP6:"), Some(0));
    }
    #[test]
    fn sockets_reject() {
        for s in [
            "TCP: inuse 1 inuse 2",
            "TCP: inuse 1 mem",
            "TCP: inuse -1",
            "TCP: inuse 1\nTCP: inuse 2",
            "TCP: alloc 1",
        ] {
            assert!(inuse(s, "TCP:").is_none());
        }
    }
    #[test]
    fn matrix_scope() {
        let s = matrix();
        assert!(s.contains("\"legacy_removal_authorized\":false"));
        assert!(s.contains("\"drop_in_compatible\":false"));
    }
}
