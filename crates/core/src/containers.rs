//! Bounded resource evidence for this process's visible cgroup v2.
use crate::bounded_read;
use std::{
    fs::File,
    path::{Path, PathBuf},
};
const ROOT: &str = "/sys/fs/cgroup";
fn read(p: &Path) -> Option<String> {
    bounded_read(File::open(p).ok()?).ok()
}
fn number(s: &str) -> Option<u64> {
    let t = s.strip_suffix('\n')?;
    let n = t.parse::<u64>().ok()?;
    if n.to_string() == t {
        Some(n)
    } else {
        None
    }
}
fn limit(s: &str) -> Option<Limit> {
    if s == "max\n" {
        Some(Limit::Max)
    } else {
        number(s).map(Limit::Finite)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Limit {
    Max,
    Finite(u64),
}
fn membership(s: &str) -> Option<PathBuf> {
    let p = s.strip_prefix("0::")?.strip_suffix('\n')?;
    if p.len() > 1024 || !p.starts_with('/') {
        return None;
    }
    let mut dir = PathBuf::from(ROOT);
    if p == "/" {
        return Some(dir);
    }
    for c in p[1..].split('/') {
        if c.is_empty()
            || c == "."
            || c == ".."
            || c.len() > 255
            || !c
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-@:+".contains(&b))
        {
            return None;
        }
        dir.push(c);
    }
    Some(dir)
}
fn mount_ok(s: &str) -> bool {
    let mut count = 0;
    for line in s.lines() {
        let Some((a, b)) = line.split_once(" - ") else {
            return false;
        };
        let fields: Vec<_> = a.split_ascii_whitespace().collect();
        if fields.len() < 6 {
            return false;
        }
        if fields[4] == ROOT {
            if fields[3] != "/" || b.split_ascii_whitespace().next() != Some("cgroup2") {
                return false;
            }
            count += 1;
        } else if fields[4].starts_with("/sys/fs/cgroup/") {
            return false;
        }
    }
    count == 1
}
fn usage(s: &str) -> Option<u64> {
    let mut v = None;
    for l in s.lines() {
        if let Some(n) = l.strip_prefix("usage_usec ") {
            if v.is_some() {
                return None;
            }
            v = Some(number(&format!("{n}\n"))?);
        }
    }
    v
}
fn limit_json(v: Option<Limit>) -> String {
    match v {
        Some(Limit::Finite(n)) => format!(r#"{{"kind":"finite","value":{n}}}"#),
        Some(Limit::Max) => r#"{"kind":"unlimited_at_current_level","value":null}"#.into(),
        None => r#"{"kind":"unknown","value":null}"#.into(),
    }
}
fn num(v: Option<u64>) -> String {
    v.map(|n| n.to_string()).unwrap_or_else(|| "null".into())
}
pub fn inspect() -> Option<String> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let mount = read(Path::new("/proc/self/mountinfo"))?;
    if !mount_ok(&mount) {
        return None;
    }
    let before = read(Path::new("/proc/self/cgroup"))?;
    let dir = membership(&before)?;
    let value = |name| read(&dir.join(name));
    let mem = value("memory.current").and_then(|s| number(&s));
    let memmax = value("memory.max").and_then(|s| limit(&s));
    let pids = value("pids.current").and_then(|s| number(&s));
    let pidsmax = value("pids.max").and_then(|s| limit(&s));
    let cpu = value("cpu.stat").and_then(|s| usage(&s));
    if read(Path::new("/proc/self/cgroup"))? != before
        || read(Path::new("/proc/self/mountinfo"))? != mount
    {
        return None;
    }
    let observed = [
        mem.is_some(),
        memmax.is_some(),
        pids.is_some(),
        pidsmax.is_some(),
        cpu.is_some(),
    ]
    .into_iter()
    .filter(|v| *v)
    .count();
    let state = if observed == 5 {
        "observed"
    } else if observed == 0 {
        "unavailable"
    } else {
        "partial"
    };
    Some(format!(
        r#"{{"schema":1,"scope":"current_process_visible_cgroup_v2","state":"{state}","metrics_observed":{observed},"metrics_expected":5,"memory_current_bytes":{},"memory_max":{},"pids_current":{},"pids_max":{},"cpu_usage_usec_cumulative":{},"identity_included":false,"effective_ancestor_limits_assessed":false,"container_identity_verified":false,"runtime_inventory_performed":false,"atomic_snapshot":false,"remediation_performed":false}}"#,
        num(mem),
        limit_json(memmax),
        num(pids),
        limit_json(pidsmax),
        num(cpu)
    ))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn membership_valid() {
        assert_eq!(
            membership("0::/user.slice/app.scope\n"),
            Some(PathBuf::from("/sys/fs/cgroup/user.slice/app.scope"))
        );
        assert_eq!(membership("0::/\n"), Some(PathBuf::from(ROOT)));
    }
    #[test]
    fn membership_reject() {
        for s in [
            "0::/../a\n",
            "0::/a//b\n",
            "0::/a/.\n",
            "0::/a/\n",
            "0::/a\n1:x:/b\n",
            "0::relative\n",
            "0::/a\\b\n",
        ] {
            assert!(membership(s).is_none());
        }
    }
    #[test]
    fn mount() {
        let s = "1 0 0:1 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n";
        assert!(mount_ok(s));
        assert!(!mount_ok(&s.replace(" / /sys", " /sub /sys")));
        assert!(!mount_ok(&s.replace("cgroup2", "tmpfs")));
        assert!(!mount_ok(&format!("{s}{s}")));
        assert!(!mount_ok(&format!(
            "{s}2 1 0:2 / /sys/fs/cgroup/a rw - tmpfs tmpfs rw\n"
        )));
    }
    #[test]
    fn values() {
        assert_eq!(number("42\n"), Some(42));
        assert_eq!(limit("max\n"), Some(Limit::Max));
        assert_eq!(limit("0\n"), Some(Limit::Finite(0)));
        for x in ["-1\n", "01\n", "1", "1\n2\n", "18446744073709551616\n"] {
            assert!(number(x).is_none());
        }
    }
    #[test]
    fn usage_unique() {
        assert_eq!(usage("usage_usec 10\nuser_usec 6\n"), Some(10));
        assert!(usage("usage_usec 10\nusage_usec 11\n").is_none());
        assert!(usage("user_usec 6\n").is_none());
    }
}
