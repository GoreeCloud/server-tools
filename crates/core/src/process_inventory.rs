//! Privacy-minimized process inventory; no process names or identifiers emitted.
#[cfg(target_os = "linux")]
mod linux {
    use rustix::fs::{open, openat, Dir, Mode, OFlags};
    use std::{collections::BTreeSet, fs::File, io::Read};
    const MAX_ENTRIES: usize = 8192;
    const MAX_PROCESSES: usize = 4096;
    fn parse_pid(s: &[u8]) -> Option<u32> {
        let t = std::str::from_utf8(s).ok()?;
        let n = t.parse::<u32>().ok()?;
        (n > 0 && n.to_string() == t).then_some(n)
    }
    fn parse(bytes: &[u8], pid: u32) -> Option<(usize, u64)> {
        let prefix = format!("{pid} (");
        if !bytes.starts_with(prefix.as_bytes()) || bytes.last() != Some(&b'\n') {
            return None;
        }
        // comm can contain spaces, closing parentheses, newlines and invalid UTF-8.
        let end = bytes.windows(2).rposition(|p| p == b") ")?;
        if end < prefix.len() {
            return None;
        }
        let tail = std::str::from_utf8(&bytes[end + 2..]).ok()?;
        let parts: Vec<_> = tail.split_ascii_whitespace().collect();
        if parts.len() < 20 {
            return None;
        }
        let state = match parts[0] {
            "R" => 0,
            "S" => 1,
            "D" => 2,
            "T" | "t" => 3,
            "Z" => 4,
            "I" => 5,
            _ => 6,
        };
        // Field 20 (num_threads), with state (field 3) at index 0.
        let n = parts[17].parse::<u64>().ok()?;
        if n == 0 || n.to_string() != parts[17] {
            return None;
        }
        Some((state, n))
    }
    #[derive(Default)]
    struct Summary {
        seen: usize,
        observed: usize,
        states: [usize; 7],
        threads: u64,
        unavailable: usize,
    }
    impl Summary {
        fn add(&mut self, v: Option<(usize, u64)>) -> Option<()> {
            self.seen += 1;
            if let Some((s, n)) = v {
                self.observed += 1;
                self.states[s] += 1;
                self.threads = self.threads.checked_add(n)?;
            } else {
                self.unavailable += 1;
            }
            Some(())
        }
        fn json(&self) -> String {
            let [r, s, d, t, z, i, o] = self.states;
            let state = if self.observed == 0 {
                "unavailable"
            } else if self.unavailable > 0 || o > 0 {
                "partial"
            } else {
                "observed"
            };
            format!(
                r#"{{"schema":1,"scope":"visible_procfs_process_leaders","state":"{state}","visible_entries":{},"observed_entries":{},"unavailable_entries":{},"running_or_runnable":{r},"sleeping":{s},"uninterruptible":{d},"stopped_or_traced":{t},"zombie":{z},"idle":{i},"other_state":{o},"observed_thread_count_sum":{},"atomic_snapshot":false,"complete_host_visibility_verified":false,"process_identifiers_included":false,"command_lines_read":false,"environment_read":false,"external_command_used":false}}"#,
                self.seen, self.observed, self.unavailable, self.threads
            )
        }
    }
    pub fn inspect() -> Option<String> {
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::DIRECTORY;
        let root = open("/proc", flags, Mode::empty()).ok()?;
        let mut iter = Dir::read_from(&root).ok()?;
        let mut ids = BTreeSet::new();
        let mut s = Summary::default();
        for (idx, entry) in (&mut iter).enumerate() {
            if idx >= MAX_ENTRIES {
                return None;
            }
            let entry = entry.ok()?;
            let name = entry.file_name();
            let Some(pid) = parse_pid(name.to_bytes()) else {
                continue;
            };
            if ids.len() >= MAX_PROCESSES || !ids.insert(pid) {
                return None;
            }
            let v = (|| {
                let dir = openat(&root, name, flags, Mode::empty()).ok()?;
                let fd = openat(
                    &dir,
                    "stat",
                    OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
                    Mode::empty(),
                )
                .ok()?;
                let mut bytes = Vec::new();
                File::from(fd).take(4097).read_to_end(&mut bytes).ok()?;
                if bytes.len() > 4096 {
                    return None;
                }
                parse(&bytes, pid)
            })();
            s.add(v)?;
        }
        if s.seen == 0 {
            return None;
        }
        Some(s.json())
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        fn row(name: &[u8], state: &str, n: &str) -> Vec<u8> {
            let mut b = b"12 (".to_vec();
            b.extend_from_slice(name);
            b.extend_from_slice(
                format!(") {state} {} {n} 0 123\n", vec!["0"; 16].join(" ")).as_bytes(),
            );
            b
        }
        #[test]
        fn tricky_comm() {
            assert_eq!(parse(&row(b"a) \xff\nb", "R", "3"), 12), Some((0, 3)));
        }
        #[test]
        fn states() {
            for (i, c) in ["R", "S", "D", "T", "Z", "I", "Q"].into_iter().enumerate() {
                assert_eq!(parse(&row(b"x", c, "1"), 12), Some((i, 1)));
            }
            assert_eq!(parse(&row(b"x", "t", "1"), 12), Some((3, 1)));
        }
        #[test]
        fn malformed() {
            assert!(parse(&row(b"x", "R", "0"), 12).is_none());
            assert!(parse(&row(b"x", "R", "1"), 13).is_none());
            assert!(parse(b"12 (x) R\n", 12).is_none());
        }
        #[test]
        fn pid_bounds() {
            for x in [b"0".as_slice(), b"01", b"-1", b"../2", b"4294967296"] {
                assert!(parse_pid(x).is_none());
            }
            assert_eq!(parse_pid(b"123"), Some(123));
        }
        #[test]
        fn partial() {
            let mut s = Summary::default();
            s.add(Some((4, 1))).unwrap();
            s.add(None).unwrap();
            assert!(s.json().contains("\"state\":\"partial\""));
            assert_eq!(s.seen, s.observed + s.unavailable);
        }
        #[test]
        fn overflow() {
            let mut s = Summary::default();
            s.add(Some((0, u64::MAX))).unwrap();
            assert!(s.add(Some((0, 1))).is_none());
        }
    }
}
#[cfg(target_os = "linux")]
pub use linux::inspect;
#[cfg(not(target_os = "linux"))]
pub fn inspect() -> Option<String> {
    None
}
