//! Privacy-minimized process inventory; no process names or identifiers emitted.
#[cfg(target_os = "linux")]
mod linux {
    use rustix::fs::{fstatfs, open, openat, Dir, Mode, OFlags};
    use std::{collections::BTreeMap, fs::File, io::Read};
    const MAX_ENTRIES: usize = 8192;
    const MAX_PROCESSES: usize = 4096;
    fn parse_pid(s: &[u8]) -> Option<u32> {
        let t = std::str::from_utf8(s).ok()?;
        let n = t.parse::<u32>().ok()?;
        (n > 0 && n.to_string() == t).then_some(n)
    }
    fn tail(bytes: &[u8], pid: u32) -> Option<Vec<&str>> {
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
        Some(tail.split_ascii_whitespace().collect())
    }
    fn parse(bytes: &[u8], pid: u32) -> Option<(usize, u64)> {
        let parts = tail(bytes, pid)?;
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
    const FLAGS: OFlags = OFlags::RDONLY
        .union(OFlags::CLOEXEC)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::DIRECTORY);
    fn proc_root() -> Option<File> {
        let root = File::from(open("/proc", FLAGS, Mode::empty()).ok()?);
        (fstatfs(&root).ok()?.f_type == 0x9fa0).then_some(root)
    }
    fn scan<T>(
        root: &File,
        parser: impl Fn(&[u8], u32) -> Option<T>,
    ) -> Option<BTreeMap<u32, Option<T>>> {
        let mut rows = BTreeMap::new();
        for (idx, entry) in Dir::read_from(root).ok()?.enumerate() {
            if idx >= MAX_ENTRIES {
                return None;
            }
            let entry = entry.ok()?;
            let name = entry.file_name();
            let Some(pid) = parse_pid(name.to_bytes()) else {
                continue;
            };
            if rows.len() >= MAX_PROCESSES || rows.contains_key(&pid) {
                return None;
            }
            let v = (|| {
                let dir = openat(root, name, FLAGS, Mode::empty()).ok()?;
                if fstatfs(&dir).ok()?.f_type != 0x9fa0 {
                    return None;
                }
                let fd = openat(
                    &dir,
                    "stat",
                    OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
                    Mode::empty(),
                )
                .ok()?;
                if fstatfs(&fd).ok()?.f_type != 0x9fa0 {
                    return None;
                }
                let mut bytes = Vec::new();
                File::from(fd).take(4097).read_to_end(&mut bytes).ok()?;
                if bytes.len() > 4096 {
                    return None;
                }
                parser(&bytes, pid)
            })();
            rows.insert(pid, v);
        }
        if rows.is_empty() {
            return None;
        }
        Some(rows)
    }
    pub fn inspect() -> Option<String> {
        let mut s = Summary::default();
        for v in scan(&proc_root()?, parse)?.into_values() {
            s.add(v)?;
        }
        Some(s.json())
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Resource {
        start: u64,
        ticks: u64,
        virtual_bytes: u64,
        rss_pages: u64,
    }
    fn resource(bytes: &[u8], pid: u32) -> Option<Resource> {
        let parts = tail(bytes, pid)?;
        if parts.len() < 22 {
            return None;
        }
        fn number(s: &str) -> Option<u64> {
            let n = s.parse::<u64>().ok()?;
            (n.to_string() == s).then_some(n)
        }
        Some(Resource {
            start: number(parts[19])?,
            ticks: number(parts[11])?.checked_add(number(parts[12])?)?,
            virtual_bytes: number(parts[20])?,
            rss_pages: number(parts[21])?,
        })
    }
    type Resources = BTreeMap<u32, Option<Resource>>;
    #[derive(Clone, Copy)]
    struct Units {
        page_bytes: u64,
        ticks_per_second: u64,
    }
    impl Units {
        fn new(page_bytes: u64, ticks_per_second: u64) -> Option<Self> {
            if !(512..=1024 * 1024).contains(&page_bytes)
                || !page_bytes.is_power_of_two()
                || !(1..=1_000_000).contains(&ticks_per_second)
            {
                return None;
            }
            Some(Self {
                page_bytes,
                ticks_per_second,
            })
        }
        fn rss_bytes(self, pages: u64) -> Option<u64> {
            pages.checked_mul(self.page_bytes)
        }
        fn cpu(self, ticks: u64, elapsed: u128) -> Option<(u64, u64)> {
            if !(500..=5000).contains(&elapsed) {
                return None;
            }
            let ticks = u128::from(ticks);
            let hz = u128::from(self.ticks_per_second);
            let ns = u64::try_from(ticks * 1_000_000_000 / hz).ok()?;
            let bp = u64::try_from(ticks * 10_000_000 / (hz * elapsed)).ok()?;
            Some((ns, bp))
        }
    }
    fn resource_report(
        first: &Resources,
        second: &Resources,
        elapsed: u128,
        units: Units,
    ) -> Option<String> {
        if !(500..=5000).contains(&elapsed) || first.is_empty() || second.is_empty() {
            return None;
        }
        let first_observed = first.values().flatten().count();
        let second_observed = second.values().flatten().count();
        if second_observed == 0 {
            return None;
        }
        let (mut rss, mut virtual_bytes, mut ticks) = (0u64, 0u64, 0u64);
        let (mut comparable, mut regressed, mut matched) = (0usize, 0usize, 0usize);
        for (pid, v) in second {
            let Some(v) = v else { continue };
            rss = rss.checked_add(v.rss_pages)?;
            virtual_bytes = virtual_bytes.checked_add(v.virtual_bytes)?;
            if let Some(Some(old)) = first.get(pid) {
                if old.start == v.start {
                    matched += 1;
                    if let Some(delta) = v.ticks.checked_sub(old.ticks) {
                        ticks = ticks.checked_add(delta)?;
                        comparable += 1;
                    } else {
                        regressed += 1;
                    }
                }
            }
        }
        let first_unavailable = first.len() - first_observed;
        let second_unavailable = second.len() - second_observed;
        let first_unmatched = first_observed - matched;
        let second_unmatched = second_observed - matched;
        let state = if comparable > 0
            && first_unavailable == 0
            && second_unavailable == 0
            && first_unmatched == 0
            && second_unmatched == 0
            && regressed == 0
        {
            "observed"
        } else {
            "partial"
        };
        let delta = if comparable == 0 {
            "null".into()
        } else {
            ticks.to_string()
        };
        let rss_bytes = units.rss_bytes(rss)?;
        let (cpu_ns, cpu_bp) = if comparable == 0 {
            ("null".to_owned(), "null".to_owned())
        } else {
            let (ns, bp) = units.cpu(ticks, elapsed)?;
            (ns.to_string(), bp.to_string())
        };
        Some(format!(
            r#"{{"schema":1,"scope":"visible_procfs_process_leaders","state":"{state}","requested_interval_ms":500,"scan_start_interval_ms":{elapsed},"first_visible":{},"second_visible":{},"first_observed":{first_observed},"second_observed":{second_observed},"first_unavailable":{first_unavailable},"second_unavailable":{second_unavailable},"first_unmatched":{first_unmatched},"second_unmatched":{second_unmatched},"matched_pid_start_ticks":{matched},"comparable_cpu_entries":{comparable},"regressed_cpu_entries":{regressed},"cpu_ticks_delta":{delta},"clock_ticks_per_second":{},"page_size_bytes":{},"comparable_cpu_time_ns":{cpu_ns},"one_core_equivalent_bp_estimate":{cpu_bp},"cpu_estimate_uses_scan_start_interval":true,"whole_host_cpu_utilization_verified":false,"second_rss_pages_sum":{rss},"second_rss_bytes_sum":{rss_bytes},"second_virtual_bytes_sum":{virtual_bytes},"shared_memory_may_double_count":true,"rss_approximate":true,"atomic_snapshot":false,"complete_host_visibility_verified":false,"process_identity_authenticated":false,"process_identifiers_included":false,"command_lines_read":false,"environment_read":false,"external_command_used":false}}"#,
            first.len(),
            second.len(),
            units.ticks_per_second,
            units.page_bytes
        ))
    }
    pub fn resources() -> Option<String> {
        let units = Units::new(
            u64::try_from(rustix::param::page_size()).ok()?,
            rustix::param::clock_ticks_per_second(),
        )?;
        let root = proc_root()?;
        let start = std::time::Instant::now();
        let first = scan(&root, resource)?;
        std::thread::sleep(std::time::Duration::from_millis(500));
        let elapsed = start.elapsed().as_millis();
        if elapsed > 5000 {
            return None;
        }
        let second = scan(&root, resource)?;
        resource_report(&first, &second, elapsed, units)
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        fn test_units() -> Units {
            Units::new(4096, 100).unwrap()
        }
        #[test]
        fn normalized_units() {
            let u = test_units();
            assert_eq!(u.rss_bytes(3), Some(12288));
            assert_eq!(u.cpu(50, 500), Some((500_000_000, 10_000)));
            assert_eq!(u.cpu(150, 500), Some((1_500_000_000, 30_000)));
            assert_eq!(u.cpu(0, 500), Some((0, 0)));
            assert_eq!(Units::new(65536, 250).unwrap().rss_bytes(3), Some(196608));
            assert_eq!(
                Units::new(4096, 300).unwrap().cpu(1, 501),
                Some((3_333_333, 66))
            );
            assert!(u.cpu(u64::MAX, 500).is_none());
            assert!(u.rss_bytes(u64::MAX).is_none());
            assert!(u.cpu(1, 0).is_none());
            for (p, h) in [
                (0, 100),
                (4095, 100),
                (4096, 0),
                (4096, u64::MAX),
                (u64::MAX, 100),
            ] {
                assert!(Units::new(p, h).is_none());
            }
        }
        fn resource_row(
            start: &str,
            user: &str,
            system: &str,
            virtual_bytes: &str,
            rss: &str,
        ) -> Vec<u8> {
            let mut parts = vec!["0"; 22];
            parts[0] = "S";
            parts[11] = user;
            parts[12] = system;
            parts[17] = "1";
            parts[19] = start;
            parts[20] = virtual_bytes;
            parts[21] = rss;
            format!("12 (a) tricky) {}\n", parts.join(" ")).into_bytes()
        }
        #[test]
        fn resource_fields() {
            let row = resource_row("22", "4", "5", "8192", "2");
            assert_eq!(
                resource(&row, 12),
                Some(Resource {
                    start: 22,
                    ticks: 9,
                    virtual_bytes: 8192,
                    rss_pages: 2
                })
            );
            for row in [
                resource_row("01", "4", "5", "8192", "2"),
                resource_row("1", "18446744073709551615", "1", "8192", "2"),
                resource_row("1", "4", "5", "8192", "-1"),
                resource_row("1", "4", "5", "+8192", "2"),
            ] {
                assert!(resource(&row, 12).is_none());
            }
        }
        #[test]
        fn resource_changes() {
            let a = Resource {
                start: 1,
                ticks: 10,
                virtual_bytes: 8,
                rss_pages: 2,
            };
            let b = Resource { ticks: 15, ..a };
            let c = Resource { start: 2, ..b };
            let first = BTreeMap::from([(1, Some(a)), (2, Some(a)), (3, Some(b)), (4, None)]);
            let second = BTreeMap::from([
                (1, Some(b)),
                (2, Some(c)),
                (3, Some(a)),
                (5, Some(b)),
                (6, None),
            ]);
            let s = resource_report(&first, &second, 500, test_units()).unwrap();
            for field in [
                r#""state":"partial""#,
                r#""cpu_ticks_delta":5"#,
                r#""comparable_cpu_time_ns":50000000"#,
                r#""one_core_equivalent_bp_estimate":1000"#,
                r#""second_rss_bytes_sum":32768"#,
                r#""matched_pid_start_ticks":2"#,
                r#""comparable_cpu_entries":1"#,
                r#""regressed_cpu_entries":1"#,
                r#""first_unmatched":1"#,
                r#""second_unmatched":2"#,
                r#""second_rss_pages_sum":8"#,
                r#""second_virtual_bytes_sum":32"#,
            ] {
                assert!(s.contains(field), "{field}");
            }
            assert!(resource_report(&first, &second, 499, test_units()).is_none());
            assert!(resource_report(&first, &second, 5001, test_units()).is_none());
            assert!(
                resource_report(&first, &BTreeMap::from([(1, None)]), 500, test_units()).is_none()
            );
        }
        #[test]
        fn resource_no_match_and_overflow() {
            let a = Resource {
                start: 1,
                ticks: 10,
                virtual_bytes: 8,
                rss_pages: 2,
            };
            let first = BTreeMap::from([(1, Some(a))]);
            let second = BTreeMap::from([(2, Some(a))]);
            assert!(resource_report(&first, &second, 500, test_units())
                .unwrap()
                .contains(r#""cpu_ticks_delta":null"#));
            let no_match = resource_report(&first, &second, 500, test_units()).unwrap();
            assert!(no_match.contains(r#""comparable_cpu_time_ns":null"#));
            assert!(no_match.contains(r#""one_core_equivalent_bp_estimate":null"#));
            let max = Resource {
                rss_pages: u64::MAX,
                ..a
            };
            assert!(resource_report(
                &first,
                &BTreeMap::from([(1, Some(max)), (2, Some(a))]),
                500,
                test_units()
            )
            .is_none());
            assert!(resource_report(&first, &first, 500, test_units())
                .unwrap()
                .contains(r#""state":"observed""#));
        }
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
pub use linux::{inspect, resources};
#[cfg(not(target_os = "linux"))]
pub fn inspect() -> Option<String> {
    None
}

#[cfg(not(target_os = "linux"))]
pub fn resources() -> Option<String> {
    None
}
