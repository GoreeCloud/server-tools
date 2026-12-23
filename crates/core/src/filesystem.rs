//! Native fixed-root filesystem capacity via a reviewed safe syscall interface.
#[derive(Debug, PartialEq, Eq)]
struct Capacity {
    total: u64,
    used: u64,
    available: u64,
    reserved: u64,
    percent: u64,
}
fn capacity(fragment: u64, blocks: u64, free: u64, available: u64) -> Option<Capacity> {
    if fragment == 0 || blocks == 0 || free > blocks || available > free {
        return None;
    }
    let total = fragment.checked_mul(blocks)?;
    let used = fragment.checked_mul(blocks - free)?;
    let available_bytes = fragment.checked_mul(available)?;
    let reserved = fragment.checked_mul(free - available)?;
    let denominator = used.checked_add(available_bytes)?;
    if denominator == 0 {
        return None;
    }
    let percent = (u128::from(used) * 100).div_ceil(u128::from(denominator)) as u64;
    Some(Capacity {
        total,
        used,
        available: available_bytes,
        reserved,
        percent,
    })
}
impl Capacity {
    fn json(&self) -> String {
        let state = if self.percent >= 95 {
            "critical"
        } else if self.percent >= 85 {
            "warning"
        } else {
            "normal"
        };
        format!(
            r#"{{"schema":1,"scope":"root_filesystem_native","policy":"storage-preview-v1","state":"{state}","total_bytes":{},"used_bytes":{},"available_bytes":{},"free_not_available_bytes":{},"use_percent":{},"source":"statvfs","external_command_used":false,"local_filesystem_verified":false,"identity_included":false,"remediation_performed":false}}"#,
            self.total, self.used, self.available, self.reserved, self.percent
        )
    }
}
fn root() -> Option<Capacity> {
    #[cfg(target_os = "linux")]
    {
        let s = rustix::fs::statvfs("/").ok()?;
        capacity(s.f_frsize, s.f_blocks, s.f_bfree, s.f_bavail)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}
pub fn inspect() -> Option<String> {
    Some(root()?.json())
}
/// Use percent and available bytes of the root filesystem.
pub(crate) fn root_use() -> Option<(u64, u64)> {
    root().map(|c| (c.percent, c.available))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reserved() {
        assert_eq!(
            capacity(4096, 100, 20, 10),
            Some(Capacity {
                total: 409600,
                used: 327680,
                available: 40960,
                reserved: 40960,
                percent: 89
            })
        );
    }
    #[test]
    fn full() {
        assert_eq!(capacity(1, 100, 0, 0).unwrap().percent, 100);
    }
    #[test]
    fn empty() {
        assert_eq!(capacity(1, 100, 100, 100).unwrap().percent, 0);
    }
    #[test]
    fn invalid() {
        for (f, t, b, a) in [
            (0, 1, 1, 1),
            (1, 0, 0, 0),
            (1, 10, 11, 1),
            (1, 10, 9, 10),
            (1, 10, 10, 0),
            (u64::MAX, 2, 1, 1),
        ] {
            assert!(capacity(f, t, b, a).is_none());
        }
    }
    #[test]
    fn threshold() {
        for (u, s) in [(84, "normal"), (85, "warning"), (95, "critical")] {
            assert!(capacity(1, 100, 100 - u, 100 - u)
                .unwrap()
                .json()
                .contains(&format!("\"state\":\"{s}\"")));
        }
    }
    #[test]
    fn no_overflow_percent() {
        assert_eq!(capacity(1, u64::MAX, 1, 1).unwrap().percent, 100);
    }
}
