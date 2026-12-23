//! UpdateFlow restart evidence: does this host need a restart, and what would it lose?
//!
//! Read-only. It never schedules, requests or authorizes a restart.
use crate::bounded_read;
use std::collections::BTreeSet;
use std::path::Path;

const MAX_KERNELS: usize = 128;
const MAX_PACKAGES: usize = 32;

/// Comparable parts of a kernel release such as `6.12.122+deb13-cloud-amd64` or
/// `7.0.0-44-generic`. Only kernels of the same flavour replace each other.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone)]
struct Kernel {
    version: Vec<u64>,
    build: u64,
    suffix: Vec<u64>,
    flavour: String,
    release: String,
}

fn kernel(release: &str) -> Option<Kernel> {
    let ok = |b: u8| b.is_ascii_alphanumeric() || b".+-_~".contains(&b);
    if release.is_empty() || release.len() > 128 || !release.bytes().all(ok) {
        return None;
    }
    let mut parts = release.split('-').peekable();
    let base = parts.next()?;
    let (numbers, extra) = base.split_once('+').unwrap_or((base, ""));
    let version = numbers
        .split('.')
        .map(|n| n.parse().ok())
        .collect::<Option<Vec<u64>>>()?;
    let suffix = extra
        .split(|c: char| !c.is_ascii_digit())
        .filter(|n| !n.is_empty())
        .map(|n| n.parse().ok())
        .collect::<Option<Vec<u64>>>()?;
    let build = match parts.peek().and_then(|p| p.parse().ok()) {
        Some(n) => {
            parts.next();
            n
        }
        None => 0,
    };
    Some(Kernel {
        version,
        build,
        suffix,
        flavour: parts.collect::<Vec<_>>().join("-"),
        release: release.into(),
    })
}

#[derive(Debug, PartialEq, Eq)]
struct Restart {
    running: Kernel,
    /// Newest bootable kernel of the running flavour; `None` when it cannot be known.
    newest: Option<Kernel>,
    running_installed: bool,
    flagged: Option<bool>,
    packages: Vec<String>,
    temporary_bytes: Option<u64>,
    uptime_seconds: Option<u64>,
}

impl Restart {
    fn newer_kernel(&self) -> Option<bool> {
        self.newest.as_ref().map(|n| *n > self.running)
    }
    fn state(&self) -> &'static str {
        match (self.newer_kernel(), self.flagged) {
            (Some(true), _) | (_, Some(true)) => "restart_needed",
            (Some(false), Some(false)) => "no_restart_needed",
            _ => "unknown",
        }
    }
    fn json(&self) -> String {
        let number = |v: Option<u64>| v.map_or_else(|| "null".into(), |v| v.to_string());
        let flag = |v: Option<bool>| v.map_or("null", |v| if v { "true" } else { "false" });
        let packages: Vec<String> = self
            .packages
            .iter()
            .take(MAX_PACKAGES)
            .map(|p| format!("\"{p}\""))
            .collect();
        format!(
            r#"{{"schema":1,"scope":"local_restart_evidence","state":"{}","running_kernel":"{}","newest_installed_kernel":{},"newer_kernel_installed":{},"running_kernel_installed":{},"restart_flag_present":{},"flag_packages":[{}],"flag_packages_omitted":{},"uptime_seconds":{},"temporary_folder_in_memory":{},"temporary_bytes_lost_on_restart":{},"outdated_running_programs_checked":false,"restart_authorized":false,"remediation_performed":false}}"#,
            self.state(),
            self.running.release,
            self.newest
                .as_ref()
                .map_or_else(|| "null".into(), |k| format!("\"{}\"", k.release)),
            flag(self.newer_kernel()),
            self.running_installed,
            flag(self.flagged),
            packages.join(","),
            self.packages.len().saturating_sub(MAX_PACKAGES),
            number(self.uptime_seconds),
            self.temporary_bytes.is_some(),
            number(self.temporary_bytes)
        )
    }
}

/// Bootable kernels only: package removal can leave empty module folders behind.
fn installed(boot: &Path) -> Option<Vec<Kernel>> {
    let mut found = Vec::new();
    for (n, entry) in std::fs::read_dir(boot).ok()?.enumerate() {
        if n > MAX_KERNELS * 8 {
            return None;
        }
        let entry = entry.ok()?;
        let name = entry.file_name();
        let Some(release) = name.to_str().and_then(|n| n.strip_prefix("vmlinuz-")) else {
            continue;
        };
        if !entry.file_type().ok()?.is_file() {
            continue;
        }
        if let Some(k) = kernel(release) {
            found.push(k);
        }
    }
    (found.len() <= MAX_KERNELS).then_some(found)
}

fn flagged(path: &Path) -> Option<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(m) => m.is_file().then_some(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(false),
        Err(_) => None,
    }
}

fn packages(text: &str) -> Vec<String> {
    let ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+.-".contains(&b);
    text.lines()
        .map(str::trim)
        .filter(|p| !p.is_empty() && p.len() <= 128 && p.bytes().all(ok))
        .map(String::from)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn assess(
    release: &str,
    boot: &Path,
    flag: &Path,
    flag_packages: &Path,
    temporary_bytes: Option<u64>,
    uptime_seconds: Option<u64>,
) -> Option<Restart> {
    let running = kernel(release)?;
    let kernels = installed(boot).unwrap_or_default();
    let newest = kernels
        .iter()
        .filter(|k| k.flavour == running.flavour)
        .max()
        .cloned();
    let flagged = flagged(flag);
    let names = if flagged == Some(true) {
        std::fs::File::open(flag_packages)
            .ok()
            .and_then(|f| bounded_read(f).ok())
            .map(|t| packages(&t))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    Some(Restart {
        running_installed: kernels.contains(&running),
        running,
        newest,
        flagged,
        packages: names,
        temporary_bytes,
        uptime_seconds,
    })
}

/// Bytes held by an in-memory `/tmp`, or `None` when `/tmp` survives a restart.
fn temporary_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        const TMPFS_MAGIC: u64 = 0x0102_1994;
        let s = rustix::fs::statfs("/tmp").ok()?;
        if u64::try_from(s.f_type).ok()? != TMPFS_MAGIC {
            return None;
        }
        let used = s.f_blocks.checked_sub(s.f_bfree)?;
        used.checked_mul(u64::try_from(s.f_bsize).ok()?)
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn observe() -> Option<Restart> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let release = bounded_read(std::fs::File::open("/proc/sys/kernel/osrelease").ok()?).ok()?;
    assess(
        release.trim_end_matches('\n'),
        Path::new("/boot"),
        Path::new("/run/reboot-required"),
        Path::new("/run/reboot-required.pkgs"),
        temporary_bytes(),
        crate::snapshot().ok().map(|s| s.uptime_seconds),
    )
}

pub fn check() -> Option<String> {
    Some(observe()?.json())
}

/// State and temporary bytes for the combined attention report.
pub(crate) fn summary() -> Option<(&'static str, Option<u64>)> {
    let r = observe()?;
    Some((r.state(), r.temporary_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    struct Fixture(std::path::PathBuf);
    impl Fixture {
        fn new(name: &str, kernels: &[&str]) -> Self {
            let d = std::env::temp_dir().join(format!("gc-restart-{name}-{}", std::process::id()));
            fs::create_dir(&d).unwrap();
            for k in kernels {
                fs::write(d.join(format!("vmlinuz-{k}")), "").unwrap();
            }
            Self(d)
        }
        fn assess(&self, running: &str) -> Restart {
            let p = |n: &str| self.0.join(n);
            assess(running, &self.0, &p("flag"), &p("pkgs"), None, None).unwrap()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn debian_order_and_flavour() {
        let f = Fixture::new(
            "deb",
            &[
                "6.12.100+deb13-cloud-amd64",
                "6.12.99+deb13-cloud-amd64",
                "6.12.122+deb13-cloud-amd64",
                "6.12.130+deb13-amd64",
            ],
        );
        let r = f.assess("6.12.100+deb13-cloud-amd64");
        // 122 > 100 > 99 numerically, and the newer plain kernel is another flavour.
        assert_eq!(
            r.newest.as_ref().unwrap().release,
            "6.12.122+deb13-cloud-amd64"
        );
        assert_eq!(r.state(), "restart_needed");
        assert!(r.running_installed);
        assert_eq!(
            f.assess("6.12.122+deb13-cloud-amd64").state(),
            "no_restart_needed"
        );
    }
    #[test]
    fn ubuntu_build_number() {
        let f = Fixture::new(
            "ubu",
            &["7.0.0-9-generic", "7.0.0-44-generic", "6.8.0-138-generic"],
        );
        assert_eq!(f.assess("7.0.0-44-generic").state(), "no_restart_needed");
        assert_eq!(f.assess("7.0.0-9-generic").state(), "restart_needed");
    }
    #[test]
    fn removed_running_kernel() {
        let f = Fixture::new("gone", &["6.1.0-30-amd64"]);
        let r = f.assess("6.1.0-28-amd64");
        assert!(!r.running_installed);
        assert_eq!(r.state(), "restart_needed");
    }
    #[test]
    fn unknown_without_comparable_kernel() {
        let f = Fixture::new("none", &["6.12.122+deb13-amd64"]);
        let r = f.assess("6.6.31+rpt-rpi-v8");
        assert_eq!(r.newer_kernel(), None);
        assert_eq!(r.state(), "unknown");
        assert!(r.json().contains(r#""newest_installed_kernel":null"#));
    }
    #[test]
    fn flag_and_packages() {
        let f = Fixture::new("flag", &["7.0.0-44-generic"]);
        fs::write(f.0.join("flag"), "").unwrap();
        fs::write(f.0.join("pkgs"), "libc6\nlibc6\nlinux-base\nBad \"Name\"\n").unwrap();
        let r = f.assess("7.0.0-44-generic");
        assert_eq!(r.state(), "restart_needed");
        assert_eq!(r.packages, ["libc6", "linux-base"]);
        assert!(r
            .json()
            .contains(r#""flag_packages":["libc6","linux-base"]"#));
    }
    #[test]
    fn module_folders_and_links_are_not_kernels() {
        let f = Fixture::new("dirs", &["7.0.0-44-generic"]);
        fs::create_dir(f.0.join("vmlinuz-9.0.0-1-generic")).unwrap();
        std::os::unix::fs::symlink(
            "vmlinuz-7.0.0-44-generic",
            f.0.join("vmlinuz-9.0.0-2-generic"),
        )
        .unwrap();
        assert_eq!(f.assess("7.0.0-44-generic").state(), "no_restart_needed");
    }
    #[test]
    fn unsafe_flag_is_unknown() {
        let f = Fixture::new("unsafe", &["7.0.0-44-generic"]);
        fs::create_dir(f.0.join("flag")).unwrap();
        assert_eq!(f.assess("7.0.0-44-generic").state(), "unknown");
    }
    #[test]
    fn rejects_malformed_release() {
        for x in [
            "",
            "x.y",
            "6..1-amd64",
            "6.1\"-amd64",
            "6.99999999999999999999-amd64",
        ] {
            assert!(kernel(x).is_none(), "{x}");
        }
    }
}
