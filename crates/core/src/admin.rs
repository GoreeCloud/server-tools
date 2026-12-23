//! Read-only, fixed-argument adapters for trusted system tools.
use crate::bounded_read;
use std::process::{Command, Stdio};

#[derive(Clone, Copy)]
pub(crate) enum Adapter {
    Storage,
    Services,
    Journal,
    PackageStates,
}
impl Adapter {
    fn invocation(self) -> (&'static str, &'static [&'static str]) {
        match self {
            Self::Storage => (
                "/usr/bin/df",
                &[
                    "--local",
                    "-B1",
                    "--output=size,used,avail,pcent",
                    "--",
                    "/",
                ],
            ),
            Self::Services => (
                "/usr/bin/systemctl",
                &[
                    "--system",
                    "--no-pager",
                    "--no-legend",
                    "--plain",
                    "--full",
                    "--type=service",
                    "--all",
                    "list-units",
                ],
            ),
            Self::Journal => (
                "/usr/bin/journalctl",
                &[
                    "--system",
                    "--no-pager",
                    "--quiet",
                    "--since=-1h",
                    "--lines=100",
                    "--output=export",
                    "--output-fields=PRIORITY",
                ],
            ),
            Self::PackageStates => ("/usr/bin/dpkg-query", &["-W", r"-f=${db:Status-Abbrev}\n"]),
        }
    }
}

/// The service managers a local user can query without extra rights.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Manager {
    System,
    User,
}
impl Manager {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::User => "user",
        }
    }
}
#[derive(Clone, Copy)]
pub(crate) enum Query {
    Summary,
    Failed,
    Timers,
    Services,
}
/// Fixed read-only `systemctl show` queries. Times are printed in UTC.
pub(crate) fn manager_query(manager: Manager, query: Query) -> Option<String> {
    let scope = match manager {
        Manager::System => "--system",
        Manager::User => "--user",
    };
    // `--all` matters: without it, idle units are silently left out.
    let args: &[&str] = match query {
        Query::Summary => &["--property=NFailedUnits"],
        Query::Failed => &[
            "--state=failed",
            "--property=Id,ActiveState,Result,ExecMainStatus,StateChangeTimestamp",
            "*",
        ],
        Query::Timers => &[
            "--all",
            "--property=Id,ActiveState,SubState,Unit,LastTriggerUSec,NextElapseUSecRealtime,NextElapseUSecMonotonic",
            "*.timer",
        ],
        Query::Services => &["--all", "--property=Id,ActiveState,Result", "*.service"],
    };
    let mut all = vec![scope, "--no-pager", "show"];
    all.extend(args);
    capture(
        "/usr/bin/systemctl",
        &all,
        user_runtime(manager)?.as_deref(),
    )
}
/// The user manager listens in a per-user runtime folder; the system manager does not.
fn user_runtime(manager: Manager) -> Option<Option<String>> {
    match manager {
        Manager::System => Some(None),
        #[cfg(target_os = "linux")]
        Manager::User => Some(Some(format!(
            "/run/user/{}",
            rustix::process::getuid().as_raw()
        ))),
        #[cfg(not(target_os = "linux"))]
        Manager::User => None,
    }
}
pub(crate) fn fixed_command(adapter: Adapter) -> Option<String> {
    let (program, args) = adapter.invocation();
    capture(program, args, None)
}
fn capture(program: &str, args: &[&str], user_runtime: Option<&str>) -> Option<String> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    // Closed adapter and query enums prevent arbitrary commands and arguments. No
    // shell, inherited environment, input, or stderr is exposed.
    let mut command = Command::new("/usr/bin/timeout");
    command
        .args(["--kill-after=1s", "3s", program])
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .env("PATH", "/usr/bin:/bin")
        .env("SYSTEMD_COLORS", "0")
        .env("SYSTEMD_PAGER", "cat")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped());
    if let Some(folder) = user_runtime {
        command.env("XDG_RUNTIME_DIR", folder);
    }
    let mut child = command.spawn().ok()?;
    let result = child.stdout.take().and_then(|pipe| bounded_read(pipe).ok());
    // Keep the timeout wrapper alive to terminate its process group on overflow.
    let status = child.wait().ok()?;
    if status.success() {
        result
    } else {
        None
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Storage {
    total: u64,
    used: u64,
    available: u64,
    use_percent: u64,
}
fn storage_parse(text: &str) -> Option<Storage> {
    let mut lines = text.lines();
    if lines.next()?.split_ascii_whitespace().collect::<Vec<_>>()
        != ["1B-blocks", "Used", "Avail", "Use%"]
    {
        return None;
    }
    let mut v = lines.next()?.split_ascii_whitespace();
    let total = v.next()?.parse::<u64>().ok()?;
    let used = v.next()?.parse::<u64>().ok()?;
    let available = v.next()?.parse::<u64>().ok()?;
    let use_percent = v.next()?.strip_suffix('%')?.parse::<u64>().ok()?;
    if v.next().is_some() || lines.any(|l| !l.trim().is_empty()) {
        return None;
    }
    let denominator = used.checked_add(available)?;
    if total == 0 || denominator == 0 || denominator > total || use_percent > 100 {
        return None;
    }
    let computed = (u128::from(used) * 100).div_ceil(u128::from(denominator));
    if computed != u128::from(use_percent) {
        return None;
    }
    Some(Storage {
        total,
        used,
        available,
        use_percent,
    })
}
impl Storage {
    pub(crate) fn history_values(&self) -> (u64, u64, u64) {
        (self.total, self.available, self.use_percent)
    }
    pub(crate) fn state(&self) -> &'static str {
        if self.use_percent >= 95 {
            "critical"
        } else if self.use_percent >= 85 {
            "warning"
        } else {
            "normal"
        }
    }
    pub fn json(&self) -> String {
        format!(
            r#"{{"schema":1,"scope":"root_filesystem","state":"{}","policy":"storage-preview-v1","total_bytes":{},"used_bytes":{},"available_bytes":{},"use_percent":{},"identity_included":false,"remediation_performed":false}}"#,
            self.state(),
            self.total,
            self.used,
            self.available,
            self.use_percent
        )
    }
}
pub fn storage() -> Option<Storage> {
    storage_parse(&fixed_command(Adapter::Storage)?)
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Services {
    total: u64,
    active: u64,
    inactive: u64,
    failed: u64,
    transitioning: u64,
    other: u64,
    not_loaded: u64,
}
fn services_parse(text: &str) -> Option<Services> {
    let mut r = Services::default();
    let mut names = std::collections::BTreeSet::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let mut v = line.split_ascii_whitespace();
        let unit = v.next()?;
        let load = v.next()?;
        let active = v.next()?;
        let sub = v.next()?;
        if !unit.ends_with(".service")
            || unit.len() > 255
            || !names.insert(unit)
            || names.len() > 2048
            || sub.is_empty()
        {
            return None;
        }
        r.total += 1;
        if load != "loaded" {
            r.not_loaded += 1;
        }
        match active {
            "active" | "reloading" | "refreshing" => r.active += 1,
            "inactive" => r.inactive += 1,
            "failed" => r.failed += 1,
            "activating" | "deactivating" | "maintenance" => r.transitioning += 1,
            _ => r.other += 1,
        }
    }
    // Empty results are not proof of a healthy manager.
    if r.total == 0 {
        return None;
    }
    Some(r)
}
impl Services {
    pub(crate) fn state(&self) -> &'static str {
        if self.failed > 0 {
            "failed_units_present"
        } else if self.other > 0 {
            "unknown"
        } else if self.transitioning > 0 {
            "transitioning"
        } else {
            "no_failed_units_observed"
        }
    }
    pub fn json(&self) -> String {
        let state = self.state();
        format!(
            r#"{{"schema":1,"scope":"loaded_system_service_units","state":"{state}","total":{},"active":{},"inactive":{},"failed":{},"transitioning":{},"other":{},"not_loaded":{},"identity_included":false,"remediation_performed":false}}"#,
            self.total,
            self.active,
            self.inactive,
            self.failed,
            self.transitioning,
            self.other,
            self.not_loaded
        )
    }
}
pub fn services() -> Option<Services> {
    services_parse(&fixed_command(Adapter::Services)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    const HEADER: &str = "1B-blocks Used Avail Use%\n";
    fn fs(row: &str) -> Option<Storage> {
        storage_parse(&format!("{HEADER}{row}\n"))
    }
    #[test]
    fn storage_valid() {
        let s = fs("1000 810 90 90%").unwrap();
        assert_eq!(s.state(), "warning");
        assert_eq!(s.available, 90);
    }
    #[test]
    fn storage_round_up() {
        assert_eq!(fs("1000 800 101 89%").unwrap().use_percent, 89);
    }
    #[test]
    fn storage_invalid() {
        for x in [
            "1000 800 100 10%",
            "0 0 0 0%",
            "100 101 1 100%",
            "100 90 -1 100%",
            "100 90 10 90% extra",
            "100 90 10 90%\n100 90 10 90%",
            "100 90 10 101%",
        ] {
            assert!(fs(x).is_none(), "{x}");
        }
    }
    #[test]
    fn storage_boundaries() {
        assert_eq!(fs("100 84 16 84%").unwrap().state(), "normal");
        assert_eq!(fs("100 85 15 85%").unwrap().state(), "warning");
        assert_eq!(fs("100 95 5 95%").unwrap().state(), "critical");
    }
    #[test]
    fn storage_overflow() {
        assert!(fs("18446744073709551615 18446744073709551615 1 100%").is_none());
    }
    #[test]
    fn service_counts() {
        let s=services_parse("secret.service loaded active running private description\nb.service loaded failed failed bad\nc.service not-found inactive dead\nd.service loaded activating start").unwrap();
        assert_eq!(s.total, 4);
        assert_eq!(s.active, 1);
        assert_eq!(s.failed, 1);
        assert_eq!(s.not_loaded, 1);
        assert_eq!(s.transitioning, 1);
        assert!(!s.json().contains("secret"));
        assert!(s.json().contains("failed_units_present"));
    }
    #[test]
    fn service_unknown() {
        let s = services_parse("x.service loaded future-state idle").unwrap();
        assert_eq!(s.other, 1);
        assert!(s.json().contains("\"state\":\"unknown\""));
    }
    #[test]
    fn service_reject() {
        for x in [
            "",
            "x.socket loaded active running",
            "x.service loaded active",
            "x.service loaded active running\nx.service loaded active running",
        ] {
            assert!(services_parse(x).is_none());
        }
    }
    #[test]
    fn service_bounds() {
        let mut s = String::new();
        use std::fmt::Write;
        for i in 0..2049 {
            writeln!(&mut s, "x{i}.service loaded active running").unwrap();
        }
        assert!(services_parse(&s).is_none());
    }
    #[test]
    fn service_no_failure() {
        let s = services_parse("x.service loaded inactive dead").unwrap();
        assert!(s.json().contains("no_failed_units_observed"));
    }
}
