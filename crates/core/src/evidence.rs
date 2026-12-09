//! Bounded journal evidence and cross-module assessment.
use crate::{admin, diagnostics};
const LIMIT: usize = 100;
#[derive(Debug, Default)]
pub struct Journal {
    counts: [u64; 8],
    sampled: usize,
}
fn parse(text: &str) -> Option<Journal> {
    let mut j = Journal::default();
    for record in text.split("\n\n").filter(|r| !r.trim().is_empty()) {
        if j.sampled == LIMIT {
            return None;
        }
        let mut priority = None;
        for line in record.lines() {
            let (key, value) = line.split_once('=')?;
            match key {
                "PRIORITY" => {
                    if priority.is_some() || value.len() != 1 {
                        return None;
                    }
                    let p = value.parse::<usize>().ok()?;
                    if p > 7 {
                        return None;
                    }
                    priority = Some(p);
                }
                "__CURSOR"
                | "__REALTIME_TIMESTAMP"
                | "__MONOTONIC_TIMESTAMP"
                | "__SEQNUM"
                | "__SEQNUM_ID"
                | "_BOOT_ID" => {}
                _ => return None,
            }
        }
        j.counts[priority?] += 1;
        j.sampled += 1;
    }
    Some(j)
}
impl Journal {
    fn state(&self) -> &'static str {
        if self.sampled == 0 {
            "unknown"
        } else if self.counts[..4].iter().any(|&n| n > 0) {
            "errors_observed"
        } else if self.counts[4] > 0 {
            "warnings_observed"
        } else {
            "no_errors_observed_in_sample"
        }
    }
    pub fn json(&self) -> String {
        let c = self.counts;
        format!(
            r#"{{"schema":1,"scope":"accessible_system_journal","window_minutes":60,"sample_limit":100,"sampled":{},"cap_reached":{},"state":"{}","priority_counts":[{},{},{},{},{},{},{},{}],"complete_journal_coverage":false,"identity_included":false,"messages_included":false}}"#,
            self.sampled,
            self.sampled == LIMIT,
            self.state(),
            c[0],
            c[1],
            c[2],
            c[3],
            c[4],
            c[5],
            c[6],
            c[7]
        )
    }
}
pub fn journal() -> Option<Journal> {
    parse(&admin::fixed_command(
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
    )?)
}
fn overall(health: &str, storage: &str, service: &str, logs: &str, net: bool) -> &'static str {
    if health == "critical" || storage == "critical" || service == "failed_units_present" {
        "critical_findings"
    } else if health == "warning"
        || storage == "warning"
        || service == "transitioning"
        || matches!(logs, "errors_observed" | "warnings_observed")
    {
        "attention"
    } else if health != "normal"
        || storage != "normal"
        || service != "no_failed_units_observed"
        || logs != "no_errors_observed_in_sample"
        || !net
    {
        "unknown"
    } else {
        "no_flagged_findings"
    }
}
pub(crate) struct Assessment {
    health: &'static str,
    storage: &'static str,
    services: &'static str,
    journal: &'static str,
    network: bool,
    observed: usize,
}
impl Assessment {
    pub(crate) fn states(&self) -> (&'static str, &'static str, &'static str, &'static str, bool) {
        (
            self.health,
            self.storage,
            self.services,
            self.journal,
            self.network,
        )
    }
    pub(crate) fn state(&self) -> &'static str {
        overall(
            self.health,
            self.storage,
            self.services,
            self.journal,
            self.network,
        )
    }
    #[cfg(test)]
    pub(crate) fn test_fixture(
        health: &'static str,
        storage: &'static str,
        services: &'static str,
        journal: &'static str,
        network: bool,
    ) -> Self {
        Self {
            health,
            storage,
            services,
            journal,
            network,
            observed: 5,
        }
    }
    pub(crate) fn json(&self) -> String {
        let Self {
            health: hs,
            storage: ss,
            services: us,
            journal: js,
            network,
            observed,
        } = self;
        let net = if *network {
            "counters_observed_not_assessed"
        } else {
            "unavailable"
        };
        format!(
            r#"{{"schema":1,"policy":"infrasense-preview-v1","scope":"local_sequential_evidence","state":"{}","sources_observed":{observed},"sources_expected":5,"health":"{hs}","storage":"{ss}","services":"{us}","journal":"{js}","network":"{net}","atomic_snapshot":false,"root_cause_established":false,"remediation_performed":false}}"#,
            self.state()
        )
    }
}
pub(crate) fn collect() -> Assessment {
    let h = diagnostics::health();
    let s = admin::storage();
    let u = admin::services();
    let j = journal();
    let n = diagnostics::network();
    let hs = h.as_ref().map(|v| v.state()).unwrap_or("unavailable");
    let ss = s.as_ref().map(|v| v.state()).unwrap_or("unavailable");
    let us = u.as_ref().map(|v| v.state()).unwrap_or("unavailable");
    let js = j.as_ref().map(|v| v.state()).unwrap_or("unavailable");
    let observed = [
        h.is_some(),
        s.is_some(),
        u.is_some(),
        j.is_some(),
        n.is_some(),
    ]
    .into_iter()
    .filter(|v| *v)
    .count();
    Assessment {
        health: hs,
        storage: ss,
        services: us,
        journal: js,
        network: n.is_some(),
        observed,
    }
}
pub fn report() -> String {
    collect().json()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counts() {
        let j = parse("__CURSOR=private\n_BOOT_ID=secret\nPRIORITY=3\n\nPRIORITY=6\n\n").unwrap();
        assert_eq!(j.sampled, 2);
        assert_eq!(j.counts[3], 1);
        assert_eq!(j.state(), "errors_observed");
        assert!(!j.json().contains("private"));
        assert!(!j.json().contains("secret"));
    }
    #[test]
    fn malformed() {
        for s in [
            "PRIORITY=8",
            "PRIORITY=-1",
            "PRIORITY=3\nPRIORITY=4",
            "__CURSOR=x",
            "MESSAGE=private\nPRIORITY=1",
            "PRIORITY\n3",
        ] {
            assert!(parse(s).is_none());
        }
    }
    #[test]
    fn empty() {
        assert_eq!(parse("").unwrap().state(), "unknown");
    }
    #[test]
    fn cap() {
        assert!(parse(&"PRIORITY=6\n\n".repeat(101)).is_none());
        assert!(parse(&"PRIORITY=6\n\n".repeat(100))
            .unwrap()
            .json()
            .contains("\"cap_reached\":true"));
    }
    #[test]
    fn warning() {
        assert_eq!(
            parse("PRIORITY=4\n\n").unwrap().state(),
            "warnings_observed"
        );
    }
    #[test]
    fn quiet() {
        assert_eq!(
            parse("PRIORITY=6\n\n").unwrap().state(),
            "no_errors_observed_in_sample"
        );
    }
    #[test]
    fn critical_precedence() {
        assert_eq!(
            overall("unknown", "critical", "unavailable", "unknown", false),
            "critical_findings"
        );
    }
    #[test]
    fn warning_precedence() {
        assert_eq!(
            overall("unknown", "warning", "unavailable", "unknown", false),
            "attention"
        );
    }
    #[test]
    fn no_false_normal() {
        assert_eq!(
            overall(
                "normal",
                "normal",
                "no_failed_units_observed",
                "unknown",
                true
            ),
            "unknown"
        );
        assert_eq!(
            overall(
                "normal",
                "normal",
                "no_failed_units_observed",
                "no_errors_observed_in_sample",
                false
            ),
            "unknown"
        );
    }
    #[test]
    fn observed() {
        assert_eq!(
            overall(
                "normal",
                "normal",
                "no_failed_units_observed",
                "no_errors_observed_in_sample",
                true
            ),
            "no_flagged_findings"
        );
    }
}
