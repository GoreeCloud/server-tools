//! Bounded journal evidence and cross-module assessment.
use crate::{admin, diagnostics};
const LIMIT: usize = 100;
#[derive(Debug, Default)]
pub struct Journal {
    counts: [u64; 8],
    sampled: usize,
    unclassified: usize,
}
fn parse(text: &str) -> Option<Journal> {
    if text.len() > 65536 || (!text.is_empty() && !text.ends_with("\n\n")) {
        return None;
    }
    let mut j = Journal::default();
    let mut cursors = std::collections::BTreeSet::new();
    let body = text.strip_suffix("\n\n").unwrap_or(text);
    if body.is_empty() {
        return if text.is_empty() { Some(j) } else { None };
    }
    fn number(s: &str) -> bool {
        s.parse::<u64>().is_ok_and(|n| n.to_string() == s)
    }
    fn hex(s: &str) -> bool {
        s.len() == 32
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }
    for record in body.split("\n\n") {
        if j.sampled == LIMIT || record.is_empty() {
            return None;
        }
        let mut fields = std::collections::BTreeSet::new();
        let mut priority = None;
        for line in record.split('\n') {
            let (key, value) = line.split_once('=')?;
            if !fields.insert(key)
                || value.is_empty()
                || value.len() > 4096
                || value.bytes().any(|b| !(0x20..=0x7e).contains(&b))
            {
                return None;
            }
            match key {
                "PRIORITY" => {
                    let [p] = value.as_bytes() else {
                        return None;
                    };
                    if !(b'0'..=b'7').contains(p) {
                        return None;
                    }
                    priority = Some(usize::from(p - b'0'));
                }
                "__CURSOR" => {
                    if !cursors.insert(value) {
                        return None;
                    }
                }
                "__REALTIME_TIMESTAMP" | "__MONOTONIC_TIMESTAMP" | "__SEQNUM" => {
                    if !number(value) {
                        return None;
                    }
                }
                "__SEQNUM_ID" | "_BOOT_ID" => {
                    if !hex(value) {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        if ![
            "__CURSOR",
            "__REALTIME_TIMESTAMP",
            "__MONOTONIC_TIMESTAMP",
            "_BOOT_ID",
        ]
        .iter()
        .all(|k| fields.contains(k))
            || fields.contains("__SEQNUM") != fields.contains("__SEQNUM_ID")
        {
            return None;
        }
        match priority {
            Some(p) => j.counts[p] += 1,
            None => j.unclassified += 1,
        }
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
        } else if self.unclassified > 0 {
            "unknown"
        } else {
            "no_errors_observed_in_sample"
        }
    }
    pub fn json(&self) -> String {
        let c = self.counts;
        format!(
            r#"{{"schema":1,"scope":"accessible_system_journal","window_minutes":60,"sample_limit":100,"sampled":{},"unclassified":{},"cap_reached":{},"state":"{}","priority_counts":[{},{},{},{},{},{},{},{}],"complete_journal_coverage":false,"identity_included":false,"messages_included":false}}"#,
            self.sampled,
            self.unclassified,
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
    parse(&admin::fixed_command(admin::Adapter::Journal)?)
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
    fn entry(cursor: &str, priority: Option<u8>) -> String {
        let mut s=format!("__CURSOR={cursor}\n__REALTIME_TIMESTAMP=100\n__MONOTONIC_TIMESTAMP=1\n_BOOT_ID=0123456789abcdef0123456789abcdef\n");
        if let Some(p) = priority {
            s.push_str(&format!("PRIORITY={p}\n"));
        }
        s.push('\n');
        s
    }
    #[test]
    fn counts() {
        let j = parse(&format!(
            "{}{}",
            entry("private", Some(3)),
            entry("secret", Some(6))
        ))
        .unwrap();
        assert_eq!(j.sampled, 2);
        assert_eq!(j.counts[3], 1);
        assert_eq!(j.state(), "errors_observed");
        assert!(!j.json().contains("private"));
        assert!(!j.json().contains("secret"));
    }
    #[test]
    fn malformed() {
        let a = entry("a", Some(3));
        for s in [
            entry("a", Some(8)),
            a.trim_end().to_owned(),
            a.trim_end_matches('\n').to_owned() + "\n",
            a.replace("PRIORITY=3", "PRIORITY=3\nPRIORITY=4"),
            a.replace("PRIORITY=3", "MESSAGE=private\nPRIORITY=1"),
            a.replace("PRIORITY=3", "PRIORITY\n3"),
            a.replace("__REALTIME_TIMESTAMP=100", "__REALTIME_TIMESTAMP=0100"),
            a.replace(
                "__REALTIME_TIMESTAMP=100",
                "__REALTIME_TIMESTAMP=18446744073709551616",
            ),
            a.replace("__MONOTONIC_TIMESTAMP=1\n", ""),
            a.replace("PRIORITY=3", "__SEQNUM=1\nPRIORITY=3"),
            a.replace("__CURSOR=a", "__CURSOR=a\n__CURSOR=b"),
            a.replace("__CURSOR=a", "__CURSOR=a\0"),
            a.replace("__CURSOR=a", "__CURSOR="),
            a.replace("_BOOT_ID=0123456789abcdef0123456789abcdef", "_BOOT_ID=bad"),
            format!("{a}{a}"),
            format!("{a}\n{}", entry("b", Some(6))),
            "\n\n".into(),
        ] {
            assert!(parse(&s).is_none());
        }
    }
    #[test]
    fn empty() {
        assert_eq!(parse("").unwrap().state(), "unknown");
    }
    #[test]
    fn cap() {
        let s = (0..100)
            .map(|i| entry(&i.to_string(), Some(6)))
            .collect::<String>();
        assert!(parse(&(s.clone() + &entry("extra", Some(6)))).is_none());
        assert!(parse(&s).unwrap().json().contains("\"cap_reached\":true"));
        assert!(parse(&"x".repeat(65537)).is_none());
    }
    #[test]
    fn warning() {
        assert_eq!(
            parse(&entry("a", Some(4))).unwrap().state(),
            "warnings_observed"
        );
    }
    #[test]
    fn quiet() {
        assert_eq!(
            parse(&entry("a", Some(6))).unwrap().state(),
            "no_errors_observed_in_sample"
        );
    }
    #[test]
    fn unclassified() {
        for (p, state) in [
            (None, "unknown"),
            (Some(6), "unknown"),
            (Some(4), "warnings_observed"),
            (Some(3), "errors_observed"),
        ] {
            let j = parse(&format!("{}{}", entry("a", None), entry("b", p))).unwrap();
            assert_eq!(j.state(), state);
            assert_eq!(j.sampled, 2);
            assert_eq!(j.unclassified, if p.is_some() { 1 } else { 2 });
            assert_eq!(j.counts.iter().sum::<u64>() + j.unclassified as u64, 2);
        }
    }
    #[test]
    fn optional_sequence_metadata() {
        let s = entry("a", Some(6)).replace(
            "PRIORITY=6",
            "__SEQNUM=2\n__SEQNUM_ID=0123456789abcdef0123456789abcdef\nPRIORITY=6",
        );
        assert!(parse(&s).is_some());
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
