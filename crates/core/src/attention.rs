//! InfraSense attention list: what needs a person now, most urgent first.
//!
//! Fixed local rules over existing evidence. No model, no action and no health claim:
//! an empty list means that these checks found nothing, not that the host is healthy.

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Severity {
    Critical,
    Warning,
    Notice,
}
impl Severity {
    fn name(self) -> &'static str {
        match self {
            Self::Critical => "critical",
            Self::Warning => "warning",
            Self::Notice => "notice",
        }
    }
}

#[derive(Debug)]
struct Finding {
    severity: Severity,
    code: &'static str,
    summary: String,
    command: &'static str,
}

/// Each field is `None` when that check could not run.
#[derive(Default)]
struct Evidence {
    /// Root use percent and available bytes.
    storage: Option<(u64, u64)>,
    resources: Option<&'static str>,
    failed: Option<(usize, bool)>,
    schedules: Option<(usize, bool)>,
    restart: Option<(&'static str, Option<u64>)>,
}

fn gigabytes(bytes: u64) -> String {
    let tenths = bytes / 100_000_000;
    format!("{}.{} GB", tenths / 10, tenths % 10)
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn assess(e: &Evidence) -> (Vec<Finding>, Vec<&'static str>) {
    let mut found = Vec::new();
    let mut unchecked = Vec::new();
    match e.storage {
        Some((percent, available)) if percent >= 80 => found.push(Finding {
            severity: if percent >= 90 {
                Severity::Critical
            } else {
                Severity::Warning
            },
            code: "storage_low",
            summary: format!(
                "The system disk is {percent}% full, with {} free.",
                gigabytes(available)
            ),
            command: "storage native",
        }),
        Some(_) => {}
        None => unchecked.push("storage"),
    }
    match e.resources {
        Some(state @ ("critical" | "warning")) => found.push(Finding {
            severity: if state == "critical" {
                Severity::Critical
            } else {
                Severity::Warning
            },
            code: "resources_strained",
            summary: "Memory, processor or disk activity is strained right now.".into(),
            command: "health check",
        }),
        Some("normal") => {}
        _ => unchecked.push("resources"),
    }
    match e.failed {
        Some((n, complete)) => {
            if n > 0 {
                found.push(Finding {
                    severity: Severity::Warning,
                    code: "services_failed",
                    summary: format!("{} failed.", plural(n, "service has", "services have")),
                    command: "service failures",
                });
            }
            if !complete {
                unchecked.push("some_services");
            }
        }
        None => unchecked.push("services"),
    }
    match e.schedules {
        Some((n, complete)) => {
            if n > 0 {
                found.push(Finding {
                    severity: Severity::Warning,
                    code: "schedules_not_running",
                    summary: format!(
                        "{} late, stuck or without a next run.",
                        plural(n, "scheduled job is", "scheduled jobs are")
                    ),
                    command: "service timers",
                });
            }
            if !complete {
                unchecked.push("some_schedules");
            }
        }
        None => unchecked.push("schedules"),
    }
    match e.restart {
        Some(("restart_needed", temporary)) => found.push(Finding {
            severity: Severity::Notice,
            code: "restart_needed",
            summary: match temporary {
                Some(bytes) if bytes > 0 => format!(
                    "A restart is needed to finish updates. It would erase {} of temporary files.",
                    gigabytes(bytes)
                ),
                _ => "A restart is needed to finish updates.".into(),
            },
            command: "host restart-check",
        }),
        Some(("no_restart_needed", _)) => {}
        _ => unchecked.push("restart"),
    }
    // Stable: equal severities keep the order above.
    found.sort_by_key(|f| f.severity);
    (found, unchecked)
}

fn json(e: &Evidence) -> String {
    let (found, unchecked) = assess(e);
    let rows: Vec<String> = found
        .iter()
        .map(|f| {
            format!(
                r#"{{"severity":"{}","code":"{}","summary":"{}","details_command":"{}"}}"#,
                f.severity.name(),
                f.code,
                f.summary,
                f.command
            )
        })
        .collect();
    let skipped: Vec<String> = unchecked.iter().map(|c| format!("\"{c}\"")).collect();
    format!(
        r#"{{"schema":1,"scope":"local_attention","policy":"attention-preview-v1","state":"{}","findings":[{}],"not_checked":[{}],"identity_included":false,"healthy_claimed":false,"remediation_performed":false}}"#,
        if !found.is_empty() {
            "attention_needed"
        } else if unchecked.is_empty() {
            "nothing_found"
        } else {
            "incomplete"
        },
        rows.join(","),
        skipped.join(",")
    )
}

pub fn report() -> String {
    json(&Evidence {
        storage: crate::filesystem::root_use(),
        resources: crate::diagnostics::health().map(|h| h.state()),
        failed: crate::units::failed_count(),
        schedules: crate::units::schedule_issue_count(),
        restart: crate::restart::summary(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn clean() -> Evidence {
        Evidence {
            storage: Some((50, 90_000_000_000)),
            resources: Some("normal"),
            failed: Some((0, true)),
            schedules: Some((0, true)),
            restart: Some(("no_restart_needed", None)),
        }
    }
    fn codes(e: &Evidence) -> Vec<(&'static str, Severity)> {
        assess(e).0.iter().map(|f| (f.code, f.severity)).collect()
    }
    #[test]
    fn nothing_found_is_not_healthy() {
        let j = json(&clean());
        assert!(j.contains(r#""state":"nothing_found""#));
        assert!(j.contains(r#""healthy_claimed":false"#));
    }
    #[test]
    fn missing_checks_are_never_clear() {
        let j = json(&Evidence::default());
        assert!(j.contains(r#""state":"incomplete""#));
        assert!(j.contains(r#"["storage","resources","services","schedules","restart"]"#));
        for e in [
            Evidence {
                resources: Some("unknown"),
                ..clean()
            },
            Evidence {
                failed: Some((0, false)),
                ..clean()
            },
            Evidence {
                schedules: Some((0, false)),
                ..clean()
            },
            Evidence {
                restart: Some(("unknown", None)),
                ..clean()
            },
        ] {
            assert!(json(&e).contains(r#""state":"incomplete""#));
        }
    }
    #[test]
    fn storage_thresholds() {
        for (percent, want) in [
            (79, None),
            (80, Some(Severity::Warning)),
            (89, Some(Severity::Warning)),
            (90, Some(Severity::Critical)),
            (100, Some(Severity::Critical)),
        ] {
            let e = Evidence {
                storage: Some((percent, 1)),
                ..clean()
            };
            assert_eq!(codes(&e).first().map(|c| c.1), want, "{percent}");
        }
    }
    #[test]
    fn most_urgent_first() {
        let e = Evidence {
            storage: Some((95, 5_250_000_000)),
            resources: Some("warning"),
            failed: Some((4, true)),
            schedules: Some((1, true)),
            restart: Some(("restart_needed", Some(1_260_000_000))),
        };
        let order: Vec<_> = codes(&e).into_iter().map(|c| c.0).collect();
        assert_eq!(
            order,
            [
                "storage_low",
                "resources_strained",
                "services_failed",
                "schedules_not_running",
                "restart_needed"
            ]
        );
        let j = json(&e);
        assert!(j.contains("95% full, with 5.2 GB free."));
        assert!(j.contains("4 services have failed."));
        assert!(j.contains("1 scheduled job is late"));
        assert!(j.contains("erase 1.2 GB of temporary files"));
    }
    #[test]
    fn critical_pressure_outranks_storage_warning() {
        let e = Evidence {
            storage: Some((85, 1)),
            resources: Some("critical"),
            ..clean()
        };
        assert_eq!(codes(&e)[0].0, "resources_strained");
    }
    #[test]
    fn single_failure_reads_naturally() {
        let e = Evidence {
            failed: Some((1, true)),
            ..clean()
        };
        assert!(json(&e).contains("1 service has failed."));
    }
}
