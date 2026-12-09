//! Advisory-only repair plans derived from typed evidence.
use crate::{
    evidence::{self, Assessment},
    readiness::sha256,
};
use std::time::{SystemTime, UNIX_EPOCH};
fn payload(a: &Assessment, now: u64) -> String {
    let (health, storage, services, journal, network) = a.states();
    let mut actions = Vec::new();
    if matches!(storage, "warning" | "critical") {
        actions.push("review_storage_consumption_and_verified_backups");
    }
    if matches!(health, "warning" | "critical") {
        actions.push("review_memory_pressure_and_workload");
    }
    if services == "failed_units_present" {
        actions.push("inspect_failed_units_and_dependencies");
    }
    if services == "transitioning" {
        actions.push("recheck_transitioning_units");
    }
    if matches!(journal, "errors_observed" | "warnings_observed") {
        actions.push("review_authorized_journal_evidence");
    }
    if health != "normal" && !matches!(health, "warning" | "critical")
        || storage == "unavailable"
        || !matches!(
            services,
            "no_failed_units_observed" | "failed_units_present" | "transitioning"
        )
        || !matches!(
            journal,
            "no_errors_observed_in_sample" | "errors_observed" | "warnings_observed"
        )
        || !network
    {
        actions.push("collect_missing_or_inconclusive_evidence");
    }
    actions.push("verify_recovery_scope_and_approval_before_mutation");
    let actions = actions
        .iter()
        .map(|x| format!("\"{x}\""))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        r#"{{"schema":1,"policy":"selfheal-advisory-v1","scope":"local_advisory_only","created_unix_seconds":{now},"clock_trusted":false,"expires_enforced":false,"execution_authorized":false,"execution_supported":false,"host_identity_verified":false,"recovery_verified":false,"recommendations":[{actions}],"evidence":{}}}"#,
        a.json()
    )
}
pub fn plan() -> Option<String> {
    let a = evidence::collect();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let p = payload(&a, now);
    let digest = sha256(p.as_bytes())?;
    Some(format!(
        r#"{{"schema":1,"algorithm":"sha256","digest":"{digest}","digest_scope":"exact_utf8_payload_json","authenticated":false,"signed":false,"payload":{p}}}"#
    ))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn warnings() {
        let a = Assessment::test_fixture(
            "warning",
            "critical",
            "failed_units_present",
            "errors_observed",
            true,
        );
        let p = payload(&a, 123);
        for s in [
            "review_storage_consumption_and_verified_backups",
            "review_memory_pressure_and_workload",
            "inspect_failed_units_and_dependencies",
            "review_authorized_journal_evidence",
            "\"execution_authorized\":false",
        ] {
            assert!(p.contains(s));
        }
    }
    #[test]
    fn unknown() {
        let a = Assessment::test_fixture("unknown", "unavailable", "unavailable", "unknown", false);
        assert!(payload(&a, 0).contains("collect_missing_or_inconclusive_evidence"));
    }
    #[test]
    fn normal() {
        let a = Assessment::test_fixture(
            "normal",
            "normal",
            "no_failed_units_observed",
            "no_errors_observed_in_sample",
            true,
        );
        let p = payload(&a, 0);
        assert!(!p.contains("review_storage_consumption"));
        assert!(p.contains("verify_recovery_scope_and_approval_before_mutation"));
    }
}
