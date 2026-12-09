//! Readiness and integrity receipts; never an authorization grant.
use crate::{bounded_read, evidence::Assessment};
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

fn readiness(state: &str) -> &'static str {
    match state {
        "critical_findings" | "attention" => "blocked",
        "no_flagged_findings" => "review_required",
        _ => "insufficient_evidence",
    }
}
fn preflight_payload(a: &Assessment, now: u64) -> String {
    format!(
        r#"{{"schema":1,"policy":"preflight-preview-v1","profile":"maintenance_readiness","captured_unix_seconds":{now},"clock_trusted":false,"decision":"{}","execution_authorized":false,"plan_bound":false,"approval_verified":false,"recovery_verified":false,"network_connectivity_verified":false,"complete_journal_coverage":false,"evidence":{}}}"#,
        readiness(a.state()),
        a.json()
    )
}
pub fn preflight() -> Option<String> {
    let a = crate::evidence::collect();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    Some(preflight_payload(&a, now))
}
pub(crate) fn sha256(data: &[u8]) -> Option<String> {
    bounded_sha256(data, 4096)
}
pub(crate) fn queue_sha256(data: &[u8]) -> Option<String> {
    bounded_sha256(data, 8192)
}
fn bounded_sha256(data: &[u8], limit: usize) -> Option<String> {
    if !cfg!(target_os = "linux") || data.len() > limit {
        return None;
    }
    let mut c = Command::new("/usr/bin/timeout")
        .args(["--kill-after=1s", "3s", "/usr/bin/sha256sum"])
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let written = c
        .stdin
        .take()
        .is_some_and(|mut stdin| stdin.write_all(data).is_ok());
    let output = c.stdout.take().and_then(|p| bounded_read(p).ok());
    let status = c.wait().ok()?;
    if !written || !status.success() {
        return None;
    }
    let out = output?;
    let digest = out.strip_suffix("  -\n")?;
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    Some(digest.into())
}
pub fn receipt() -> Option<String> {
    let payload = preflight()?;
    let digest = sha256(payload.as_bytes())?;
    Some(format!(
        r#"{{"schema":1,"receipt_type":"local_integrity_preview","algorithm":"sha256","digest":"{digest}","digest_scope":"exact_utf8_payload_json","signed":false,"authenticated":false,"persisted":false,"payload":{payload}}}"#
    ))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn policies() {
        assert_eq!(readiness("critical_findings"), "blocked");
        assert_eq!(readiness("attention"), "blocked");
        assert_eq!(readiness("unknown"), "insufficient_evidence");
        assert_eq!(readiness("new-state"), "insufficient_evidence");
        assert_eq!(readiness("no_flagged_findings"), "review_required");
    }
    #[test]
    fn no_authorization() {
        let a = Assessment::test_fixture(
            "normal",
            "normal",
            "no_failed_units_observed",
            "no_errors_observed_in_sample",
            true,
        );
        let p = preflight_payload(&a, 123);
        for s in [
            "\"decision\":\"review_required\"",
            "\"execution_authorized\":false",
            "\"plan_bound\":false",
            "\"recovery_verified\":false",
        ] {
            assert!(p.contains(s));
        }
    }
    #[test]
    fn blocked_payload() {
        let a = Assessment::test_fixture(
            "normal",
            "warning",
            "no_failed_units_observed",
            "no_errors_observed_in_sample",
            true,
        );
        assert!(preflight_payload(&a, 0).contains("\"decision\":\"blocked\""));
    }
    #[test]
    fn digest_bound() {
        assert!(sha256(&[0; 4097]).is_none());
    }
    #[test]
    fn known_digest() {
        if cfg!(target_os = "linux") {
            assert_eq!(
                sha256(b"abc").as_deref(),
                Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
            );
        }
    }
}
