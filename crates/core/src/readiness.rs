//! Readiness and integrity receipts; never an authorization grant.
use crate::evidence::Assessment;
use sha2::{Digest, Sha256};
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
    let digest = Sha256::digest(data);
    Some(format!("{digest:x}"))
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
    #[test]
    fn native_hash_boundary_vectors() {
        if !cfg!(target_os = "linux") {
            return;
        }
        let vectors = [
            (
                0,
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                1,
                "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
            ),
            (
                55,
                "463eb28e72f82e0a96c0a4cc53690c571281131f672aa229e0d45ae59b598b59",
            ),
            (
                56,
                "da2ae4d6b36748f2a318f23e7ab1dfdf45acdc9d049bd80e59de82a60895f562",
            ),
            (
                63,
                "29af2686fd53374a36b0846694cc342177e428d1647515f078784d69cdb9e488",
            ),
            (
                64,
                "fdeab9acf3710362bd2658cdc9a29e8f9c757fcf9811603a8c447cd1d9151108",
            ),
            (
                65,
                "4bfd2c8b6f1eec7a2afeb48b934ee4b2694182027e6d0fc075074f2fabb31781",
            ),
            (
                127,
                "92ca0fa6651ee2f97b884b7246a562fa71250fedefe5ebf270d31c546bfea976",
            ),
            (
                128,
                "471fb943aa23c511f6f72f8d1652d9c880cfa392ad80503120547703e56a2be5",
            ),
            (
                4095,
                "45de2924756389e3ccab98bdaacbef8a81cdeb651b59f916a6d6385b4f7b999d",
            ),
            (
                4096,
                "d67c656e01756650d77717b0839985a056ec28ffe174601d690fc407a2ceffca",
            ),
            (
                4097,
                "a16560d668b843fb3be99ace41dbd18471f342bd3255a1d21204b35e43f74436",
            ),
            (
                8191,
                "a7ff4cc384f150c0763c051418a0084ded32bfa5863717ab5f35d3f43a5ffe1c",
            ),
            (
                8192,
                "25df2449b2e5a35fea14e02a7158e283801a1069c9f84631b9a9dacb2f809a7f",
            ),
        ];
        for (n, expected) in vectors {
            let data = (0..n).map(|i| (i % 251) as u8).collect::<Vec<_>>();
            assert_eq!(queue_sha256(&data).as_deref(), Some(expected));
            if n <= 4096 {
                assert_eq!(sha256(&data).as_deref(), Some(expected));
            } else {
                assert!(sha256(&data).is_none());
            }
        }
        assert!(queue_sha256(&[0; 8193]).is_none());
    }
}
