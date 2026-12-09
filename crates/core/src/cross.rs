//! Static local interoperability discovery; no external invocation.
use crate::CAPABILITIES;
pub fn contract() -> String {
    let count = CAPABILITIES.len();
    format!(
        r#"{{"schema":1,"contract":"crossengine-local-preview-v1","version":"{}","capability_count":{count},"capability_discovery_command":"capability list","transport":"local_cli","external_invocation_supported":false,"remote_execution_supported":false,"authorization_granted":false,"mips":[{{"id":"goreecloud-ui","role":"presentation","status":"not_qualified"}},{{"id":"goreecloud-mesh","role":"interoperability","status":"not_qualified"}},{{"id":"goreecloud-identity","role":"authorization","status":"not_qualified"}},{{"id":"open-sync-cloud","role":"eligible_settings_sync","status":"not_qualified"}},{{"id":"wardveil","role":"security","status":"not_qualified"}},{{"id":"goreeshield","role":"privacy","status":"not_qualified"}}],"partners":[{{"id":"ucli","role":"reusable_local_utilities","status":"not_qualified"}},{{"id":"headless","role":"browser_verification","status":"not_qualified"}}],"raw_host_data_sync_allowed":false,"secrets_included":false}}"#,
        env!("CARGO_PKG_VERSION")
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_grants() {
        let s = contract();
        assert!(s.contains("\"authorization_granted\":false"));
        assert!(s.contains("\"external_invocation_supported\":false"));
        assert_eq!(s.matches("\"status\":\"not_qualified\"").count(), 8);
    }
}
